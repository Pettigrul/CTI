"""Gate G3: campos da regra contra o catálogo do alvo, e a tabela de tradução usada pelos tradutores.

Catálogo = `evento.CAMPOS` (campos normalizados) + `knowledge/curado/deteccao/campos.yaml` (tradução para UDM e
Datadog, extensões locais, papel por ação). Se `knowledge/curado/mapas/secops-udm.yaml` ou `datadog-logs.yaml`
existirem, a tabela é conferida contra eles (divergência vira aviso) e o que faltar na tabela é derivado deles.
A existência do caminho UDM no `udm.proto` não é verificada offline (P-26.1).
"""
import re

from .. import knowledge_dir, miniyaml
from ..evento import ACOES, CAMPOS, CLASSES
from .regra import CHAVES_TOPO

UDM_RAIZES = ("metadata", "principal", "target", "src", "observer", "intermediary", "about", "network",
              "security_result", "extensions", "additional")
UDM_RX = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")
DD_RX = re.compile(r"^(@[A-Za-z_][\w.-]*|host|source|service|status|env|version)$")
MAPAS = {"yaral": "secops-udm.yaml", "datadog": "datadog-logs.yaml"}
RESULTADOS = ("sucesso", "falha")


def carregar_catalogo():
    p = knowledge_dir() / "curado" / "deteccao" / "campos.yaml"
    if not p.exists():
        return None
    return miniyaml.load(p)


def _carregar_mapa(alvo):
    p = knowledge_dir() / "curado" / "mapas" / MAPAS[alvo]
    if not p.exists():
        return None, None
    try:
        return miniyaml.load(p), p.name
    except miniyaml.ErroYaml:
        return {"_erro": True}, p.name


RESERVADOS_DD = ("host", "service", "source", "status")


def _norm_caminho(c, alvo):
    """Caminho do mapa (leitura do JSON da API) -> forma usada na regra: sem índice de campo repetido e, no
    Datadog, sem o prefixo `attributes.` e com `@` nos atributos não reservados."""
    c = re.sub(r"^(udm|event|events)\.", "", str(c))
    c = ".".join(p for p in c.split(".") if not p.isdigit())
    if alvo == "datadog":
        c = re.sub(r"^attributes\.", "", c)
        if c not in RESERVADOS_DD and not c.startswith("@"):
            c = "@" + c
    return c


def _caminhos_do_mapa(specs, alvo="yaral"):
    out = []
    for s in specs if isinstance(specs, list) else [specs]:
        if isinstance(s, dict) and s.get("caminho"):
            out.append((_norm_caminho(s["caminho"], alvo), "basename" if s.get("basename") else None))
        elif isinstance(s, str):
            out.append((_norm_caminho(s, alvo), None))
    return out


def contexto(regra):
    """(classe, acao) que decidem o papel do campo no UDM."""
    ls = regra.get("logsource") or {}
    classe, acao = ls.get("classe"), ls.get("acao")
    if not acao:
        acoes = set()
        for corpo in ((regra.get("deteccao") or {}).get("selecoes") or {}).values():
            for alt in corpo if isinstance(corpo, list) else [corpo]:
                for k, v in (alt or {}).items():
                    if k.split("|")[0] == "acao":
                        acoes.update(map(str, v if isinstance(v, list) else [v]))
        acao = acoes.pop() if len(acoes) == 1 else None
    return classe, acao


class Tradutor:
    """Resolve campo normalizado -> alvo, já com o papel por ação e a derivação dos mapas."""

    def __init__(self, regra, catalogo=None):
        self.cat = catalogo if catalogo is not None else (carregar_catalogo() or {})
        self.classe, self.acao = contexto(regra)
        self.por_acao = (self.cat.get("por_acao") or {}).get(f"{self.classe}.{self.acao}", {}) or {}
        self.mapas = {a: _carregar_mapa(a) for a in MAPAS}
        self.derivados = {}

    def entrada(self, campo):
        """Devolve (origem, spec) com origem em {campos, extensoes, mapa, None}."""
        for sec in ("campos", "extensoes"):
            spec = (self.cat.get(sec) or {}).get(campo)
            if spec:
                return sec, spec
        for alvo, (mapa, _nome) in self.mapas.items():
            if mapa and not mapa.get("_erro") and campo in (mapa.get("campos") or {}):
                return "mapa", {}
        return None, None

    def tipo(self, campo):
        if campo in CHAVES_TOPO:
            return "texto"
        _, spec = self.entrada(campo)
        return (spec or {}).get("tipo", "texto")

    def udm(self, campo):
        """{caminho, transforma} ou None."""
        sobre = (self.por_acao.get(campo) or {}).get("udm")
        if sobre:
            return sobre
        _, spec = self.entrada(campo)
        if spec and spec.get("udm"):
            return spec["udm"]
        return self._derivar("yaral", campo)

    def datadog(self, campo):
        """{atributo, origem} ou None."""
        sobre = (self.por_acao.get(campo) or {}).get("datadog")
        if sobre:
            return sobre
        _, spec = self.entrada(campo)
        if spec and spec.get("datadog"):
            return spec["datadog"]
        d = self._derivar("datadog", campo)
        return {"atributo": d["caminho"], "origem": "mapa", **({"transforma": d["transforma"]} if d.get(
            "transforma") else {})} if d else None

    def _derivar(self, alvo, campo):
        mapa, nome = self.mapas[alvo]
        if not mapa or mapa.get("_erro"):
            return None
        caminhos = _caminhos_do_mapa((mapa.get("campos") or {}).get(campo), alvo)
        if not caminhos:
            return None
        self.derivados[(alvo, campo)] = nome
        caminho, transf = caminhos[0]
        return {"caminho": caminho, **({"transforma": transf} if transf else {})}

    def restricoes(self, chave, valor, alvo):
        """Chave de topo (classe/acao/resultado/fonte) e valor -> {caminho: valor} no alvo, ou None."""
        k = "udm" if alvo == "yaral" else "datadog"
        if chave == "acao":
            spec = (self.cat.get("acoes") or {}).get(f"{self.classe}.{valor}")
            return (spec or {}).get(k)
        if chave == "resultado":
            return ((self.cat.get("resultados") or {}).get(str(valor)) or {}).get(k)
        if chave == "classe":
            spec = (self.cat.get("classes") or {}).get(str(valor)) or {}
            if alvo == "yaral":
                return {"metadata.event_type": spec["udm"]} if spec.get("udm") else None
            return spec.get("datadog")
        if chave == "fonte":
            f = ((self.cat.get("fontes") or {}).get(str(valor)) or {}).get(k)
            if not f:
                return None
            return {"metadata.log_type": f} if alvo == "yaral" else {"source": f}
        return None


def campos_da_regra(regra, compilada):
    usados = []
    for alts in compilada["selecoes"].values():
        for alt in alts:
            for campo, op, _todos, valores in alt:
                usados.append((campo, op, valores))
    agg = compilada.get("agregacao")
    if agg:
        for c in ([agg["campo"]] if agg["campo"] else []) + agg["por"]:
            usados.append((c, "agrupa", []))
    return usados


def g3(regra, compilada):
    """Devolve (resultado, detalhes, avisos, tabela_traducao)."""
    cat = carregar_catalogo()
    if cat is None:
        return ("nao-verificado(sem-catalogo)", ["knowledge/curado/deteccao/campos.yaml ausente"], [], {})
    tr = Tradutor(regra, cat)
    alvos = regra.get("alvos") or ["yaral", "datadog"]
    erros, avisos, tabela = [], [], {}
    classe = tr.classe
    for alvo, (mapa, nome) in tr.mapas.items():
        if mapa and mapa.get("_erro"):
            avisos.append(f"mapa {nome} ilegível: tradução não conferida contra ele")
    # valores de topo
    valores_topo = [("classe", classe, "logsource")] + ([("acao", tr.acao, "logsource")] if (
        regra.get("logsource") or {}).get("acao") else []) + ([("fonte", (regra.get("logsource") or {}).get("fonte"),
                                                                "logsource")] if (regra.get("logsource") or {}).get(
        "fonte") else [])
    for campo, op, valores in campos_da_regra(regra, compilada):
        if campo in CHAVES_TOPO:
            if op not in ("eq",):
                erros.append(f"{campo}: chave de topo só aceita igualdade (in), não '{op}'")
            for v in valores:
                valores_topo.append((campo, v, "selecao"))
            continue
        origem, spec = tr.entrada(campo)
        if origem is None:
            erros.append(f"campo fora do catálogo: {campo} (nem em evento.CAMPOS nem em campos.yaml)")
            continue
        if campo not in CAMPOS:
            avisos.append(f"{campo}: extensão local fora de evento.CAMPOS ({origem}); pedir inclusão na fundação")
        tipo = tr.tipo(campo)
        if op in ("gte", "lte") and tipo != "numero":
            erros.append(f"{campo}|{op}: campo do tipo {tipo}, comparação numérica não se aplica")
        if op in ("contains", "startswith", "endswith", "re") and tipo == "numero":
            erros.append(f"{campo}|{op}: campo numérico não aceita operador de texto")
        linha = {"tipo": tipo}
        for alvo in alvos:
            if alvo == "yaral":
                u = tr.udm(campo)
                if not u:
                    erros.append(f"{campo}: sem tradução para UDM")
                    continue
                if not UDM_RX.match(u["caminho"]) or u["caminho"].split(".")[0] not in UDM_RAIZES:
                    erros.append(f"{campo}: caminho UDM malformado {u['caminho']!r}")
                if u.get("transforma") == "basename" and op == "re":
                    erros.append(f"{campo}|re: regex sobre nome (basename) não é traduzível para o caminho UDM; "
                                 "use processo.caminho com re ou endswith")
                linha["udm"] = u["caminho"] + (" (basename)" if u.get("transforma") else "")
                mapa, nome = tr.mapas["yaral"]
                cps = _caminhos_do_mapa((mapa.get("campos") or {}).get(campo), "yaral") if (
                    mapa and not mapa.get("_erro")) else []
                if cps:
                    if u["caminho"] not in [c for c, _ in cps]:
                        avisos.append(f"{campo}: tabela traduz para {u['caminho']}, mas {nome} lê de "
                                      f"{[c for c, _ in cps]}")
            else:
                d = tr.datadog(campo)
                if not d:
                    erros.append(f"{campo}: sem tradução para Datadog")
                    continue
                if not DD_RX.match(d["atributo"]):
                    erros.append(f"{campo}: atributo Datadog malformado {d['atributo']!r}")
                linha["datadog"] = d["atributo"]
                linha["datadog_origem"] = d.get("origem")
                mapa, nome = tr.mapas["datadog"]
                cps = _caminhos_do_mapa((mapa.get("campos") or {}).get(campo), "datadog") if (
                    mapa and not mapa.get("_erro")) else []
                if cps and d["atributo"] not in [c for c, _ in cps]:
                    avisos.append(f"{campo}: tabela traduz para {d['atributo']}, mas {nome} lê de "
                                  f"{[c for c, _ in cps]}")
        tabela[campo] = linha
    for (alvo, campo), nome in sorted(tr.derivados.items()):
        avisos.append(f"{campo}: tradução para {alvo} derivada de {nome} (ausente em campos.yaml)")
    for chave, valor, onde in valores_topo:
        if chave == "classe" and valor not in CLASSES:
            erros.append(f"classe fora de {CLASSES}: {valor!r}")
        if chave == "resultado" and valor not in RESULTADOS:
            erros.append(f"resultado fora de {RESULTADOS}: {valor!r}")
        if chave == "acao" and valor not in ACOES.get(classe, []):
            avisos.append(f"ação {valor!r} fora das ações sugeridas para {classe} em evento.ACOES")
        for alvo in alvos:
            if chave == "classe" and onde == "logsource":
                continue  # restrição de classe é opcional (só quando a regra não fixa a ação)
            r = tr.restricoes(chave, valor, alvo)
            if r is None:
                if chave == "fonte":
                    avisos.append(f"fonte {valor!r} sem log_type/source em campos.yaml: não vira restrição em {alvo}")
                else:
                    erros.append(f"{chave}={valor!r} ({onde}): sem tradução para {alvo} em campos.yaml")
    if "yaral" in alvos:
        avisos.append("catalogo_udm: nao-verificado(sem-udm-proto); caminhos conferidos só quanto à forma")
    dd_local = sorted(c for c, l in tabela.items() if l.get("datadog_origem") == "convencao-local")
    if dd_local and "datadog" in alvos:
        avisos.append(f"atributos Datadog por convenção local (dependem do pipeline): {dd_local}")
    erros, avisos = list(dict.fromkeys(erros)), list(dict.fromkeys(avisos))
    resultado = "reprovado" if erros else "aprovado"
    return resultado, erros or [f"{len(tabela)} campo(s) no catálogo e traduzíveis para {alvos}"], avisos, tabela
