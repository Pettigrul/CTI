"""Ledger do caso: `cases/<id>/ledger.jsonl`, append-only (ADR 0008; contratos.md §2 e §5).

- ID curto alocado sob `flock`, cadeia de hash `prev` (NF-05).
- N1 (dado malformado): recusado sem override.
- N2 (julgamento na gravação): recusado com motivo; com `override` grava `decisao{tipo: override}` antes
  do registro, e o registro aponta para ela.
- Correção é registro novo (`correcao.supersede`), nunca edição.
"""
import fcntl
import hashlib
import json
import os
import re
from pathlib import Path

from . import agora, forma_estado, vocab

TIPOS = ("linha", "hipotese", "passo", "resultado", "evidencia", "afirmacao", "lacuna", "transicao", "decisao",
         "correcao", "artefato")
RESERVADOS = {"id", "tipo", "ts", "autor", "gravado_por", "prev"}
OBRIGATORIOS = {
    "linha": ["titulo", "capacidade", "finalidade", "escopo"],
    "hipotese": ["linha", "texto", "prediz", "refuta_se"],
    "passo": ["linha", "proposito"],
    "resultado": ["passo", "execucao", "observacao", "cobertura"],
    "evidencia": ["fonte", "consulta", "coletado_em", "raw_sha256"],
    "afirmacao": ["texto", "base", "confianca", "sustentada_por"],
    "lacuna": ["classe", "texto", "dados_que_fechariam"],
    "transicao": ["alvo", "de", "para", "motivo"],
    "decisao": ["texto"],
    "correcao": ["supersede", "motivo"],
    "artefato": ["tipo_artefato", "caminho", "sha256"],
}
OBRIGATORIOS_REVISAO = ["revisa", "parecer", "entrada", "performer"]
# Campos que referenciam outros registros do ledger.
REFS = {"linha": ["deriva_de"], "hipotese": ["linha", "deriva_de"], "passo": ["linha", "testa", "pai", "refina",
                                                                            "motivado_por"],
        "resultado": ["passo", "evidencias", "avalia"], "afirmacao": ["sustentada_por", "linha", "revisa",
                                                                      "avalia_hipoteses", "entrada"],
        "lacuna": ["linha"], "transicao": ["alvo"], "correcao": ["supersede"], "decisao": ["alvo"],
        "artefato": ["derivado_de"]}
SO_FERRAMENTA = {"resultado", "evidencia"}
AUTOR_RX = re.compile(r"^(agente:(investigador|executor#\d+|contestador#\d+|verificador|revisor-deteccao)"
                      r"|especialista:[\w.@-]+|ferramenta:[\w.@-]+|legado)$")
# Matriz papel × tipo (R-A5). O especialista grava qualquer tipo.
MATRIZ = {
    "ferramenta": {"resultado", "evidencia", "artefato", "lacuna", "decisao"},
    "agente:investigador": {"linha", "hipotese", "passo", "afirmacao", "lacuna", "transicao", "decisao", "correcao",
                            "artefato"},
    "revisor": {"afirmacao", "artefato"},
}
REF_EXTERNA = re.compile(r"^(kb:|https?://|[\w.-]+/[LHPXEAGTDCR]-\d{4}$|AB-\d{4}$|DET-\d{3}$)")
ID_RX = re.compile(r"^[LHPXEAGTDCR]-\d{4}$")


class Recusado(Exception):
    """Registro recusado. `nivel` é N1 (malformado) ou N2 (julgamento, aceita override)."""

    def __init__(self, msg, nivel="N1", regras=()):
        super().__init__(msg)
        self.nivel, self.regras = nivel, list(regras)


def normalizar_autor(autor):
    apelidos = {None: "agente:investigador", "": "agente:investigador", "agente": "agente:investigador",
                "especialista": "especialista:operador"}
    a = apelidos.get(autor, autor)
    if not AUTOR_RX.match(a):
        raise Recusado(f"autor fora do formato canônico: {autor!r} (ex.: agente:investigador, ferramenta:motorctl, "
                       "especialista:<id>)")
    return a


def papel_de(autor):
    if autor.startswith("ferramenta:"):
        return "ferramenta"
    if autor.startswith("especialista:") or autor == "legado":
        return "especialista"
    if autor.startswith(("agente:contestador", "agente:verificador", "agente:revisor-deteccao")):
        return "revisor"
    if autor.startswith("agente:executor"):
        return "executor"
    return "agente:investigador"


def _hash(registro):
    return hashlib.sha256(json.dumps(registro, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:16]


def _refs(valor):
    if valor is None:
        return []
    return [v for v in (valor if isinstance(valor, list) else [valor]) if isinstance(v, str)]


class Ledger:
    def __init__(self, caso_dir):
        self.dir = Path(caso_dir)
        self.path = self.dir / "ledger.jsonl"

    # ---------- leitura ----------
    def existe(self):
        return self.path.exists()

    def ler(self):
        if not self.path.exists():
            return []
        return [json.loads(x) for x in self.path.read_text(encoding="utf-8").split("\n") if x.strip()]  # não splitlines: U+2028 é válido dentro do JSON

    def head(self):
        regs = self.ler()
        return regs[-1]["id"] if regs else None

    def head_hash(self):
        regs = self.ler()
        return _hash(regs[-1]) if regs else None

    def por_id(self):
        return {r["id"]: r for r in self.ler()}

    def estado(self, registros=None):
        """Estado vigente: aplica correções (campos de `registro`) e transições (`status`)."""
        regs = self.ler() if registros is None else registros
        vig = {}
        for r in regs:
            if r["tipo"] == "correcao":
                alvo = vig.get(r["supersede"])
                if alvo is not None:
                    novo = {**alvo, **(r.get("registro") or {}), "_corrigido_por": r["id"], "_motivo": r["motivo"]}
                    vig[r["supersede"]] = novo
            elif r["tipo"] == "transicao" and r["alvo"] in vig:
                vig[r["alvo"]] = {**vig[r["alvo"]], "status": r["para"], "_transicao": r["id"]}
            vig.setdefault(r["id"], r)
        return vig

    def do_tipo(self, tipo, vigente=True, **filtros):
        regs = self.estado().values() if vigente else self.ler()
        out = [r for r in regs if r["tipo"] == tipo]
        for k, v in filtros.items():
            out = [r for r in out if r.get(k) == v]
        return out

    def verificar_cadeia(self):
        """Devolve (ok, mensagem)."""
        ant = None
        regs = self.ler()
        ids = set()
        for r in regs:
            esperado = _hash(ant) if ant else None
            if r.get("prev") != esperado:
                return False, f"cadeia quebrada em {r['id']}"
            if r["id"] in ids:
                return False, f"id duplicado {r['id']}"
            ids.add(r["id"])
            ant = r
        return True, f"cadeia íntegra ({len(regs)} registros)"

    # ---------- validação ----------
    def _validar_forma(self, tipo, corpo, autor, por):
        if tipo not in TIPOS:
            raise Recusado(f"tipo desconhecido: {tipo}")
        reservados = RESERVADOS & set(corpo)
        if reservados:
            raise Recusado(f"campos reservados no corpo: {sorted(reservados)}")
        obrig = OBRIGATORIOS[tipo] + (OBRIGATORIOS_REVISAO if tipo == "afirmacao" and "revisa" in corpo else [])
        if tipo == "afirmacao" and "revisa" in corpo:
            obrig = [c for c in obrig if c not in ("base", "confianca", "sustentada_por")]
        falta = [c for c in obrig if corpo.get(c) in (None, "", [], {})]
        if falta:
            raise Recusado(f"{tipo}: faltam campos obrigatórios {falta}")
        papel = papel_de(autor)
        if tipo in SO_FERRAMENTA and por not in ("ferramenta", "legado"):
            raise Recusado(f"{tipo} só é gravado por ferramenta (autocaptura ou `cases.py evidencia`)")
        if papel == "executor":
            raise Recusado("o executor não grava direto: a autocaptura grava como ferramenta:* com performer.papel")
        if papel in MATRIZ and tipo not in MATRIZ[papel]:
            raise Recusado(f"R-A5: {autor} não grava {tipo}")
        if papel == "revisor" and tipo == "afirmacao" and "revisa" not in corpo:
            raise Recusado("R-A5: revisor só grava afirmação de revisão (com `revisa`)")
        if tipo == "decisao" and corpo.get("tipo_decisao") == "atestacao" and papel != "especialista":
            raise Recusado("atestação é do especialista (R-V10)")
        self._validar_enums(tipo, corpo)

    def _validar_enums(self, tipo, corpo):
        def em(valor, chave, campo):
            permitidos = vocab(chave) or []
            base, _ = forma_estado(valor)
            if base not in permitidos:
                raise Recusado(f"{tipo}.{campo}: {valor!r} fora de {permitidos}")

        if tipo == "afirmacao" and "revisa" not in corpo:
            em(corpo["base"], "eixos.base", "base")
            em(corpo["confianca"], "eixos.confianca", "confianca")
            if corpo.get("avaliacao"):
                em(corpo["avaliacao"], "eixos.avaliacao_atividade", "avaliacao")
        if tipo == "afirmacao" and "revisa" in corpo:
            em(corpo["parecer"], "ledger.parecer", "parecer")
        if tipo == "lacuna":
            em(corpo["classe"], "ledger.classes_lacuna", "classe")
        if tipo == "resultado":
            em(corpo["execucao"], "eixos.execucao", "execucao")
            em(corpo["observacao"], "eixos.observacao", "observacao")
            em(corpo["cobertura"], "eixos.cobertura", "cobertura")
        if tipo == "decisao" and corpo.get("tipo_decisao"):
            em(corpo["tipo_decisao"], "ledger.tipos_decisao", "tipo_decisao")
            if corpo["tipo_decisao"] == "override" and not corpo.get("regras"):
                raise Recusado("decisao de override exige `regras[]`")
        if tipo == "artefato":
            em(corpo["tipo_artefato"], "ledger.tipos_artefato", "tipo_artefato")
        if tipo == "linha" and not re.match(r"^C\d{1,2}$", str(corpo["capacidade"])):
            raise Recusado(f"linha.capacidade deve ser Cn (catálogo C1–C15): {corpo['capacidade']!r}")
        if tipo == "linha" and not isinstance(corpo["escopo"], dict):
            raise Recusado("linha.escopo deve ser objeto {entidades, terreno, janela, denominador}")
        if tipo == "hipotese":
            for c in ("prediz", "refuta_se"):
                if not isinstance(corpo[c], list):
                    corpo[c] = [corpo[c]]
            if corpo.get("papel"):
                em(corpo["papel"], "eixos.papel_hipotese", "papel")
        if tipo == "passo" and corpo.get("pivo") and not corpo.get("motivado_por"):
            raise Recusado("passo com `pivo` exige `motivado_por` (E/A/D que motivou o pivô)")

    def _validar_refs(self, tipo, corpo, ids):
        for campo in REFS.get(tipo, []):
            for ref in _refs(corpo.get(campo)):
                if ref in ids or REF_EXTERNA.match(ref):
                    continue
                if campo == "sustentada_por" and ref.startswith("raw/"):
                    continue
                raise Recusado(f"{tipo}.{campo}: referência inexistente {ref}")

    def _regras_n2(self, tipo, corpo, vig):
        """Regras de julgamento na gravação (N2). Devolve a lista de violações."""
        v = []
        if tipo == "afirmacao" and "revisa" not in corpo:
            base, _ = forma_estado(corpo["base"])
            conf = corpo["confianca"]
            ordem = vocab("eixos.confianca")
            teto = vocab("ledger.teto_confianca").get(base)
            if teto and ordem.index(conf) > ordem.index(teto):
                if not (base in ("correlacao-entidade", "inferencia") and conf == "confirmado"
                        and self._fontes_independentes(corpo["sustentada_por"], vig) >= 2):
                    v.append(f"R-V6: confiança {conf} acima do teto de {base} ({teto})")
            rel = (corpo.get("relacao") or {}).get("rel")
            if rel in vocab("ledger.relacoes_causais") and base != "relacao-comprovada":
                v.append(f"R-V5: relação causal '{rel}' com base {base}; proximidade temporal não sustenta causa")
            if base == "relacao-comprovada" and not (corpo.get("relacao") or {}).get("mecanismo"):
                v.append("R-G1: relacao-comprovada sem `relacao.mecanismo`")
        if tipo == "transicao":
            alvo = vig.get(corpo["alvo"], {})
            desfecho = corpo.get("desfecho") or {}
            veredito, _ = forma_estado(desfecho.get("veredito"))
            if alvo.get("tipo") == "linha" and veredito == "nao-observado-no-escopo":
                res = [r for r in vig.values() if r["tipo"] == "resultado"
                       and vig.get(r["passo"], {}).get("linha") == alvo["id"]]
                if not any(forma_estado(r["cobertura"])[0] == "verificada" and r["observacao"] == "nao-observado"
                           for r in res):
                    v.append("negativa sem cobertura verificada (spec §8, R-V2): nenhum resultado nao-observado com "
                             "cobertura verificada na linha")
            if alvo.get("tipo") == "hipotese" and forma_estado(corpo["para"])[0] == "sustentada":
                irmas = [h for h in vig.values() if h["tipo"] == "hipotese" and h.get("linha") == alvo.get("linha")
                         and h["id"] != alvo["id"]]
                testadas = [h for h in irmas if forma_estado(h.get("status", "aberta"))[0] != "aberta"]
                if not testadas:
                    v.append("R-V8: hipótese sustentada sem alternativa testada na mesma linha")
        return v

    def _fontes_independentes(self, refs, vig):
        fontes = set()
        for ref in _refs(refs):
            r = vig.get(ref, {})
            if r.get("tipo") == "evidencia":
                fontes.add(r.get("fonte"))
            elif ref.startswith(("http", "kb:")):
                fontes.add(ref.split("/")[2] if ref.startswith("http") else ref)
        return len(fontes)

    # ---------- escrita ----------
    def acrescentar(self, tipo, corpo, autor=None, por=None, override=None):
        """Valida e grava. Devolve o registro gravado (ou o último, se houver override: [decisao, registro])."""
        corpo = dict(corpo)
        autor = normalizar_autor(autor)
        if por is None:
            por = "ferramenta" if autor.startswith("ferramenta:") else ("legado" if autor == "legado" else "cli")
        self._validar_forma(tipo, corpo, autor, por)
        self.dir.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a+", encoding="utf-8") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                f.seek(0)
                regs = [json.loads(x) for x in f.read().split("\n") if x.strip()]  # não splitlines: U+2028 é válido dentro do JSON
                ids = {r["id"] for r in regs}
                self._validar_refs(tipo, corpo, ids)
                vig = self.estado(regs)
                viol = self._regras_n2(tipo, corpo, vig)
                gravados = []
                if viol:
                    if not override:
                        raise Recusado("; ".join(viol) + ". Para seguir assim: --override \"<justificativa>\"",
                                       nivel="N2", regras=viol)
                    d = self._novo(regs, "decisao", {"tipo_decisao": "override", "regras": viol, "justificativa": override,
                                                     "texto": f"override de {tipo}: {override}"}, autor, por)
                    regs.append(d)
                    gravados.append(d)
                    corpo["override"] = d["id"]
                r = self._novo(regs, tipo, corpo, autor, por)
                gravados.append(r)
                f.seek(0, os.SEEK_END)
                for g in gravados:
                    f.write(json.dumps(g, ensure_ascii=False) + "\n")
                f.flush()
                os.fsync(f.fileno())
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)
        return r

    def _novo(self, regs, tipo, corpo, autor, por):
        pre = vocab("ledger.prefixos")[tipo]
        n = 1 + max([int(x["id"].split("-")[1]) for x in regs if x["id"].startswith(pre + "-")] or [0])
        r = {"id": f"{pre}-{n:04d}", "tipo": tipo, "ts": agora(), "autor": autor, "gravado_por": por, **corpo}
        r["prev"] = _hash(regs[-1]) if regs else None
        return r


# ---------- brutos ----------
def gravar_bruto(caso_dir, conteudo, ext="json", classe="externo"):
    """Grava o bruto por sha256. classe: externo (raw/, no git), interno (raw/interno/) ou telemetria."""
    if isinstance(conteudo, str):
        conteudo = conteudo.encode("utf-8")
    sha = hashlib.sha256(conteudo).hexdigest()
    sub = {"externo": "raw", "interno": "raw/interno", "telemetria": "raw/telemetria"}[classe]
    destino = Path(caso_dir) / sub / f"{sha}.{ext.lstrip('.')}"
    destino.parent.mkdir(parents=True, exist_ok=True)
    if not destino.exists():
        destino.write_bytes(conteudo)
    return sha, str(destino.relative_to(caso_dir))


def sha256_arquivo(caminho):
    h = hashlib.sha256()
    with open(caminho, "rb") as f:
        for bloco in iter(lambda: f.read(1 << 20), b""):
            h.update(bloco)
    return h.hexdigest()


def registrar_evidencia(caso_dir, fonte, consulta, conteudo=None, arquivo=None, ext="json", classe="externo",
                        resumo="", ferramenta="ferramenta:cases", **extra):
    """Caminho universal de autocaptura: grava o bruto e o registro `evidencia`."""
    if arquivo is not None:
        conteudo = Path(arquivo).read_bytes()
        ext = Path(arquivo).suffix.lstrip(".") or ext
    sha, ref = gravar_bruto(caso_dir, conteudo, ext, classe)
    corpo = {"fonte": fonte, "consulta": consulta, "coletado_em": agora(), "raw_sha256": sha, "raw_ref": ref,
             "resumo": resumo, **extra}
    return Ledger(caso_dir).acrescentar("evidencia", corpo, autor=ferramenta, por="ferramenta")


LEGADO_RX = re.compile(r"^\| (E-\d{4}) \| ([^|]+) \| ([^|]+) \| `?(.+?)`? \| ([^|]*) \| `?([0-9a-f]{64})?`? \| "
                       r"`?([^`|]*)`? \|$")


def importar_legado(caso_dir):
    """Converte as linhas do evidence-log.md manual em `evidencia` gravadas por `legado`."""
    md = Path(caso_dir) / "evidence-log.md"
    led = Ledger(caso_dir)
    ja = {r.get("id_legado") for r in led.ler()}
    n = 0
    for linha in md.read_text(encoding="utf-8").splitlines():
        m = LEGADO_RX.match(linha.strip())
        if m and m[1] not in ja:
            led.acrescentar("evidencia", {"id_legado": m[1], "coletado_em": m[2].strip(), "fonte": m[3].strip(),
                                          "consulta": m[4].strip(), "resumo": m[5].strip(),
                                          "raw_sha256": m[6] or "sem-hash", "raw_ref": m[7].strip()},
                            autor="legado", por="legado")
            n += 1
    return n
