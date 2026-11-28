"""Contrato `Fonte` (ADR 0003; spec §6 "Fonte de telemetria"; contratos.md §2).

Quatro operações, todas de leitura: `descrever`, `validar`, `executar`, `amostrar`. Não há método de escrita.

`executar` faz, nesta ordem:
  1. valida (sintaxe, escopo, janela) sem tocar a rede; inválida → `resultado` `nao-executado(validacao)`;
  2. sem credencial no ambiente → `nao-executado(sem-credencial)` + `lacuna`;
  3. **COUNT-FIRST**: contagem/estatística antes de exportar linhas; zero exato não exporta nada;
  4. exporta até o teto (o menor entre o pedido, a superfície e o padrão);
  5. grava o bruto original em `raw/telemetria/<sha256>` e a `evidencia` com o envelope do ADR 0003;
  6. grava o `resultado` tipado (`completo`, `parcial(truncado|cota|timeout|sem-permissao)`, `falhou(...)`)
     com autor `ferramenta:fonte-<adaptador>`; a cobertura inicial nunca é `verificada` (só a sonda verifica);
  7. falha de fonte vira `lacuna` (classe `lacuna-telemetria`, com motivo). Nunca há substituição silenciosa.
"""
import hashlib
import json
import re
import time
import unicodedata
from pathlib import Path

from .. import knowledge_dir, miniyaml, vocab
from ..evento import aplicar_mapa, ev_ref, parse_ts
from ..ledger import Ledger, registrar_evidencia

CONTRATO_VERSAO = "1.0"
DATA_MANIFESTO = "2026-11-27"
MAX_LINHAS_PADRAO = 1000
CAMADAS = ("catalogo", "presenca", "schema", "restricao", "superficies", "extensoes")
ESTADOS_CAMADA = ("disponivel", "parcial", "sem-permissao", "nao-suportado", "nao-verificado")


class ConsultaInvalida(ValueError):
    pass


def tetos():
    t = vocab("motor.tetos") or {}
    return {"itens": int(t.get("itens", 20)), "bytes": int(t.get("bytes", 8192)), "valor": int(t.get("valor", 120))}


def seguro(valor, n=None):
    """Texto de log para o contexto: Cc/Cf escapados e cortado em `n` caracteres (spec §6, retorno ao contexto)."""
    n = n or tetos()["valor"]
    s = valor if isinstance(valor, str) else json.dumps(valor, ensure_ascii=False, default=str)
    s = "".join(c if unicodedata.category(c) not in ("Cc", "Cf") else f"\\u{ord(c):04x}" for c in s)
    return s if len(s) <= n else s[:n - 1] + "…"


def normalizar_janela(janela):
    """'de/ate' | {de, ate} | {inicio, fim} -> {de, ate, tz: UTC, assumida} ou None."""
    if not janela:
        return None
    if isinstance(janela, str):
        if "/" not in janela:
            raise ConsultaInvalida(f"janela deve ser 'de/ate' em ISO 8601: {janela!r}")
        de, ate = janela.split("/", 1)
    else:
        de, ate = janela.get("de", janela.get("inicio")), janela.get("ate", janela.get("fim"))
    (d, ad), (a, aa) = parse_ts(de), parse_ts(ate)
    if not d or not a:
        raise ConsultaInvalida(f"janela com data ilegível: {de!r}/{ate!r}")
    return {"de": d, "ate": a, "tz": "UTC", **({"assumida": True} if ad or aa else {})}


def dias(janela):
    from datetime import datetime
    f = lambda s: datetime.fromisoformat(s.replace("Z", "+00:00"))
    return (f(janela["ate"]) - f(janela["de"])).total_seconds() / 86400


def normalizar_consulta(consulta, janela=None, max_linhas=None):
    """Texto nativo, JSON em texto ou dict -> plano normalizado {forma, texto|filtro|corpo, dialeto, janela, max_linhas}."""
    if isinstance(consulta, str):
        s = consulta.strip()
        if s.startswith("{"):
            try:
                consulta = json.loads(s)
            except ValueError as e:
                raise ConsultaInvalida(f"consulta JSON ilegível: {e}") from None
        else:
            consulta = {"forma": "nativa", "texto": s}
    if not isinstance(consulta, dict):
        raise ConsultaInvalida("consulta deve ser texto nativo ou objeto")
    c = dict(consulta)
    if "forma" not in c:
        c["forma"] = "comum" if "filtro" in c else "nativa"
    if janela is not None:
        c["janela"] = janela
    c["janela"] = normalizar_janela(c.get("janela"))
    if max_linhas is not None:
        c["max_linhas"] = int(max_linhas)
    return c


def carregar_mapa(nome, caso_dir=None):
    """Mapa do caso (`cases/<id>/mapas/`) vence o curado (`knowledge/curado/mapas/`)."""
    for base in ([Path(caso_dir) / "mapas"] if caso_dir else []) + [knowledge_dir() / "curado" / "mapas"]:
        p = base / f"{nome}.yaml"
        if p.exists():
            return miniyaml.load(p)
    raise FileNotFoundError(f"mapa de dados inexistente: {nome}")


def traduzir_comum(fonte, c, v, plataforma):
    """Forma comum -> texto nativo em `c["texto"]` (janela estreitada por ts_de/ts_ate). Grava `v["traducao"]` e as
    ressalvas em `v["avisos"]`; o que não traduz vira erro de validação. Devolve False se não traduziu."""
    from .traducao import NaoTraduzivel, traduzir
    try:
        mapa = fonte._mapa()
        if not mapa:
            raise NaoTraduzivel(f"{fonte.nome} sem mapa de dados: a forma comum precisa do mapa para traduzir")
        t = traduzir(c, mapa, plataforma)
    except (NaoTraduzivel, FileNotFoundError, ConsultaInvalida) as e:
        v["erros"].append(f"forma comum sem tradução exata para {plataforma}: {e}")
        v["consulta_efetiva"] = json.dumps({"filtro": c.get("filtro")}, ensure_ascii=False, sort_keys=True,
                                           default=str)[:2000]
        return False
    c["texto"] = t["texto"]
    if t["janela"]:
        c["janela"] = t["janela"]
    v["traducao"] = {"de": "comum", "para": plataforma, "mapa": t["mapa"], "filtro": t["filtro"],
                     "consulta": t["texto"], "ressalvas": t["ressalvas"], "notas": t["notas"]}
    v["avisos"].extend(f"tradução: {r}" for r in t["ressalvas"])
    return True


def _coleta(**kw):
    c = {"estado": "ok", "n": None, "exato": True, "registros": [], "linhas": None, "truncado": False, "detalhe": "",
         "avisos": [], "cota": None}
    c.update(kw)
    return c


# Execução tipada por estado da coleta: (execucao, cobertura inicial, motivo da lacuna ou None).
TIPAGEM = {
    "cota": ("parcial(cota)", "desconhecida", "parcial(cota)"),
    "timeout": ("parcial(timeout)", "desconhecida", "parcial(timeout)"),
    "sem-permissao": ("parcial(sem-permissao)", "insuficiente(sem-permissao)", "insuficiente(sem-permissao)"),
    "sem-credencial": ("falhou(sem-credencial)", "desconhecida", "falhou(sem-credencial)"),
    "sintaxe": ("falhou(sintaxe)", "desconhecida", None),
    "erro": ("falhou(erro)", "desconhecida", "falhou(erro)"),
}


class Fonte:
    nome = "base"
    plataforma = None
    versao = "1.0"
    mapa_padrao = None
    VARIAVEIS = ()          # nomes das variáveis de ambiente que o adaptador lê (nunca os valores)
    SUPERFICIES = ()        # manifesto estático por superfície
    REFERENCIAS = ()        # URLs da documentação pública que sustentam o manifesto

    def __init__(self, rotulo=None, fronteira="interna", principal=None, mapa=None, caso_dir=None, **config):
        self.rotulo = rotulo or self.nome
        self.fronteira, self.principal = fronteira, principal
        self.mapa_nome = mapa or self.mapa_padrao
        self.caso_dir = caso_dir
        self.config = config
        self.cliente = None

    @property
    def autor(self):
        return f"ferramenta:fonte-{self.nome}"

    # ------------------------------------------------------------------ descrever
    def superficie(self, sid):
        for s in self.SUPERFICIES:
            if s["id"] == sid:
                return s
        raise ConsultaInvalida(f"superfície inexistente em {self.nome}: {sid}")

    def camadas_estaticas(self):
        """Camadas do manifesto quando não há descoberta por API. O adaptador sobrescreve."""
        est = {"tipo": "manifesto-estatico", "url": self.REFERENCIAS[0] if self.REFERENCIAS else None,
               "data": DATA_MANIFESTO}
        return {c: {"estado": "nao-verificado", "origem": est, "data": DATA_MANIFESTO} for c in CAMADAS}

    def descrever(self, api=False):
        falta = self._credencial()
        camadas = self.camadas_estaticas()
        camadas["superficies"] = {"estado": "nao-verificado", "data": DATA_MANIFESTO,
                                  "origem": {"tipo": "manifesto-estatico", "url": list(self.REFERENCIAS),
                                             "data": DATA_MANIFESTO},
                                  "valor": [s["id"] for s in self.SUPERFICIES]}
        if api and not falta:
            camadas.update(self._descobrir())
        return {"contrato": CONTRATO_VERSAO, "fonte": self.rotulo, "adaptador": self.nome, "versao": self.versao,
                "plataforma": self.plataforma, "fronteira": self.fronteira, "principal": self.principal,
                "mapa": self.mapa_nome,
                "credencial": {"estado": "nao-disponivel" if falta else "disponivel",
                               "variaveis": list(self.VARIAVEIS), **({"falta": falta} if falta else {})},
                "camadas": camadas, "superficies": [dict(s) for s in self.SUPERFICIES],
                "somente_leitura": {"escrita": "inexistente (N0)", "allowlist": self.allowlist()}}

    def allowlist(self):
        return []

    def _descobrir(self):
        return {}

    # ------------------------------------------------------------------ validar
    def validar(self, consulta, remoto=False):
        """Sintaxe, escopo e janela antes de executar. Devolve {ok, erros, avisos, dialeto, superficie, consulta_efetiva}."""
        try:
            c = normalizar_consulta(consulta)
        except ConsultaInvalida as e:
            return {"ok": False, "erros": [str(e)], "avisos": [], "dialeto": None, "superficie": None,
                    "consulta_efetiva": str(consulta)[:2000]}
        erros, avisos = [], []
        if c.get("janela", {}) and c["janela"].get("assumida"):
            avisos.append("janela sem fuso: assumido UTC")
        v = {"ok": True, "erros": erros, "avisos": avisos, "dialeto": None, "superficie": None, "consulta_efetiva": "",
             "contavel": True}
        self._validar(c, v)
        if c.get("janela") and c["janela"]["de"] >= c["janela"]["ate"]:
            erros.append("janela vazia ou invertida (de >= ate)")
        if v["superficie"] and c.get("janela"):
            lim = self.superficie(v["superficie"]).get("janela_max_dias")
            if lim and dias(c["janela"]) > lim:
                erros.append(f"janela de {dias(c['janela']):.1f} dias acima do limite de {lim} da superfície "
                             f"{v['superficie']}: divida a janela")
        if remoto and not erros:
            self._validar_remoto(c, v)
        v["ok"] = not erros
        v["consulta"] = c
        return v

    def _validar(self, c, v):
        raise NotImplementedError

    def _validar_remoto(self, c, v):
        v["avisos"].append(f"{self.nome}: sem validação remota de leitura; validado só localmente")

    # ------------------------------------------------------------------ executar
    def _credencial(self):
        """None se pronto; senão texto dizendo quais variáveis faltam (nunca valores)."""
        return None

    def _teto(self, c, v):
        sup = self.superficie(v["superficie"]) if v["superficie"] else {}
        pedidos = [c.get("max_linhas") or MAX_LINHAS_PADRAO, sup.get("max_linhas") or 10 ** 9]
        return max(1, min(pedidos))

    def _contar(self, c, v):
        return _coleta(n=None, exato=False)

    def _buscar(self, c, v, teto):
        raise NotImplementedError

    def _bruto(self, c, v):
        """Bruto original: as trocas HTTP sem cabeçalho de autenticação. (bytes, extensão)."""
        trocas = [t.para_bruto() for t in (self.cliente.trocas if self.cliente else [])]
        doc = {"adaptador": self.nome, "versao": self.versao, "plataforma": self.plataforma,
               "consulta_efetiva": v["consulta_efetiva"], "janela": c.get("janela"), "trocas": trocas}
        return json.dumps(doc, ensure_ascii=False, sort_keys=True).encode("utf-8"), "json"

    def _mapa(self):
        return carregar_mapa(self.mapa_nome, self.caso_dir) if self.mapa_nome else None

    def _normalizar(self, registros, sha, v):
        mapa = self._mapa()
        if not mapa:
            return []
        return [aplicar_mapa(r, mapa, ev_ref(self.rotulo, sha, i)) for i, r in enumerate(registros)]

    def _fecharia(self, estado):
        return {"cota": "repetir depois do reset da cota (X-RateLimit-Reset/Retry-After) ou dividir a janela",
                "timeout": "dividir a janela ou estreitar a consulta",
                "sem-permissao": "principal com permissão de leitura sobre a fonte (papel de leitura, escopo de dados)",
                "sem-credencial": "credencial de leitura no ambiente: " + ", ".join(self.VARIAVEIS),
                "erro": "fonte acessível; repetir a consulta"}.get(estado, "repetir a consulta")

    def amostrar(self, consulta, caso_dir, passo, n=5, janela=None):
        """Amostra pequena (sem COUNT-FIRST). Grava evidência e resultado como qualquer coleta."""
        return self.executar(consulta, caso_dir, passo, janela=janela, max_linhas=n, contar=False,
                             operacao="amostrar")

    def executar(self, consulta, caso_dir, passo, janela=None, max_linhas=None, contar=True, operacao="executar"):
        t0 = time.monotonic()
        caso_dir = Path(caso_dir)
        self.caso_dir = self.caso_dir or caso_dir
        led = Ledger(caso_dir)
        vig = led.por_id()
        if vig.get(passo, {}).get("tipo") != "passo":
            raise ValueError(f"N1: passo inexistente no ledger do caso: {passo}")
        linha = vig[passo].get("linha")
        try:
            c = normalizar_consulta(consulta, janela, max_linhas)
            v = self.validar(c)
            c = v.get("consulta") or c  # o plano validado (janela completada, forma comum traduzida)
        except ConsultaInvalida as e:
            c, v = {}, {"ok": False, "erros": [str(e)], "avisos": [], "superficie": None,
                        "consulta_efetiva": str(consulta)[:2000]}
        base = {"passo": passo, "operacao": operacao, "consulta_efetiva": v["consulta_efetiva"],
                **({"superficie": v["superficie"]} if v.get("superficie") else {})}
        if not v["ok"]:
            x = led.acrescentar("resultado", {**base, "execucao": "nao-executado(validacao)",
                                              "observacao": "nao-observado", "cobertura": "desconhecida",
                                              "avisos": v["erros"]}, autor=self.autor)
            return self._saida(x, None, [], [], v["erros"], {})
        falta = self._credencial()
        if falta:
            x = led.acrescentar("resultado", {**base, "execucao": "nao-executado(sem-credencial)",
                                              "observacao": "nao-observado", "cobertura": "desconhecida",
                                              "avisos": [falta]}, autor=self.autor)
            g = self._lacuna(led, linha, passo, c, v, "falhou(sem-credencial)", falta, "sem-credencial")
            return self._saida(x, None, [g], [], [falta], {})
        teto = self._teto(c, v)
        avisos = list(v["avisos"])
        cont = self._contar(c, v) if contar and v.get("contavel", True) else None
        estado = cont["estado"] if cont else "ok"
        detalhe = cont["detalhe"] if cont else ""
        n_total = cont["n"] if cont and estado == "ok" and cont["exato"] else None
        cota = cont["cota"] if cont else None
        if cont:
            avisos += cont["avisos"]
        registros, linhas, truncado = [], None, False
        if estado == "ok" and n_total != 0:
            b = self._buscar(c, v, teto)
            estado, detalhe = b["estado"], b["detalhe"] or detalhe
            registros, linhas, truncado = b["registros"], b["linhas"], b["truncado"]
            avisos += b["avisos"]
            cota = b["cota"] or cota
            if b.get("n") is not None and n_total is None and b.get("exato"):
                n_total = b["n"]
        n_dev = len(linhas) if linhas is not None else len(registros)
        if n_total is not None and n_dev > n_total:
            avisos.append(f"contagem ({n_total}) menor que as linhas devolvidas ({n_dev}): contagem subestimada "
                          "(latência da estatística); total tratado como desconhecido")
            n_total = None
        if n_total is not None and n_total > n_dev:
            truncado = True
        bruto, ext = self._bruto(c, v)
        sha = hashlib.sha256(bruto).hexdigest()
        eventos = self._normalizar(registros, sha, v) if registros else []
        ents = self._entidades(eventos)
        execucao, cobertura, motivo = (("parcial(truncado)" if truncado else "completo"), "nao-verificada", None) \
            if estado == "ok" else TIPAGEM.get(estado, TIPAGEM["erro"])
        chamadas = len(self.cliente.trocas) if self.cliente else 1
        envelope = {"passo": passo, "superficie": v.get("superficie"), "plataforma": self.plataforma,
                    "adaptador": self.nome, "adaptador_versao": self.versao, "operacao": operacao,
                    "parametros": {"dialeto": v.get("dialeto"), "max_linhas": teto, "contar": bool(cont),
                                   **({"forma_comum": v["traducao"]} if v.get("traducao") else {})},
                    "janela": c.get("janela"), "principal": self.principal, "fronteira": self.fronteira,
                    "n_registros": n_dev, "n_linhas": n_dev, "linhas_totais": n_total, "truncado": truncado,
                    "execucao": execucao, "cota": cota, "chamadas": chamadas,
                    "transformacoes": ([f"aplicar_mapa:{self.mapa_nome}"] if eventos else []),
                    "entidades": ents[:50]}
        resumo = f"{self.rotulo} {operacao}: {execucao}, {n_dev} linha(s)" + (
            f" de {n_total}" if n_total is not None else "")
        e = registrar_evidencia(caso_dir, fonte=self.rotulo, consulta=v["consulta_efetiva"], conteudo=bruto, ext=ext,
                                classe="telemetria", resumo=resumo, ferramenta=self.autor, **envelope)
        observacao = "observado" if (n_dev or n_total) else "nao-observado"
        if detalhe and estado != "ok":
            avisos.append(f"{estado}: {detalhe}")
        x = led.acrescentar("resultado", {**base, "execucao": execucao, "observacao": observacao,
                                          "cobertura": cobertura, "evidencias": [e["id"]],
                                          "linhas_devolvidas": n_dev, "linhas_totais": n_total,
                                          "custo": {"chamadas": chamadas, "bytes": len(bruto),
                                                    "tempo_s": round(time.monotonic() - t0, 3)},
                                          **({"avisos": avisos[:20]} if avisos else {})}, autor=self.autor)
        lac = [self._lacuna(led, linha, passo, c, v, motivo, detalhe, estado)] if motivo else []
        amostra = linhas if linhas is not None else [{"ev_ref": ev["ev_ref"], "ts": ev["ts"], "classe": ev["classe"],
                                                      "acao": ev["acao"], "campos": ev["campos"]} for ev in eventos]
        return self._saida(x, e, lac, amostra, avisos, {"execucao": execucao, "observacao": observacao,
                                                       "cobertura": cobertura, "linhas_totais": n_total,
                                                       "linhas_devolvidas": n_dev, "truncado": truncado,
                                                       "raw_ref": e["raw_ref"], "raw_sha256": sha})

    def _lacuna(self, led, linha, passo, c, v, motivo, detalhe, estado):
        j = c.get("janela") if c else None
        corpo = {"classe": "lacuna-telemetria", "motivo": motivo,
                 "texto": f"{self.rotulo}: {motivo} no passo {passo}" + (f" ({seguro(detalhe, 200)})" if detalhe else ""),
                 "dados_que_fechariam": self._fecharia(estado),
                 "subescopo": {"fonte": self.rotulo, "superficie": v.get("superficie")},
                 **({"janela": f"{j['de']}/{j['ate']}"} if j else {}), **({"linha": linha} if linha else {})}
        return led.acrescentar("lacuna", corpo, autor=self.autor)["id"]

    @staticmethod
    def _entidades(eventos):
        vistos, out = set(), []
        for ev in eventos:
            for ent in ev.get("entidades", []):
                k = (ent["tipo"], ent["valor"])
                if k not in vistos:
                    vistos.add(k)
                    out.append({"tipo": ent["tipo"], "papel": ent["papel"], "valor": ent["valor"]})
        return out

    def _saida(self, x, e, lacunas, amostra, avisos, extra):
        t = tetos()
        itens = [_seguro_rec(a, t["valor"]) for a in amostra[:t["itens"]]]
        out = {"resultado": x["id"], "evidencia": e["id"] if e else None, "lacunas": lacunas,
               "execucao": x["execucao"], "observacao": x["observacao"], "cobertura": x["cobertura"], **extra,
               "avisos": [seguro(a, 300) for a in avisos[:10]],
               "dado_nao_confiavel": {"amostra": itens},
               "recorte_exibicao": {"omitidos": max(0, len(amostra) - len(itens))}}
        while len(json.dumps(out, ensure_ascii=False)) > t["bytes"] and out["dado_nao_confiavel"]["amostra"]:
            out["dado_nao_confiavel"]["amostra"].pop()
            out["recorte_exibicao"]["omitidos"] += 1
        return out


def _seguro_rec(obj, n):
    if isinstance(obj, dict):
        return {seguro(k, 60): _seguro_rec(v, n) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_seguro_rec(v, n) for v in obj[:20]]
    if isinstance(obj, (int, float, bool)) or obj is None:
        return obj
    return seguro(obj, n)


def janela_iso(j):
    return f"{j['de']}/{j['ate']}" if j else None


RX_ASPAS = re.compile(r'(?<!\\)"')


def checar_balanceado(texto):
    """Erros locais baratos: aspas e parênteses desbalanceados."""
    erros = []
    sem_str = re.sub(r'"(\\.|[^"\\])*"', '""', texto)
    if len(RX_ASPAS.findall(sem_str)) % 2:
        erros.append("aspas duplas desbalanceadas")
    prof = 0
    for ch in re.sub(r"/(\\.|[^/\\\n])*/", "//", sem_str):
        prof += {"(": 1, ")": -1}.get(ch, 0)
        if prof < 0:
            break
    if prof != 0:
        erros.append("parênteses desbalanceados")
    return erros
