"""Adaptador `secops` (Google SecOps / Chronicle API), somente leitura (ADR 0003; RF-11; N0).

Escrito a partir da documentação pública e testado só contra servidor mock local. Superfícies:
  busca        GET  /{v}/{instance}:udmSearch        UDM Search (filtro UDM); `limit` coagido a 10.000, sem page
                                                      token; `moreDataAvailable` sinaliza truncagem
  estatistica  GET  /{v}/{instance}:udmSearch        a mesma chamada com `match:`/`outcome:` (stats YARA-L 2.0 de
                                                      busca); `stats.results` colunar; `tooManyResults`
  validacao    GET  /{v}/{instance}:validateQuery    `rawQuery`, `dialect=DIALECT_UDM_SEARCH`
  descoberta   GET  /{v}/{instance}/logTypes          catálogo (fora do roles/chronicle.viewer → `sem-permissao`)
               GET  /{v}/{instance}                   `entitlement.dataRetentionDuration` (só v1alpha)
               GET  /{v}/{instance}:findUdmFieldValues  lookup de valores (só leitura)
Regras YARA-L (`rule … { meta: events: condition: }`) são recusadas: o harness não cria, testa nem publica regra.
A forma comum (`{"filtro": …}`) é traduzida para UDM Search pelo mapa `secops-udm` (`traducao.py`); o texto traduzido
é a `consulta_efetiva`, e o que não tem tradução exata é erro de validação.

Configuração (só pelo ambiente; nada disto entra em `cases/`):
  SECOPS_ACCESS_TOKEN   token OAuth de acesso (ou `gcloud=True`, que roda `gcloud auth print-access-token`)
  SECOPS_PROJECT        projeto GCP da instância
  SECOPS_REGION         região/location (ex.: us, europe, southamerica-east1)
  SECOPS_INSTANCE       ID da instância (customer ID)
  SECOPS_BASE_URL       opcional; padrão https://chronicle.<região>.rep.googleapis.com (mock: http://127.0.0.1:…)
  SECOPS_API_VERSION    opcional; padrão v1alpha
"""
import os
import re
import subprocess

from .base import Fonte, _coleta, checar_balanceado, dias, traduzir_comum
from .http import Cliente, classificar, mensagem_erro

DOC = {
    "udmSearch": "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances/udmSearch",
    "stats": "https://docs.cloud.google.com/chronicle/docs/investigation/statistics-aggregations-in-udm-search",
    "limites": "https://docs.cloud.google.com/chronicle/docs/investigation/udm-search",
    "metodos": "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1alpha/projects.locations.instances",
    "iam": "https://docs.cloud.google.com/iam/docs/roles-permissions/chronicle",
    "logTypes": "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.logTypes",
    "pesquisa": "https://github.com/Pettigrul/CTI/issues/5",
}
RX_REGRA = re.compile(r"(^\s*rule\s+[\w-]+\s*\{)|(^\s*(meta|events|condition|options)\s*:)", re.M)
RX_STATS = re.compile(r"(?m)^\s*(match|outcome)\s*:")


def valor_google(v):
    """{"int64Val": "5"} | {"stringVal": "x"} | {"list": {"values": [...]}} ... -> valor Python."""
    if not isinstance(v, dict):
        return v
    if "value" in v and isinstance(v["value"], dict):
        v = v["value"]
    if "list" in v:
        return [valor_google(x) for x in (v["list"] or {}).get("values", [])]
    for k in ("int64Val", "uint64Val"):
        if k in v:
            return int(v[k])
    for k in ("doubleVal", "floatVal"):
        if k in v:
            return float(v[k])
    for k in ("stringVal", "timestampVal", "boolVal", "bytesVal", "dateVal", "protoVal"):
        if k in v:
            return v[k]
    return None if not v else v


def stats_linhas(stats):
    """Formato colunar de `stats.results` -> lista de linhas {coluna: valor}."""
    cols = stats.get("results") or []
    n = max((len(c.get("values") or []) for c in cols), default=0)
    return [{c.get("column"): valor_google((c.get("values") or [None] * n)[i] if i < len(c.get("values") or [])
                                           else None) for c in cols} for i in range(n)]


class FonteSecOps(Fonte):
    nome = "secops"
    plataforma = "google-secops"
    mapa_padrao = "secops-udm"
    VARIAVEIS = ("SECOPS_ACCESS_TOKEN", "SECOPS_PROJECT", "SECOPS_REGION", "SECOPS_INSTANCE", "SECOPS_BASE_URL",
                 "SECOPS_API_VERSION")
    REFERENCIAS = tuple(DOC.values())
    SUPERFICIES = (
        {"id": "busca", "endpoint": "GET :udmSearch", "dialetos": ["udm-search"], "max_linhas": 10000,
         "janela_max_dias": 90, "paginacao": False, "truncagem": "moreDataAvailable (sem page token: estreitar a janela)",
         "validacao": "disponivel (:validateQuery)", "assincrono": False,
         "cota": "2.000 consultas/h por API; 429 RESOURCE_EXHAUSTED com google.rpc.QuotaFailure",
         "latencia": "UDM 2–15 min após ingestão", "estado": "nao-verificado",
         "origem": {"tipo": "manifesto-estatico", "url": [DOC["udmSearch"], DOC["limites"]], "data": "2026-11-27"}},
        {"id": "estatistica", "endpoint": "GET :udmSearch (match:/outcome:)", "dialetos": ["yl2-stats"],
         "max_linhas": 10000, "janela_max_dias": 90, "paginacao": False, "truncagem": "stats.tooManyResults",
         "validacao": "disponivel (:validateQuery)", "assincrono": False,
         "cota": "120 consultas de stats/h por tenant",
         "latencia": "estatística só depois do processamento da ingestão (MCP local afirma ~2 h)",
         "funcoes": ["array", "array_distinct", "avg", "count", "count_distinct", "earliest", "latest", "max", "min",
                     "stddev", "sum"],
         "estado": "nao-verificado",
         "origem": {"tipo": "manifesto-estatico", "url": [DOC["stats"]], "data": "2026-11-27"}},
    )

    def __init__(self, gcloud=False, base_url=None, projeto=None, regiao=None, instancia=None, versao_api=None,
                 timeout=60, **kw):
        super().__init__(**kw)
        env = os.environ
        self.projeto = projeto or env.get("SECOPS_PROJECT")
        self.regiao = regiao or env.get("SECOPS_REGION") or "us"
        self.instancia = instancia or env.get("SECOPS_INSTANCE")
        self.versao_api = versao_api or env.get("SECOPS_API_VERSION") or "v1alpha"
        self.base_url = base_url or env.get("SECOPS_BASE_URL") or f"https://chronicle.{self.regiao}.rep.googleapis.com"
        self.gcloud = gcloud
        self.timeout = timeout
        self._token = None

    # ------------------------------------------------------------ credencial e cliente
    def _obter_token(self):
        if self._token is None:
            self._token = os.environ.get("SECOPS_ACCESS_TOKEN") or None
            if not self._token and self.gcloud:
                try:
                    r = subprocess.run(["gcloud", "auth", "print-access-token"], capture_output=True, text=True,
                                       timeout=30, check=False)
                    self._token = r.stdout.strip() or None if r.returncode == 0 else None
                except (OSError, subprocess.TimeoutExpired):
                    self._token = None
        return self._token

    def _credencial(self):
        falta = [n for n, v in (("SECOPS_PROJECT", self.projeto), ("SECOPS_INSTANCE", self.instancia)) if not v]
        if not self._obter_token():
            falta.insert(0, "SECOPS_ACCESS_TOKEN (ou --gcloud)")
        return f"sem credencial/configuração no ambiente: {', '.join(falta)}" if falta else None

    @property
    def instancia_path(self):
        return f"projects/{self.projeto}/locations/{self.regiao}/instances/{self.instancia}"

    def allowlist(self):
        p = re.escape(f"/{self.versao_api}/{self.instancia_path}")
        return [("GET", p + r":udmSearch"), ("GET", p + r":validateQuery"), ("GET", p + r"/logTypes"),
                ("GET", p), ("GET", p + r":findUdmFieldValues")]

    def _novo_cliente(self):
        self.cliente = Cliente(self.base_url, self.allowlist(),
                               cabecalhos=lambda: {"Authorization": f"Bearer {self._obter_token()}"},
                               timeout=self.timeout)
        return self.cliente

    def _get(self, sufixo, params):
        if self.cliente is None:
            self._novo_cliente()
        return self.cliente.requisitar("GET", f"/{self.versao_api}/{self.instancia_path}{sufixo}", params=params)

    # ------------------------------------------------------------ descrever
    def _descobrir(self):
        out = {}
        t = self._get("/logTypes", {"pageSize": 1000})
        est = classificar(t)
        if est == "ok":
            tipos = [x.get("name", "").rsplit("/", 1)[-1] for x in (t.json() or {}).get("logTypes", [])]
            ult = {x.get("name", "").rsplit("/", 1)[-1]: x.get("lastIngestedTime")
                   for x in (t.json() or {}).get("logTypes", []) if x.get("lastIngestedTime")}
            out["catalogo"] = {"estado": "disponivel", "origem": {"tipo": "api", "endpoint": "logTypes.list"},
                               "valor": tipos[:200]}
            if ult:
                out["presenca"] = {"estado": "parcial", "origem": {"tipo": "api", "endpoint": "logTypes.list"},
                                   "valor": ult, "nota": "lastIngestedTime: indício, não prova presença na janela"}
        else:
            out["catalogo"] = {"estado": "sem-permissao" if est == "sem-permissao" else "nao-verificado",
                               "origem": {"tipo": "api", "endpoint": "logTypes.list"},
                               "detalhe": mensagem_erro(t),
                               "nota": "chronicle.logTypes.list não está no roles/chronicle.viewer"}
        t = self._get("", None)
        if classificar(t) == "ok":
            ent = (t.json() or {}).get("entitlement") or {}
            out["restricao"] = {"estado": "disponivel" if ent else "parcial",
                                "origem": {"tipo": "api", "endpoint": "instances.get (v1alpha)"},
                                "valor": {k: ent.get(k) for k in ("packageTier", "dataRetentionDuration") if k in ent}}
        else:
            out["restricao"] = {"estado": "sem-permissao" if classificar(t) == "sem-permissao" else "nao-verificado",
                                "origem": {"tipo": "api", "endpoint": "instances.get"}}
        return out

    # ------------------------------------------------------------ validar
    def _validar(self, c, v):
        if c.get("forma") == "comum" and not traduzir_comum(self, c, v, "secops"):
            return
        texto = (c.get("texto") or "").strip()
        v["consulta_efetiva"] = texto[:4000]
        if c.get("forma") not in ("nativa", "comum"):
            v["erros"].append(f"forma de consulta desconhecida: {c.get('forma')!r} (nativa ou comum)")
            return
        if not texto:
            v["erros"].append("consulta vazia")
            return
        if RX_REGRA.search(texto):
            v["erros"].append("isto é uma regra YARA-L (rule/meta/events/condition), não uma busca: o harness não "
                              "cria, testa nem publica regra (N0). Use a forma de busca: filtro + match/outcome")
            return
        stats = bool(RX_STATS.search(texto))
        v["dialeto"] = "yl2-stats" if stats else "udm-search"
        v["superficie"] = "estatistica" if stats else "busca"
        v["contavel"] = not stats
        if stats and not re.search(r"(?m)^\s*outcome\s*:", texto):
            v["erros"].append("busca estatística exige a seção outcome:")
        v["erros"].extend(checar_balanceado(texto))
        if not c.get("janela"):
            v["erros"].append("janela obrigatória (--janela de/ate em ISO 8601): a API exige tempo absoluto")
        elif stats:
            from datetime import datetime, timezone
            fim = datetime.fromisoformat(c["janela"]["ate"].replace("Z", "+00:00"))
            if (datetime.now(timezone.utc) - fim).total_seconds() < 7200:
                v["avisos"].append("janela termina há menos de 2 h: a estatística pode subcontar eventos recentes")
        if c.get("janela") and dias(c["janela"]) > 30:
            v["avisos"].append("janela acima de ~30 dias: eventos recentes podem demorar a aparecer")
        if len(texto) > 4000:
            v["avisos"].append("consulta longa (>4.000 caracteres)")

    def _validar_remoto(self, c, v):
        falta = self._credencial()
        if falta:
            v["avisos"].append(f"validação remota não feita: {falta}")
            return
        t = self._get(":validateQuery", {"rawQuery": c["texto"], "dialect": "DIALECT_UDM_SEARCH",
                                         "allowUnreplacedPlaceholders": "false"})
        est = classificar(t)
        j = t.json() or {}
        if est == "ok" and j.get("isValid", True) is not False:
            v["validacao_remota"] = {"isValid": True, "queryType": j.get("queryType")}
        elif est in ("ok", "sintaxe"):
            v["erros"].append(f"validateQuery: {j.get('validationMessage') or mensagem_erro(t)}")
        else:
            v["avisos"].append(f"validação remota indisponível ({est}): {mensagem_erro(t)}")

    # ------------------------------------------------------------ executar
    def _janela_params(self, c):
        return {"timeRange.startTime": c["janela"]["de"], "timeRange.endTime": c["janela"]["ate"]}

    def _falha(self, t, **kw):
        est = classificar(t)
        cota = {**(t.cota() or {}), **(_quota_google(t) or {})} or None
        return _coleta(estado=est, detalhe=mensagem_erro(t), cota=cota, **kw)

    def _contar(self, c, v):
        if self.cliente is None:
            self._novo_cliente()
        q = f"{c['texto']}\noutcome:\n    $n = count(metadata.id)"
        t = self._get(":udmSearch", {"query": q, **self._janela_params(c), "limit": 1})
        if classificar(t) != "ok":
            return self._falha(t)
        linhas = stats_linhas((t.json() or {}).get("stats") or {})
        n = linhas[0].get("n") if linhas else 0
        return _coleta(n=int(n or 0), exato=True)

    def _buscar(self, c, v, teto):
        if self.cliente is None:
            self._novo_cliente()
        t = self._get(":udmSearch", {"query": c["texto"], **self._janela_params(c), "limit": teto})
        if classificar(t) != "ok":
            return self._falha(t)
        j = t.json() or {}
        if v["dialeto"] == "yl2-stats":
            stats = j.get("stats") or {}
            linhas = stats_linhas(stats)
            trunc = bool(stats.get("tooManyResults")) or len(linhas) >= teto
            av = ["estatística truncada: um top-N não é a lista completa"] if trunc else []
            return _coleta(linhas=linhas, truncado=trunc, avisos=av)
        eventos = j.get("events") or []
        regs = [e.get("udm", e) for e in eventos]
        trunc = bool(j.get("moreDataAvailable")) or len(regs) > teto
        av = ["moreDataAvailable: udmSearch não tem page token; estreite a janela para ver o resto"] if trunc else []
        return _coleta(registros=regs[:teto], truncado=trunc, avisos=av)


def _quota_google(t):
    j = t.json() or {}
    det = (j.get("error") or {}).get("details") if isinstance(j, dict) else None
    if t.status == 429 or det:
        q = [d for d in (det or []) if "QuotaFailure" in str(d.get("@type", ""))]
        return {"status": (j.get("error") or {}).get("status"), "quota_failure": q[:3]} if (q or t.status == 429) \
            else None
    return None
