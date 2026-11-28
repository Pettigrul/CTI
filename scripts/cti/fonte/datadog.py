"""Adaptador `datadog` (Logs API v2), somente leitura (ADR 0003; RF-11; N0).

Escrito a partir da documentação pública e testado só contra servidor mock local. Superfícies:
  busca     POST /api/v2/logs/events/search        Logs Search (sintaxe de busca de logs); `page.limit` ≤ 1.000,
                                                   paginação por cursor (`meta.page.after`); `meta.status` done|timeout;
                                                   `meta.warnings` (resultado pode ser parcial)
  agregacao POST /api/v2/logs/analytics/aggregate  Logs Aggregate: COUNT-FIRST (`count` total) e agregação nativa
                                                   (`dd-logs-aggregate`, `group_by` exige facet, ≤ 10.000 buckets)
  descoberta GET /api/v1/logs/config/indexes       índices, retenção, `daily_limit`, `is_rate_limited`
A forma comum (`{"filtro": …}`, com `corpo` opcional para agregar) é traduzida para a sintaxe de busca pelo mapa
`datadog-logs` (`traducao.py`); o `query` traduzido é a `consulta_efetiva`. `POST` aqui é leitura: as duas rotas de busca não alteram nada, e a allowlist recusa qualquer outra (regras,
monitores, dashboards, pipelines, índices, signals: N0). O Datadog não tem validador de busca para principal só de
leitura (validar regra exige `security_monitoring_rules_write`), então a validação é só local.

Configuração (só pelo ambiente; nada disto entra em `cases/`):
  DD_API_KEY                         chave de API (cabeçalho DD-API-KEY)
  DD_APP_KEY ou DD_APPLICATION_KEY   chave de aplicação (cabeçalho DD-APPLICATION-KEY), de um principal só leitura
  DD_SITE                            site (padrão datadoghq.com; ex.: us5.datadoghq.com, datadoghq.eu)
  DD_API_BASE_URL                    opcional; sobrepõe https://api.<DD_SITE> (mock: http://127.0.0.1:…)
"""
import json
import os

from .base import Fonte, _coleta, checar_balanceado, traduzir_comum
from .http import Cliente, classificar, mensagem_erro

DOC = {
    "search": "https://docs.datadoghq.com/api/latest/logs/#search-logs-post",
    "aggregate": "https://docs.datadoghq.com/api/latest/logs/#aggregate-events",
    "paginacao": "https://docs.datadoghq.com/logs/guide/collect-multiple-logs-with-pagination/",
    "sintaxe": "https://docs.datadoghq.com/logs/explorer/search_syntax/",
    "rate": "https://docs.datadoghq.com/api/latest/rate-limits/",
    "indexes": "https://docs.datadoghq.com/api/latest/logs-indexes/",
    "pesquisa": "https://github.com/Pettigrul/CTI/issues/5",
}
PAGINA_MAX = 1000
BUCKETS_MAX = 10000


class FonteDatadog(Fonte):
    nome = "datadog"
    plataforma = "datadog"
    mapa_padrao = "datadog-logs"
    VARIAVEIS = ("DD_API_KEY", "DD_APP_KEY", "DD_APPLICATION_KEY", "DD_SITE", "DD_API_BASE_URL")
    REFERENCIAS = tuple(DOC.values())
    SUPERFICIES = (
        {"id": "busca", "endpoint": "POST /api/v2/logs/events/search", "dialetos": ["dd-logs-search"],
         "max_linhas": 100000, "pagina_max": PAGINA_MAX, "janela_max_dias": None, "paginacao": "cursor (meta.page.after)",
         "truncagem": "teto atingido com meta.page.after presente; meta.status=timeout",
         "validacao": "nao-suportado-somente-leitura (validação local)", "assincrono": False,
         "cota": "não publicada: só cabeçalhos X-RateLimit-*; 429 quando excedida",
         "retencao": "por índice (GET /api/v1/logs/config/indexes); Flex e archives fora da busca padrão",
         "estado": "nao-verificado",
         "origem": {"tipo": "manifesto-estatico", "url": [DOC["search"], DOC["paginacao"], DOC["rate"]],
                    "data": "2026-11-27"}},
        {"id": "agregacao", "endpoint": "POST /api/v2/logs/analytics/aggregate", "dialetos": ["dd-logs-aggregate"],
         "max_linhas": BUCKETS_MAX, "janela_max_dias": None, "paginacao": False,
         "truncagem": "buckets no limite do group_by (top-N não é tudo)",
         "funcoes": ["count", "cardinality", "pc75", "pc90", "pc95", "pc98", "pc99", "sum", "min", "max", "avg",
                     "median"],
         "validacao": "nao-suportado-somente-leitura (validação local)", "assincrono": False,
         "cota": "não publicada: só cabeçalhos X-RateLimit-*", "estado": "nao-verificado",
         "origem": {"tipo": "manifesto-estatico", "url": [DOC["aggregate"]], "data": "2026-11-27"}},
    )

    def __init__(self, base_url=None, site=None, indices=None, storage_tier=None, timeout=60, **kw):
        super().__init__(**kw)
        env = os.environ
        self.site = site or env.get("DD_SITE") or "datadoghq.com"
        self.base_url = base_url or env.get("DD_API_BASE_URL") or f"https://api.{self.site}"
        self.indices = list(indices or ["*"])
        self.storage_tier = storage_tier or "indexes"
        self.timeout = timeout

    # ------------------------------------------------------------ credencial e cliente
    @staticmethod
    def _chaves():
        return os.environ.get("DD_API_KEY"), os.environ.get("DD_APP_KEY") or os.environ.get("DD_APPLICATION_KEY")

    def _credencial(self):
        api, app = self._chaves()
        falta = ([] if api else ["DD_API_KEY"]) + ([] if app else ["DD_APP_KEY (ou DD_APPLICATION_KEY)"])
        return f"sem credencial no ambiente: {', '.join(falta)}" if falta else None

    def allowlist(self):
        return [("POST", r"/api/v2/logs/events/search"), ("POST", r"/api/v2/logs/analytics/aggregate"),
                ("GET", r"/api/v1/logs/config/indexes")]

    def _cab(self):
        api, app = self._chaves()
        return {"DD-API-KEY": api or "", "DD-APPLICATION-KEY": app or ""}

    def _req(self, metodo, caminho, corpo=None):
        if self.cliente is None:
            self.cliente = Cliente(self.base_url, self.allowlist(), cabecalhos=self._cab, timeout=self.timeout)
        return self.cliente.requisitar(metodo, caminho, corpo=corpo)

    # ------------------------------------------------------------ descrever
    def _descobrir(self):
        t = self._req("GET", "/api/v1/logs/config/indexes")
        est = classificar(t)
        if est != "ok":
            return {"catalogo": {"estado": "sem-permissao" if est == "sem-permissao" else "nao-verificado",
                                 "origem": {"tipo": "api", "endpoint": "logs/config/indexes"},
                                 "detalhe": mensagem_erro(t), "nota": "exige logs_read_config"}}
        idx = (t.json() or {}).get("indexes") or []
        val = [{k: i.get(k) for k in ("name", "num_retention_days", "num_flex_logs_retention_days", "daily_limit",
                                       "is_rate_limited")} | {"filtro": (i.get("filter") or {}).get("query"),
                                                              "exclusoes": len(i.get("exclusion_filters") or [])}
               for i in idx]
        return {"catalogo": {"estado": "disponivel", "origem": {"tipo": "api", "endpoint": "logs/config/indexes"},
                             "valor": val[:100]},
                "restricao": {"estado": "parcial", "origem": {"tipo": "api", "endpoint": "logs/config/indexes"},
                              "valor": {"rate_limited": [i["name"] for i in val if i.get("is_rate_limited")]},
                              "nota": "índice com is_rate_limited está descartando logs por cota diária agora"}}

    # ------------------------------------------------------------ validar
    def _validar(self, c, v):
        if c.get("forma") == "comum":
            if isinstance(c.get("corpo"), dict) and "filter" in c["corpo"]:
                v["erros"].append("forma comum com `corpo.filter`: o filtro vai em `filtro` (o adaptador troca "
                                  "`corpo.filter` pelo filtro traduzido)")
                v["consulta_efetiva"] = str(c)[:2000]
                return
            if not traduzir_comum(self, c, v, "datadog"):
                return
        elif c.get("forma") != "nativa":
            v["erros"].append(f"forma de consulta desconhecida: {c.get('forma')!r} (nativa ou comum)")
            v["consulta_efetiva"] = str(c)[:2000]
            return
        dialeto = c.get("dialeto") or ("dd-logs-aggregate" if c.get("corpo") else "dd-logs-search")
        v["dialeto"] = dialeto
        texto = (c.get("texto") or "").strip() or "*"
        v["consulta_efetiva"] = texto[:4000]
        if dialeto == "dd-logs-aggregate":
            v["superficie"], v["contavel"] = "agregacao", False
            corpo = c.get("corpo") or {}
            if not isinstance(corpo, dict) or not corpo.get("compute"):
                v["erros"].append("agregação exige `corpo` com `compute`")
                return
            prod = 1
            for g in corpo.get("group_by") or []:
                if not g.get("facet"):
                    v["erros"].append("group_by exige `facet` (atributo precisa ser facet no Datadog)")
                prod *= int(g.get("limit", 10))
            if prod > BUCKETS_MAX:
                v["erros"].append(f"produto dos limites de group_by ({prod}) acima de {BUCKETS_MAX} buckets")
            v["consulta_efetiva"] = json.dumps({"query": texto, **{k: corpo[k] for k in corpo if k != "filter"}},
                                               ensure_ascii=False, sort_keys=True)[:4000]
        elif dialeto == "dd-logs-search":
            v["superficie"] = "busca"
        else:
            v["erros"].append(f"dialeto não suportado: {dialeto} (DDSQL fica fora da v1)")
            return
        v["erros"].extend(checar_balanceado(texto))
        if not c.get("janela"):
            v["erros"].append("janela obrigatória (--janela de/ate em ISO 8601): sem ela o Datadog usa um padrão "
                              "silencioso")
        if any(ch.isupper() for ch in texto.split(":", 1)[-1]) and "@" in texto:
            v["avisos"].append("busca de atributo é sensível a maiúsculas no Datadog: confira a grafia do valor")
        v["avisos"].append("Datadog sem validação remota para principal só leitura: validado só localmente")

    # ------------------------------------------------------------ executar
    def _filtro(self, c, v):
        return {"query": (c.get("texto") or "").strip() or "*", "from": c["janela"]["de"], "to": c["janela"]["ate"],
                "indexes": self.indices, "storage_tier": self.storage_tier}

    def _falha(self, t, **kw):
        return _coleta(estado=classificar(t), detalhe=mensagem_erro(t), cota=t.cota(), **kw)

    @staticmethod
    def _meta(j, av):
        meta = (j or {}).get("meta") or {}
        for w in meta.get("warnings") or []:
            av.append(f"aviso do Datadog (resultado pode ser parcial): {w.get('code', '')} {w.get('detail', w)}"[:300])
        return meta

    def _contar(self, c, v):
        corpo = {"compute": [{"aggregation": "count", "type": "total"}], "filter": self._filtro(c, v)}
        t = self._req("POST", "/api/v2/logs/analytics/aggregate", corpo)
        if classificar(t) != "ok":
            return self._falha(t)
        av = []
        j = t.json() or {}
        meta = self._meta(j, av)
        if meta.get("status") == "timeout":
            return _coleta(estado="timeout", detalhe="aggregate meta.status=timeout", avisos=av, cota=t.cota())
        buckets = (j.get("data") or {}).get("buckets") or []
        n = (buckets[0].get("computes") or {}).get("c0", 0) if buckets else 0
        return _coleta(n=int(n or 0), exato=True, avisos=av, cota=t.cota())

    def _buscar(self, c, v, teto):
        if v["dialeto"] == "dd-logs-aggregate":
            return self._agregar(c, v, teto)
        regs, av, cursor, cota = [], [], None, None
        while len(regs) < teto:
            corpo = {"filter": self._filtro(c, v), "page": {"limit": min(PAGINA_MAX, teto - len(regs))},
                     "sort": "timestamp"}
            if cursor:
                corpo["page"]["cursor"] = cursor
            t = self._req("POST", "/api/v2/logs/events/search", corpo)
            cota = t.cota() or cota
            if classificar(t) != "ok":
                f = self._falha(t, registros=regs, truncado=bool(regs), avisos=av)
                if regs:
                    f["avisos"].append(f"paginação interrompida depois de {len(regs)} linha(s)")
                return f
            j = t.json() or {}
            meta = self._meta(j, av)
            regs.extend(d.get("attributes", d) for d in (j.get("data") or []))
            cursor = (meta.get("page") or {}).get("after")
            if meta.get("status") == "timeout":
                return _coleta(estado="timeout", detalhe="search meta.status=timeout", registros=regs,
                               truncado=True, avisos=av, cota=cota)
            if not cursor or not j.get("data"):
                break
        trunc = bool(cursor) and len(regs) >= teto
        if trunc:
            av.append(f"teto de {teto} linhas atingido com mais páginas disponíveis (meta.page.after)")
        return _coleta(registros=regs[:teto], truncado=trunc, avisos=av, cota=cota)

    def _agregar(self, c, v, teto):
        corpo = {**{k: val for k, val in (c.get("corpo") or {}).items() if k != "filter"},
                 "filter": self._filtro(c, v)}
        t = self._req("POST", "/api/v2/logs/analytics/aggregate", corpo)
        if classificar(t) != "ok":
            return self._falha(t)
        av = []
        j = t.json() or {}
        meta = self._meta(j, av)
        buckets = (j.get("data") or {}).get("buckets") or []
        linhas = [{**(b.get("by") or {}), **(b.get("computes") or {})} for b in buckets]
        lim = 1
        for g in corpo.get("group_by") or []:
            lim *= int(g.get("limit", 10))
        trunc = bool(corpo.get("group_by")) and len(buckets) >= lim
        if trunc:
            av.append(f"agregação no limite de {lim} bucket(s): top-N, não a lista completa")
        if meta.get("status") == "timeout":
            return _coleta(estado="timeout", detalhe="aggregate meta.status=timeout", linhas=linhas, avisos=av)
        return _coleta(linhas=linhas[:teto], truncado=trunc or len(linhas) > teto, avisos=av, cota=t.cota())
