"""Forma comum traduzida para SecOps (UDM Search) e Datadog Logs (ROADMAP H-13).

Três níveis: (1) a árvore de predicados tem a semântica de `casa_filtro(aplicar_mapa(...))` sobre registros nativos;
(2) a emissão gera a string nativa esperada; (3) contra os cassetes, a forma comum chega ao SIEM como a consulta
traduzida e dá o mesmo resultado da consulta nativa equivalente e do mock sobre os mesmos registros.
"""
import json
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "fixtures" / "fonte"))
import apoio  # noqa: E402
import servidor  # noqa: E402

from cti import fonte  # noqa: E402
from cti.evento import aplicar_mapa, casa_filtro  # noqa: E402
from cti.fonte.base import carregar_mapa, normalizar_consulta  # noqa: E402
from cti.fonte.mock import gerar, resolver  # noqa: E402
from cti.fonte.traducao import NaoTraduzivel, _rx_para_curinga, arvore, avaliar, traduzir  # noqa: E402
from cti.ledger import Ledger  # noqa: E402

FIX = Path(__file__).resolve().parent / "fixtures" / "fonte"
J = "2026-11-20T00:00:00Z/2026-11-21T00:00:00Z"
UDM = carregar_mapa("secops-udm")
DD = carregar_mapa("datadog-logs")
BLOQ = ('(security_result.action = "BLOCK" or security_result.action = "BLOCK_SILENT" or '
        'security_result.action = "QUARANTINE" or security_result.action = "FAIL")')
LOGIN_DD = "@evt.name:(*login* OR *log_in* OR *logon* OR *sign?in* OR *signin* OR *authentication* OR *authenticate*)"
FALHA_DD = "@evt.outcome:(fail OR failure OR failed OR denied OR deny OR block OR blocked OR error)"


def _t(filtro, mapa, plat, janela=None):
    return traduzir({"forma": "comum", "filtro": filtro, "janela": janela}, mapa, plat)


# ------------------------------------------------------------------ (2) string nativa esperada

@pytest.mark.parametrize("filtro,esperado", [
    ({"classe": "autenticacao"},
     'metadata.event_type = "USER_LOGIN" or metadata.event_type = "USER_LOGOUT" or '
     'metadata.event_type = "USER_CHANGE_PASSWORD"'),
    ({"classe": "autenticacao", "acao": "logon_falha"}, f'metadata.event_type = "USER_LOGIN" and {BLOQ}'),
    ({"classe": "autenticacao", "acao": "logon"}, f'metadata.event_type = "USER_LOGIN" and not {BLOQ}'),
    ({"classe": "processo", "acao": "process_start", "campos": {"processo.linha_comando": "~rundll32"}},
     'metadata.event_type = "PROCESS_LAUNCH" and (target.process.command_line = /rundll32/ nocase or '
     '(target.process.command_line = "" and principal.process.command_line = /rundll32/ nocase))'),
    ({"campos": {"processo.pai_nome": "explorer.exe"}},
     'metadata.event_type = "PROCESS_LAUNCH" and principal.process.file.full_path = /(^|[\\\\\\/])explorer\\.exe$/ nocase'),
    ({"entidade": "ip:198.51.100.23"}, 'principal.ip = "198.51.100.23" or target.ip = "198.51.100.23"'),
    ({"entidade": "host:wks-001"},
     'principal.hostname = /^wks-001(\\..*)?$/ nocase or (principal.hostname = "" and principal.asset.hostname = '
     '/^wks-001(\\..*)?$/ nocase) or (principal.hostname = "" and principal.asset.hostname = "" and '
     'observer.hostname = /^wks-001(\\..*)?$/ nocase)'),
    ({"classe": "rede", "campos": {"dst_porta": 443, "protocolo": "tcp"}},
     '(metadata.event_type = "NETWORK_CONNECTION" or metadata.event_type = "NETWORK_FLOW" or '
     'metadata.event_type = "NETWORK_DHCP" or metadata.event_type = "NETWORK_FTP" or '
     'metadata.event_type = "NETWORK_UNCATEGORIZED") and target.port = 443 and (network.ip_protocol = "TCP" or '
     '(network.ip_protocol = "UNKNOWN_IP_PROTOCOL" and network.application_protocol = "TCP"))'),
    ({"classe": "dns", "fonte": "secops-udm"}, 'metadata.event_type = "NETWORK_DNS"'),
])
def test_traducao_udm(filtro, esperado):
    assert _t(filtro, UDM, "secops")["texto"] == esperado


@pytest.mark.parametrize("filtro,esperado", [
    ({"classe": "autenticacao", "acao": "logon_falha"}, f"{LOGIN_DD} AND {FALHA_DD}"),
    ({"classe": "autenticacao", "acao": "logon"}, f"{LOGIN_DD} AND NOT {FALHA_DD}"),
    ({"campos": {"usuario": "ana", "src_ip": "203.0.113.7"}},
     "(@usr.name:ana OR (NOT @usr.name:* AND @usr.id:ana) OR (NOT @usr.name:* AND NOT @usr.id:* AND "
     "@usr.email:ana)) AND @network.client.ip:203.0.113.7"),
    ({"entidade": "ip:203.0.113.7"}, "@network.client.ip:203.0.113.7 OR @network.destination.ip:203.0.113.7"),
    ({"campos": {"app.nome": "auth-api"}}, 'service:"auth-api" OR (NOT service:* AND @service:"auth-api")'),
    ({"campos": {"url": "~^https://banco\\.example/conta"}}, "@http.url:https\\:\\/\\/banco.example\\/conta*"),
    ({"campos": {"http.status": [200, 302]}}, "@http.status_code:(200 OR 302)"),
    ({}, "*"),
])
def test_traducao_datadog(filtro, esperado):
    assert _t(filtro, DD, "datadog")["texto"] == esperado


def test_ressalvas_declaradas():
    r = _t({"entidade": "ip:198.51.100.23"}, UDM, "secops")
    assert any("campo repetido" in x and "principal.ip" in x for x in r["ressalvas"])
    r = _t({"campos": {"usuario": "ana"}}, DD, "datadog")
    assert any("maiúsculas" in x for x in r["ressalvas"])
    r = _t({"campos": {"src_ip": "203.0.113.7"}}, DD, "datadog")
    assert not r["ressalvas"]  # IP sem letra: comparação exata nos dois lados


def test_ts_vira_janela_e_intersecta():
    r = _t({"classe": "dns", "ts_de": "2026-11-20T06:00:00Z"}, UDM, "secops",
           janela={"de": "2026-11-20T00:00:00.000Z", "ate": "2026-11-21T00:00:00.000Z"})
    assert r["janela"]["de"] == "2026-11-20T06:00:00.000Z" and r["janela"]["ate"] == "2026-11-21T00:00:00.000Z"
    assert "ts_de" not in r["texto"]
    r = _t({"classe": "dns", "ts_de": "2026-11-20T06:00:00Z", "ts_ate": "2026-11-20T07:00:00Z"}, DD, "datadog")
    assert r["janela"]["ate"] == "2026-11-20T07:00:00.000Z"


@pytest.mark.parametrize("plat,plano,trecho", [
    ("secops", {"filtro": {"campos": {"processo.nome": "~^pwsh"}}}, "basename"),
    ("secops", {"filtro": {"classe": "outro"}}, "classe `outro` sem `acao`"),
    ("secops", {"filtro": {"campos": {"cloud.servico": "s3"}}}, "não é produzido pelo mapa"),
    ("secops", {"filtro": {"entidade": "conta-cloud:123"}}, "não extrai entidade"),
    ("secops", {"filtro": {"entidade": "host:WKS-001"}}, "normalizados (host:wks-001)"),
    ("secops", {"filtro": {"fonte": "okta"}}, "nunca casa"),
    ("secops", {"filtro": {"campos": {"processo.linha_comando": "~(?=x)y"}}}, "lookaround"),
    ("secops", {"filtro": {"classe": "processo"}, "agregacao": {"contar": True}}, "agregação"),
    ("secops", {"filtro": {"classe": "processo", "acao": "servico_instalado"}}, "nenhuma regra"),
    ("secops", {"filtro": {"campos": {"dst_porta": "https"}}}, "numérico"),
    ("secops", {"filtro": {"campos": {"protocolo": "~^tc"}}}, "enum"),
    ("secops", {"filtro": {"ts_de": "2026-11-20T00:00:00Z"}}, "parcial sem janela"),
    ("secops", {"filtro": {"processo.nome": "x"}}, "chaves desconhecidas"),
    ("secops", {"filtro": {}}, "ao menos um predicado"),
    ("datadog", {"filtro": {"campos": {"usuario": "~^[a-z]+$"}}}, "sem curinga equivalente"),
    ("datadog", {"filtro": {"campos": {"usuario": "~\\d+"}}}, "classe de caractere"),
    ("datadog", {"filtro": {"campos": {"usuario": "~a+"}}}, "quantificador"),
    ("datadog", {"filtro": {"campos": {"processo.linha_comando": "x"}}}, "não é produzido pelo mapa"),
    ("datadog", {"filtro": {"classe": "processo"}}, "nenhuma regra"),
])
def test_nao_traduzivel_e_erro_claro(plat, plano, trecho):
    with pytest.raises(NaoTraduzivel, match=re.escape(trecho)):
        traduzir({"forma": "comum", "janela": None, **plano}, UDM if plat == "secops" else DD, plat)


# ------------------------------------------------------------------ (1) semântica da árvore = casa_filtro

FILTROS_UDM = [
    {"classe": "processo"}, {"classe": "processo", "acao": "process_start"}, {"classe": "autenticacao"},
    {"classe": "autenticacao", "acao": "logon"}, {"classe": "autenticacao", "acao": "logon_falha"},
    {"classe": "rede", "acao": "conexao"}, {"classe": ["rede", "autenticacao"]}, {"resultado": "falha"},
    {"resultado": "sucesso"}, {"classe": "autenticacao", "resultado": "sucesso"}, {"entidade": "host:wks-003"},
    {"entidade": ["usuario:usr-02", "usuario:svc-backup"]}, {"entidade": "ip:192.0.2.11"}, {"entidade": "ip:*"},
    {"entidade": "dominio:updates.example"}, {"entidade": "hash:*"},
    {"campos": {"processo.nome": "rundll32.exe"}}, {"campos": {"processo.nome": ["chrome.exe", "TEAMS.EXE"]}},
    {"campos": {"processo.linha_comando": "~shell32\\.dll"}}, {"campos": {"processo.linha_comando": "*"}},
    {"campos": {"processo.pai_nome": "explorer.exe"}}, {"campos": {"processo.alvo_nome": "*"}},
    {"campos": {"processo.guid": "*"}},
    {"campos": {"dst_porta": 443}}, {"campos": {"protocolo": "tcp"}}, {"campos": {"usuario": "USR-01"}},
    {"campos": {"host": "~^wks-00[12]\\."}}, {"classe": "processo", "entidade": "host:wks-001",
                                              "campos": {"processo.hash": "*"}},
    {"classe": "outro", "acao": "log_limpo"}, {"acao": ["logon", "conexao"]},
]


def _registros_udm():
    regs = gerar(resolver("completo", adulterar=[{"host": "wks-004", "h": 3}],
                          nulos=[{"host": "wks-005", "campo": "processo.linha_comando", "fracao": 0.5}]))
    regs += [e["udm"] for e in json.loads((FIX / "secops_udmsearch.json").read_text())["events"]]
    return regs


@pytest.mark.parametrize("filtro", FILTROS_UDM, ids=lambda f: json.dumps(f, ensure_ascii=False)[:60])
def test_arvore_udm_equivale_a_casa_filtro(filtro):
    arv, _ = arvore(filtro, UDM)
    regs = _registros_udm()
    esperado = [casa_filtro(aplicar_mapa(r, UDM, "x"), filtro) for r in regs]
    assert [avaliar(arv, r) for r in regs] == esperado
    # processo.alvo_nome é anulado em PROCESS_LAUNCH pela regra (`null`): nenhum registro tem, e a árvore concorda
    assert any(esperado) != (filtro == {"campos": {"processo.alvo_nome": "*"}}), "o filtro de teste não discrimina"


def _registros_dd():
    base = [lg["attributes"] for lg in json.loads((FIX / "datadog_logs.json").read_text())]
    nomes = ["authentication", "user.login", "Login", "logout", "mfa_push", "password_reset", "checkout", None]
    outs = ["failure", "success", "denied", "rejected", None]
    extra = []
    for i, (n, o) in enumerate((n, o) for n in nomes for o in outs):
        at = {"usr": {"id": f"CORP\\user{i % 3}" if i % 4 == 0 else f"user{i % 3}@corp.example"},
              "network": {"client": {"ip": f"203.0.113.{i % 5 + 1}"}}}
        if n:
            at["evt"] = {"name": n, **({"outcome": o} if o else {})}
        if i % 6 == 0:
            at["dns"] = {"question": {"name": "Updates.Example."}}
        if i % 7 == 0:
            at["http"] = {"method": "GET", "status_code": 200 + (i % 2) * 102}
        extra.append({"timestamp": "2026-11-20T10:00:00.000Z", "host": f"web-0{i % 3}", "service": "auth-api",
                      "attributes": at})
    return base + extra


FILTROS_DD = [
    {"classe": "autenticacao"}, {"classe": "autenticacao", "acao": "logon_falha"},
    {"classe": "autenticacao", "acao": "logon"}, {"classe": "autenticacao", "acao": "mfa_negado"},
    {"classe": "http"}, {"classe": "dns"}, {"classe": "app", "acao": "acesso"}, {"resultado": "falha"},
    {"resultado": "sucesso"}, {"classe": "autenticacao", "resultado": "falha"}, {"entidade": "usuario:user1"},
    {"entidade": "host:web-01"}, {"entidade": "dominio:updates.example"}, {"entidade": "ip:203.0.113.7"},
    {"campos": {"usuario": "ana"}}, {"campos": {"http.status": 200}}, {"campos": {"app.nome": "auth-api"}},
    {"campos": {"cloud.operacao": "~^log"}},
]


@pytest.mark.parametrize("filtro", FILTROS_DD, ids=lambda f: json.dumps(f, ensure_ascii=False)[:60])
def test_arvore_datadog_equivale_a_casa_filtro(filtro):
    arv, _ = arvore(filtro, DD)
    regs = _registros_dd()
    esperado = [casa_filtro(aplicar_mapa(r, DD, "x"), filtro) for r in regs]
    assert [avaliar(arv, r) for r in regs] == esperado
    assert any(esperado)


def _casa_curinga(padrao, valor):
    rx, i = "", 0
    while i < len(padrao):
        c = padrao[i]
        if c == "\\":
            rx += re.escape(padrao[i + 1])
            i += 2
            continue
        rx += ".*" if c == "*" else ("." if c == "?" else re.escape(c))
        i += 1
    return re.fullmatch(rx, valor, re.S) is not None


@pytest.mark.parametrize("regex", sorted({v[1:] for r in DD["classificacao"] for v in (r.get("quando") or {}).values()
                                          if isinstance(v, str) and v.startswith("~")}) + ["^https://x\\.example/a?b",
                                                                                           "(ab|cd)e.+f$"])
def test_curinga_do_datadog_equivale_a_regex(regex):
    pads = _rx_para_curinga(regex)
    amostras = ["login", "user.login.ok", "log_in", "signin", "sign-in", "sign_in", "authentication", "logout",
                "sign out", "fail", "failure", "xfail", "denied", "mfa", "push_2fa", "password_change",
                "password-reset", "passwordupdate", "https://x.example/ab", "https://x.example/b", "abexf", "cdeyyf",
                "cdef", ""]
    for s in amostras:
        assert any(_casa_curinga(p, s) for p in pads) == (re.search(regex, s) is not None), (regex, s, pads)


# ------------------------------------------------------------------ (3) contra os cassetes

@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("SECOPS_ACCESS_TOKEN", "tok-secops-teste")
    monkeypatch.setenv("SECOPS_PROJECT", "p")
    monkeypatch.setenv("SECOPS_REGION", "us")
    monkeypatch.setenv("SECOPS_INSTANCE", "i")
    monkeypatch.setenv("DD_API_KEY", "ddapikey-teste")
    monkeypatch.setenv("DD_APP_KEY", "ddappkey-teste")


def _amostra(r):
    return [{k: a[k] for k in ("ts", "classe", "acao", "campos")} for a in r["dado_nao_confiavel"]["amostra"]]


def test_secops_executa_a_traducao_e_iguala_a_nativa(casos, env):
    filtro = {"classe": "processo", "acao": "process_start", "entidade": "host:wks-001"}
    texto = _t(filtro, UDM, "secops")["texto"]
    c, L, P = apoio.novo_caso(casos)
    with servidor.Servidor(servidor.secops()) as s:
        r = fonte.obter("secops", base_url=s.url).executar(json.dumps({"filtro": filtro}), c, P, janela=J)
        n = fonte.obter("secops", base_url=s.url).executar(texto, c, P, janela=J)
    reqs = s.requisicoes
    assert reqs[0]["query"]["query"].startswith(texto + "\noutcome:") and reqs[1]["query"]["query"] == texto
    assert [q["query"]["query"] for q in reqs[:2]] == [q["query"]["query"] for q in reqs[2:]]
    assert r["execucao"] == n["execucao"] == "completo" and _amostra(r) == _amostra(n)
    reg = Ledger(c).por_id()
    e, x = reg[r["evidencia"]], reg[r["resultado"]]
    assert e["consulta"] == x["consulta_efetiva"] == texto
    assert e["parametros"]["forma_comum"]["filtro"] == filtro and e["parametros"]["forma_comum"]["para"] == "secops"
    assert "forma_comum" not in reg[n["evidencia"]]["parametros"]


def test_secops_ts_estreita_o_timerange(casos, env):
    c, L, P = apoio.novo_caso(casos)
    with servidor.Servidor(servidor.secops()) as s:
        fonte.obter("secops", base_url=s.url).executar(
            json.dumps({"filtro": {"classe": "dns", "ts_de": "2026-11-20T06:00:00Z"}}), c, P, janela=J)
    q = s.requisicoes[0]["query"]
    assert q["timeRange.startTime"] == "2026-11-20T06:00:00.000Z" and q["timeRange.endTime"] == "2026-11-21T00:00:00.000Z"


def test_secops_nao_traduzivel_nao_chega_ao_siem(casos, env):
    c, L, P = apoio.novo_caso(casos)
    with servidor.Servidor(servidor.secops()) as s:
        r = fonte.obter("secops", base_url=s.url).executar(
            json.dumps({"filtro": {"campos": {"processo.nome": "~^pwsh"}}}), c, P, janela=J)
    assert s.requisicoes == [] and r["execucao"] == "nao-executado(validacao)" and r["evidencia"] is None
    assert any("sem tradução exata" in a and "basename" in a for a in r["avisos"])


def test_validar_mostra_traducao(env):
    v = fonte.obter("secops").validar(normalizar_consulta('{"filtro": {"classe": "dns"}}', janela=J))
    assert v["ok"] and v["dialeto"] == "udm-search" and v["consulta_efetiva"] == 'metadata.event_type = "NETWORK_DNS"'
    assert v["traducao"]["mapa"] == "secops-udm"
    v = fonte.obter("datadog").validar(normalizar_consulta('{"filtro": {"campos": {"usuario": "ana"}}}', janela=J))
    assert v["ok"] and v["consulta_efetiva"].startswith("@usr.name:ana")
    assert any(a.startswith("tradução:") and "maiúsculas" in a for a in v["avisos"])


def test_datadog_executa_a_traducao_e_iguala_a_nativa(casos, env):
    filtro = {"classe": "autenticacao", "acao": "logon_falha"}
    texto = _t(filtro, DD, "datadog")["texto"]
    c, L, P = apoio.novo_caso(casos, "caso-dd")
    with servidor.Servidor(servidor.datadog()) as s:
        r = fonte.obter("datadog", base_url=s.url).executar(json.dumps({"filtro": filtro}), c, P, janela=J)
        n = fonte.obter("datadog", base_url=s.url).executar(texto, c, P, janela=J)
    q = [x["corpo"]["filter"]["query"] for x in s.requisicoes]
    assert q == [texto] * 4
    assert r["execucao"] == n["execucao"] == "completo" and _amostra(r) == _amostra(n)
    e = Ledger(c).por_id()[r["evidencia"]]
    assert e["consulta"] == texto and e["parametros"]["forma_comum"]["para"] == "datadog"


def test_datadog_agregacao_com_filtro_comum(casos, env):
    plano = {"filtro": {"classe": "autenticacao", "acao": "logon_falha"}, "dialeto": "dd-logs-aggregate",
             "corpo": {"compute": [{"aggregation": "count"}], "group_by": [{"facet": "@network.client.ip",
                                                                            "limit": 10}]}}
    c, L, P = apoio.novo_caso(casos, "caso-dd-agg")
    with servidor.Servidor(servidor.datadog()) as s:
        r = fonte.obter("datadog", base_url=s.url).executar(json.dumps(plano), c, P, janela=J)
    assert len(s.requisicoes) == 1 and s.requisicoes[0]["corpo"]["filter"]["query"] == f"{LOGIN_DD} AND {FALHA_DD}"
    assert r["execucao"] == "completo" and Ledger(c).por_id()[r["evidencia"]]["superficie"] == "agregacao"
    v = fonte.obter("datadog").validar(normalizar_consulta(json.dumps(
        {**plano, "corpo": {**plano["corpo"], "filter": {"query": "*"}}}), janela=J))
    assert not v["ok"] and any("corpo.filter" in x for x in v["erros"])


# ---- mesmo resultado: SIEM (cassete que aplica a semântica comum) × mock sobre os mesmos registros

def _rota_secops_filtrada(texto, eventos, filtro):
    sel = [e for e in eventos if casa_filtro(aplicar_mapa(e["udm"], UDM, "x"), filtro)]

    def rota(req):
        q = req["query"].get("query", "")
        base, _, resto = q.partition("\noutcome:")
        if base != texto:
            return 400, None, {"error": {"code": 400, "message": f"consulta inesperada: {base[:80]}"}}
        if resto:
            return 200, None, {"stats": {"results": [{"column": "n", "values": [{"value": {"int64Val": str(len(sel))}}]}]}}
        return 200, None, {"events": sel, "moreDataAvailable": False}
    return rota


def _rota_dd_filtrada(texto, logs, filtro):
    sel = [lg for lg in logs if casa_filtro(aplicar_mapa(lg["attributes"], DD, "x"), filtro)]

    def rota(req):
        if (req["corpo"] or {}).get("filter", {}).get("query") != texto:
            return 400, None, {"errors": ["consulta inesperada"]}
        if req["caminho"].endswith("/aggregate"):
            return 200, None, {"data": {"buckets": [{"by": {}, "computes": {"c0": len(sel)}}]}, "meta": {"status": "done"}}
        return 200, None, {"data": sel, "meta": {"status": "done"}}
    return rota


@pytest.mark.parametrize("filtro", [{"entidade": "host:wks-001"}, {"classe": "autenticacao", "acao": "logon_falha"},
                                    {"campos": {"dst_porta": 443}}, {"classe": "processo"}])
def test_secops_e_mock_dao_o_mesmo_resultado(casos, env, tmp_path, filtro):
    dados = json.loads((FIX / "secops_udmsearch.json").read_text())
    arq = tmp_path / "udm.json"
    arq.write_text(json.dumps(dados))
    texto = _t(filtro, UDM, "secops")["texto"]
    c, L, P = apoio.novo_caso(casos)
    with servidor.Servidor(_rota_secops_filtrada(texto, dados["events"], filtro)) as s:
        r = fonte.obter("secops", base_url=s.url).executar(json.dumps({"filtro": filtro}), c, P, janela=J)
    m = fonte.obter("mock", caminho=str(arq)).executar(json.dumps({"filtro": filtro}), c, P, janela=J)
    assert r["execucao"] == m["execucao"] == "completo" and r["linhas_totais"] == m["linhas_totais"] >= 1
    assert _amostra(r) == _amostra(m)


@pytest.mark.parametrize("filtro", [{"classe": "autenticacao", "acao": "logon_falha"}, {"entidade": "usuario:dora"},
                                    {"classe": "http"}, {"resultado": "sucesso"}])
def test_datadog_e_mock_dao_o_mesmo_resultado(casos, env, tmp_path, filtro):
    logs = json.loads((FIX / "datadog_logs.json").read_text())
    arq = tmp_path / "dd.json"
    arq.write_text(json.dumps(logs))
    texto = _t(filtro, DD, "datadog")["texto"]
    c, L, P = apoio.novo_caso(casos, "caso-dd-mock")
    with servidor.Servidor(_rota_dd_filtrada(texto, logs, filtro)) as s:
        r = fonte.obter("datadog", base_url=s.url).executar(json.dumps({"filtro": filtro}), c, P, janela=J)
    m = fonte.obter("mock", caminho=str(arq), mapa="datadog-logs").executar(json.dumps({"filtro": filtro}), c, P,
                                                                             janela=J)
    assert r["execucao"] == m["execucao"] == "completo" and r["linhas_totais"] == m["linhas_totais"] >= 1
    assert _amostra(r) == _amostra(m)
