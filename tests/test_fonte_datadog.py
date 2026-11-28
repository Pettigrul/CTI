"""Adaptador datadog contra servidor mock local: COUNT-FIRST por aggregate, cursor, truncagem, 429, 403, 400."""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "fixtures" / "fonte"))
import apoio  # noqa: E402
import servidor  # noqa: E402

from cti import fonte  # noqa: E402
from cti.ledger import Ledger  # noqa: E402

J = "2026-11-20T00:00:00Z/2026-11-21T00:00:00Z"
API, APP = "ddapikey0123456789teste", "ddappkey0123456789teste"


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("DD_API_KEY", API)
    monkeypatch.setenv("DD_APP_KEY", APP)
    monkeypatch.delenv("DD_APPLICATION_KEY", raising=False)


def _rodar(casos, consulta="service:auth-api", nome="caso-dd", rota=None, **kw):
    c, L, P = apoio.novo_caso(casos, nome)
    with servidor.Servidor(rota or servidor.datadog()) as s:
        r = fonte.obter("datadog", base_url=s.url).executar(consulta, c, P, janela=J, **kw)
    return c, P, r, s.requisicoes


def test_count_first_e_envelope(casos, env):
    c, P, r, reqs = _rodar(casos)
    assert [q["caminho"] for q in reqs] == ["/api/v2/logs/analytics/aggregate", "/api/v2/logs/events/search"]
    assert reqs[0]["corpo"]["compute"] == [{"aggregation": "count", "type": "total"}]
    f = reqs[1]["corpo"]["filter"]
    assert f["from"] == "2026-11-20T00:00:00.000Z" and f["query"] == "service:auth-api" and f["indexes"] == ["*"]
    assert reqs[0]["cabecalhos"]["dd-api-key"] == API and reqs[0]["cabecalhos"]["dd-application-key"] == APP
    assert r["execucao"] == "completo" and r["linhas_totais"] == 5 and r["linhas_devolvidas"] == 5
    led = Ledger(c)
    assert led.verificar_cadeia()[0]
    e = led.por_id()[r["evidencia"]]
    assert e["autor"] == "ferramenta:fonte-datadog" and e["cota"]["x-ratelimit-remaining"] == "299"
    am = r["dado_nao_confiavel"]["amostra"]
    assert am[0]["classe"] == "autenticacao" and am[0]["acao"] == "logon_falha"
    assert am[0]["campos"]["usuario"] == "ana" and am[0]["campos"]["src_ip"] == "203.0.113.7"
    assert am[3]["acao"] == "logon" and am[4]["classe"] == "http"


def test_paginacao_por_cursor(casos, env):
    c, P, r, reqs = _rodar(casos, rota=servidor.datadog(n=2500), max_linhas=2500)
    buscas = [q for q in reqs if q["caminho"].endswith("/search")]
    assert [q["corpo"]["page"].get("cursor") for q in buscas] == [None, "1000", "2000"]
    assert all(q["corpo"]["page"]["limit"] <= 1000 for q in buscas)
    assert r["execucao"] == "completo" and r["linhas_devolvidas"] == 2500


def test_truncagem(casos, env):
    c, P, r, reqs = _rodar(casos, rota=servidor.datadog(n=2500), max_linhas=1200)
    assert r["execucao"] == "parcial(truncado)" and r["linhas_totais"] == 2500 and r["linhas_devolvidas"] == 1200
    assert not r["lacunas"]


def test_cota_no_meio_da_paginacao(casos, env):
    c, P, r, reqs = _rodar(casos, rota=servidor.datadog(n=2500, cota_na_pagina=2), max_linhas=2500)
    assert r["execucao"] == "parcial(cota)" and r["linhas_devolvidas"] == 1000
    g = Ledger(c).por_id()[r["lacunas"][0]]
    assert g["classe"] == "lacuna-telemetria" and g["motivo"] == "parcial(cota)"
    assert "X-RateLimit-Reset" in g["dados_que_fechariam"]
    assert Ledger(c).por_id()[r["evidencia"]]["cota"]["x-ratelimit-remaining"] == "0"


def test_cota_na_contagem(casos, env):
    c, P, r, reqs = _rodar(casos, rota=servidor.datadog(cenario="cota"))
    assert len(reqs) == 1 and r["execucao"] == "parcial(cota)" and r["lacunas"]


def test_sem_permissao(casos, env):
    c, P, r, _ = _rodar(casos, rota=servidor.datadog(cenario="sem-permissao"))
    assert r["execucao"] == "parcial(sem-permissao)" and r["cobertura"] == "insuficiente(sem-permissao)"


def test_timeout_da_plataforma(casos, env):
    c, P, r, _ = _rodar(casos, rota=servidor.datadog(cenario="timeout"))
    assert r["execucao"] == "parcial(timeout)" and r["lacunas"]


def test_sintaxe(casos, env):
    c, P, r, _ = _rodar(casos, consulta="@evt.name:SINTAXE_RUIM")
    assert r["execucao"] == "falhou(sintaxe)" and any("unbalanced" in a for a in r["avisos"])


def test_agregacao_nativa_top_n_truncado(casos, env):
    q = {"forma": "nativa", "dialeto": "dd-logs-aggregate", "texto": "@evt.outcome:failure",
         "corpo": {"compute": [{"aggregation": "count", "type": "total"}],
                   "group_by": [{"facet": "@network.client.ip", "limit": 1}]}}
    c, P, r, reqs = _rodar(casos, consulta=q)
    assert len(reqs) == 1 and reqs[0]["corpo"]["filter"]["query"] == "@evt.outcome:failure"
    assert r["execucao"] == "parcial(truncado)" and r["dado_nao_confiavel"]["amostra"][0]["c0"] == 2


def test_agregacao_recusa_buckets_demais(env):
    q = {"forma": "nativa", "dialeto": "dd-logs-aggregate", "texto": "*", "janela": J,
         "corpo": {"compute": [{"aggregation": "count"}],
                   "group_by": [{"facet": "host", "limit": 1000}, {"facet": "service", "limit": 100}]}}
    v = fonte.obter("datadog").validar(q)
    assert not v["ok"] and "10000" in v["erros"][0]


def test_sem_credencial(casos, monkeypatch):
    for k in ("DD_API_KEY", "DD_APP_KEY", "DD_APPLICATION_KEY"):
        monkeypatch.delenv(k, raising=False)
    c, L, P = apoio.novo_caso(casos)
    r = fonte.obter("datadog", base_url="http://127.0.0.1:9").executar("*", c, P, janela=J)
    assert r["execucao"] == "nao-executado(sem-credencial)" and r["lacunas"]


def test_site_e_application_key(monkeypatch):
    monkeypatch.setenv("DD_SITE", "us5.datadoghq.com")
    monkeypatch.delenv("DD_API_BASE_URL", raising=False)
    monkeypatch.setenv("DD_API_KEY", "a")
    monkeypatch.delenv("DD_APP_KEY", raising=False)
    monkeypatch.setenv("DD_APPLICATION_KEY", "b")
    f = fonte.obter("datadog")
    assert f.base_url == "https://api.us5.datadoghq.com" and f._credencial() is None


def test_nenhuma_chave_em_cases(casos, env):
    for cen, rota in (("ok", servidor.datadog()), ("cota", servidor.datadog(cenario="cota")),
                      ("perm", servidor.datadog(cenario="sem-permissao"))):
        _rodar(casos, nome=f"caso-{cen}", rota=rota)
    textos = "".join(p.read_text(errors="ignore") for p in casos.rglob("*") if p.is_file())
    assert API not in textos and APP not in textos
    assert "dd-api-key" not in textos.lower()


def test_cli_amostrar(casos, env):
    from conftest import rodar
    c, L, P = apoio.novo_caso(casos)
    with servidor.Servidor(servidor.datadog()) as s:
        r = rodar("scripts/fonte", "amostrar", "datadog", "--caso", str(c), "--passo", P, "--consulta", "*",
                  "--janela", J, "-n", "2", "--config", json.dumps({"base_url": s.url}))
    out = json.loads(r.stdout)
    assert out["execucao"] == "parcial(truncado)" and out["linhas_devolvidas"] == 2
    assert [q["caminho"] for q in s.requisicoes] == ["/api/v2/logs/events/search"]  # amostra: sem COUNT-FIRST
