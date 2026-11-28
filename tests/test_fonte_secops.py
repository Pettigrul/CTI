"""Adaptador secops contra servidor mock local (127.0.0.1): COUNT-FIRST, envelope, truncagem, cota, permissão."""
import json
import os
import stat
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "fixtures" / "fonte"))
import apoio  # noqa: E402
import servidor  # noqa: E402

from cti import fonte  # noqa: E402
from cti.ledger import Ledger  # noqa: E402

J = "2026-11-20T00:00:00Z/2026-11-21T00:00:00Z"
Q = 'metadata.log_type = "WINDOWS_SYSMON"'
TOKEN = "tok-secops-teste-9f8e7d"


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("SECOPS_ACCESS_TOKEN", TOKEN)
    monkeypatch.setenv("SECOPS_PROJECT", "p")
    monkeypatch.setenv("SECOPS_REGION", "us")
    monkeypatch.setenv("SECOPS_INSTANCE", "i")


def _rodar(casos, cenario="ok", total=3, consulta=Q, nome="2026-11-27-teste-fonte", **kw):
    c, L, P = apoio.novo_caso(casos, nome)
    with servidor.Servidor(servidor.secops(cenario=cenario, total=total)) as s:
        r = fonte.obter("secops", base_url=s.url).executar(consulta, c, P, janela=J, **kw)
    return c, P, r, s.requisicoes


def test_count_first_evidencia_e_resultado(casos, env):
    c, P, r, reqs = _rodar(casos)
    assert [q["query"]["limit"] for q in reqs] == ["1", "1000"]
    assert "count(metadata.id)" in reqs[0]["query"]["query"] and "outcome:" in reqs[0]["query"]["query"]
    assert reqs[1]["query"]["query"] == Q and reqs[1]["query"]["timeRange.startTime"] == "2026-11-20T00:00:00.000Z"
    assert all(q["auth"]["authorization"] for q in reqs) and all(q["metodo"] == "GET" for q in reqs)
    assert r["execucao"] == "completo" and r["linhas_totais"] == 3 and r["cobertura"] == "nao-verificada"
    led = Ledger(c)
    assert led.verificar_cadeia()[0]
    reg = led.por_id()
    e, x = reg[r["evidencia"]], reg[r["resultado"]]
    for k in ("fonte", "consulta", "janela", "coletado_em", "raw_sha256", "raw_ref", "superficie", "truncado",
              "n_linhas", "cota", "adaptador", "plataforma", "entidades"):
        assert k in e, k
    assert e["autor"] == x["autor"] == "ferramenta:fonte-secops" and e["gravado_por"] == "ferramenta"
    assert e["superficie"] == "busca" and e["n_linhas"] == 3
    assert x["passo"] == P and x["evidencias"] == [e["id"]] and x["observacao"] == "observado"
    bruto = (c / e["raw_ref"]).read_bytes()
    import hashlib
    assert hashlib.sha256(bruto).hexdigest() == e["raw_sha256"]
    trocas = json.loads(bruto)["trocas"]
    assert len(trocas) == 2 and "moreDataAvailable" in trocas[1]["resposta"]
    assert {"tipo": "host", "papel": "observador", "valor": "wks-001"} in e["entidades"]
    amostra = r["dado_nao_confiavel"]["amostra"]
    assert amostra[0]["classe"] == "processo" and amostra[0]["campos"]["processo.nome"] == "rundll32.exe"
    assert amostra[2]["acao"] == "logon_falha"


def test_zero_exato_nao_exporta(casos, env):
    c, P, r, reqs = _rodar(casos, total=0)
    assert len(reqs) == 1 and r["observacao"] == "nao-observado" and r["execucao"] == "completo"
    assert r["cobertura"] == "nao-verificada"  # o adaptador nunca afirma verificada


def test_truncagem_vira_parcial_truncado(casos, env):
    c, P, r, reqs = _rodar(casos, total=25, max_linhas=10)
    assert reqs[1]["query"]["limit"] == "10"
    assert r["execucao"] == "parcial(truncado)" and r["linhas_totais"] == 25 and r["linhas_devolvidas"] == 10
    assert r["truncado"] and not r["lacunas"]
    assert Ledger(c).por_id()[r["evidencia"]]["truncado"] is True


def test_cota_vira_parcial_cota_e_lacuna(casos, env):
    c, P, r, reqs = _rodar(casos, cenario="cota")
    assert len(reqs) == 1 and r["execucao"] == "parcial(cota)"
    g = Ledger(c).por_id()[r["lacunas"][0]]
    assert g["classe"] == "lacuna-telemetria" and g["motivo"] == "parcial(cota)" and g["linha"] == "L-0001"
    e = Ledger(c).por_id()[r["evidencia"]]
    assert e["cota"]["status"] == "RESOURCE_EXHAUSTED"


def test_sem_permissao(casos, env):
    c, P, r, _ = _rodar(casos, cenario="sem-permissao")
    assert r["execucao"] == "parcial(sem-permissao)" and r["cobertura"] == "insuficiente(sem-permissao)"
    assert Ledger(c).por_id()[r["lacunas"][0]]["motivo"] == "insuficiente(sem-permissao)"


def test_erro_de_sintaxe_do_servidor(casos, env):
    c, P, r, _ = _rodar(casos, consulta='metadata.event_type = "SINTAXE_RUIM"')
    assert r["execucao"] == "falhou(sintaxe)" and not r["lacunas"]
    assert any("syntax error" in a for a in r["avisos"])


def test_regra_recusada_sem_rede(casos, env):
    regra = 'rule x {\n meta:\n  a = "b"\n events:\n  $e.metadata.event_type = "X"\n condition:\n  $e\n}'
    c, P, r, reqs = _rodar(casos, consulta=regra)
    assert reqs == [] and r["execucao"] == "nao-executado(validacao)" and r["evidencia"] is None


def test_estatistica_nativa(casos, env):
    q = 'metadata.event_type = "PROCESS_LAUNCH"\nmatch:\n    metadata.log_type\noutcome:\n    $n = count(metadata.id)'
    c, P, r, reqs = _rodar(casos, consulta=q)
    assert len(reqs) == 1  # estatística já é agregação: sem COUNT-FIRST extra
    assert r["execucao"] == "completo" and r["dado_nao_confiavel"]["amostra"][0] == {
        "metadata.log_type": "WINDOWS_SYSMON", "n": 1542}
    assert Ledger(c).por_id()[r["evidencia"]]["superficie"] == "estatistica"


def test_validar_remoto(env):
    with servidor.Servidor(servidor.secops()) as s:
        f = fonte.obter("secops", base_url=s.url)
        ok = f.validar(fonte.normalizar_consulta(Q, janela=J), remoto=True)
        ruim = f.validar(fonte.normalizar_consulta('x = "SINTAXE_RUIM"', janela=J), remoto=True)
    assert ok["ok"] and ok["validacao_remota"]["queryType"] == "QUERY_TYPE_UDM_QUERY"
    assert not ruim["ok"] and "syntax error" in ruim["erros"][0]
    assert s.requisicoes[0]["query"]["dialect"] == "DIALECT_UDM_SEARCH"


def test_sem_credencial_vira_lacuna_sem_rede(casos, monkeypatch):
    for v in ("SECOPS_ACCESS_TOKEN", "SECOPS_PROJECT", "SECOPS_INSTANCE"):
        monkeypatch.delenv(v, raising=False)
    c, L, P = apoio.novo_caso(casos)
    r = fonte.obter("secops", base_url="http://127.0.0.1:9").executar(Q, c, P, janela=J)
    assert r["execucao"] == "nao-executado(sem-credencial)" and r["lacunas"]
    g = Ledger(c).por_id()[r["lacunas"][0]]
    assert "SECOPS_ACCESS_TOKEN" in g["dados_que_fechariam"]


def test_token_por_gcloud(casos, monkeypatch, tmp_path):
    monkeypatch.delenv("SECOPS_ACCESS_TOKEN", raising=False)
    for k, v in (("SECOPS_PROJECT", "p"), ("SECOPS_REGION", "us"), ("SECOPS_INSTANCE", "i")):
        monkeypatch.setenv(k, v)
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    g = bin_ / "gcloud"
    g.write_text("#!/bin/sh\necho tok-do-gcloud-falso\n")
    g.chmod(g.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bin_}{os.pathsep}{os.environ['PATH']}")
    c, L, P = apoio.novo_caso(casos)
    with servidor.Servidor(servidor.secops()) as s:
        sem = fonte.obter("secops", base_url=s.url)._credencial()
        r = fonte.obter("secops", base_url=s.url, gcloud=True).executar(Q, c, P, janela=J)
    assert sem and "SECOPS_ACCESS_TOKEN" in sem
    assert r["execucao"] == "completo" and s.requisicoes[0]["cabecalhos"]["authorization"] == "Bearer tok-do-gcloud-falso"
    assert "tok-do-gcloud-falso" not in "".join(p.read_text(errors="ignore") for p in c.rglob("*") if p.is_file())


def test_nenhuma_chave_em_cases(casos, env):
    for cen in ("ok", "cota", "sem-permissao"):
        _rodar(casos, cenario=cen, nome=f"caso-{cen}")
    textos = "".join(p.read_text(errors="ignore") for p in casos.rglob("*") if p.is_file())
    assert TOKEN not in textos and "Bearer" not in textos


def test_cli_executar_e_n0(casos, env):
    from conftest import rodar
    c, L, P = apoio.novo_caso(casos)
    with servidor.Servidor(servidor.secops()) as s:
        r = rodar("scripts/fonte", "executar", "secops", "--caso", str(c), "--passo", P, "--consulta", Q,
                  "--janela", J, "--config", json.dumps({"base_url": s.url}))
        out = json.loads(r.stdout)
        assert out["execucao"] == "completo" and out["evidencia"] == "E-0001"
        r = rodar("scripts/fonte", "executar", "secops", "--caso", str(c), "--passo", P, "--consulta", Q,
                  "--janela", J, "--config", json.dumps({"base_url": s.url, "token": "x"}), check=False)
        assert r.returncode == 1 and "credencial não vai por argumento" in r.stdout
        r = rodar("scripts/fonte", "descrever", "secops", "--config", json.dumps({"base_url": s.url}))
        assert json.loads(r.stdout)["somente_leitura"]["escrita"].startswith("inexistente")
