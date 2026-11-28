"""Runner de técnicas: artefato + resultado no ledger, determinismo (NF-04), paridade stdlib × DuckDB e avisos."""
import json
from pathlib import Path

import pytest
from conftest import rodar

from cti.ledger import Ledger
from cti.motor import ingest, runner, sha256, store, tecnicas
from cti.motor.tecnicas import estatistica_stacking as stacking

FIX = Path(__file__).parent / "fixtures" / "motor"
PARAMS = {"chave": ["processo.nome"], "contar_distintos": "ent:host", "denominador": 22,
          "filtro": {"classe": "processo", "acao": "process_start"}}


@pytest.fixture
def pronto(caso):
    for n in ("winlogbeat.jsonl", "auth.log", "okta.jsonl", "entra.json"):
        ingest.ingerir(caso, FIX / n)
    led = Ledger(caso)
    L = led.acrescentar("linha", {"titulo": "cauda longa de processos", "capacidade": "C2", "finalidade": "hunt",
                                  "escopo": {"entidades": ["host:*"]}})["id"]
    P = led.acrescentar("passo", {"linha": L, "proposito": "stacking", "tecnica": "estatistica.stacking@1.0"})["id"]
    return caso, P


def test_runner_grava_artefato_e_resultado(pronto):
    caso, P = pronto
    out = runner.executar_tecnica(caso, "estatistica.stacking", P, PARAMS, executor="stdlib")
    led = Ledger(caso)
    regs = led.por_id()
    art, res = regs[out["artefato"]], regs[out["resultado"]]
    assert art["tipo"] == "artefato" and art["tipo_artefato"] == "tecnica" and art["autor"] == "ferramenta:motorctl"
    assert art["executor"] == "stdlib" and art["tecnica"] == "estatistica.stacking@1.0" and art["semente"] == 0
    assert art["caminho"] == f"artefatos/{out['artefato']}-estatistica.stacking.json"
    texto = (caso / art["caminho"]).read_text()
    assert sha256(texto) == art["sha256"] == out["sha256"]
    conteudo = json.loads(texto)
    assert conteudo["itens"][0]["chave"] == "cmd.exe" and conteudo["denominador"]["tipo"] == "inventario"
    assert res["passo"] == P and res["execucao"] == "completo" and res["observacao"] == "observado"
    assert res["cobertura"] == "nao-verificada" and res["evidencias"] == ["E-0001", "E-0002"]
    assert res["linhas_totais"] == out["n_total"] == 6 and res["linhas_devolvidas"] == 6
    assert res["custo"]["bytes_contexto"] > 0 and res["artefato"] == art["id"]
    assert res["consulta_efetiva"].startswith("motorctl tecnica estatistica.stacking@1.0")
    assert "pre_requisito_ausente(op.perfil)" in res["avisos"]  # não bloqueou
    assert led.verificar_cadeia()[0]
    assert out["dado_nao_confiavel"]["itens"][0]["chave"] == "cmd.exe"


def test_determinismo_mesmo_hash(pronto):
    caso, P = pronto
    a = runner.executar_tecnica(caso, "estatistica.stacking", P, PARAMS, executor="stdlib")
    b = runner.executar_tecnica(caso, "estatistica.stacking@1.0", P, PARAMS, executor="stdlib")
    assert a["sha256"] == b["sha256"] and a["artefato"] != b["artefato"]
    assert (caso / a["caminho"]).read_bytes() == (caso / b["caminho"]).read_bytes()


def test_paridade_stdlib_duckdb(pronto):
    pytest.importorskip("duckdb")
    caso, P = pronto
    variantes = [PARAMS, {"chave": ["processo.nome"], "contar_distintos": "ent:host"},
                 {"chave": ["fonte", "classe"], "bucket_s": 3600, "ordem": "frequentes", "minimo": 2},
                 {"chave": ["ent:usuario:principal"], "contar_distintos": "src_ip", "top_n": 3},
                 {"chave": ["usuario"], "filtro": {"classe": "autenticacao", "resultado": "falha"}}]
    for p in variantes:
        s = runner.executar_tecnica(caso, "estatistica.stacking", P, p, executor="stdlib")
        d = runner.executar_tecnica(caso, "estatistica.stacking", P, p, executor="duckdb")
        assert d["executor"] == "duckdb" and d["paridade"] is True, (p, d.get("avisos"))
        assert s["sha256"] == d["sha256"], p
    regs = Ledger(caso).por_id()
    assert regs[d["artefato"]]["paridade"]["igual"] is True


def test_sql_do_stacking_e_select():
    q = stacking.sql({"chave": ["a", "ent:host"], "contar_distintos": "usuario", "bucket_s": 600})
    assert q.startswith("WITH base AS") and "FROM eventos" in q and "LIMIT 50" in q


def test_passo_inexistente_e_tecnica_desconhecida(pronto):
    caso, _ = pronto
    with pytest.raises(runner.ErroRunner) as e:
        runner.executar_tecnica(caso, "estatistica.stacking", "P-0099", PARAMS)
    assert e.value.motivo == "passo-inexistente"
    with pytest.raises(runner.ErroRunner) as e:
        runner.executar_tecnica(caso, "estatistica.nada", "P-0001", PARAMS)
    assert e.value.motivo == "tecnica-desconhecida"
    with pytest.raises(runner.ErroRunner) as e:
        runner.executar_tecnica(caso, "estatistica.stacking@9.9", "P-0001", PARAMS)
    assert e.value.motivo == "versao-indisponivel"
    with pytest.raises(runner.ErroRunner) as e:
        runner.executar_tecnica(caso, "estatistica.stacking", "P-0001", {"chave": ["x"], "bogus": 1})
    assert e.value.motivo == "parametro-invalido"
    assert not Ledger(caso).do_tipo("resultado")


def test_cobertura_por_parametro_e_proxy(pronto):
    caso, P = pronto
    out = runner.executar_tecnica(caso, "estatistica.stacking", P,
                                  {"chave": ["processo.nome"], "contar_distintos": "ent:host",
                                   "cobertura": "insuficiente(sem-fonte)"}, executor="stdlib")
    res = Ledger(caso).por_id()[out["resultado"]]
    assert res["cobertura"] == "insuficiente(sem-fonte)" and "insuficiente(sem-denominador)" in res["avisos"]
    art = json.loads((caso / out["caminho"]).read_text())
    assert art["denominador"]["tipo"] == "proxy" and art["insuficiente"] == "sem-denominador"
    assert "cobertura" not in art["parametros"]


def test_pre_requisito_satisfeito_pelo_perfil(pronto):
    from cti.motor import perfil
    caso, P = pronto
    perfil.perfil(caso)
    out = runner.executar_tecnica(caso, "estatistica.stacking", P, PARAMS, executor="stdlib")
    assert not any("op.perfil" in a for a in out.get("avisos", []))


def test_entrada_truncada_chega_ao_ctx(caso):
    ingest.ingerir(caso, FIX / "okta.jsonl", execucao_origem="parcial(truncado)")
    led = Ledger(caso)
    L = led.acrescentar("linha", {"titulo": "t", "capacidade": "C2", "finalidade": "f", "escopo": {"x": 1}})["id"]
    P = led.acrescentar("passo", {"linha": L, "proposito": "p"})["id"]
    visto = {}

    class Falsa:
        ID, VERSAO, EXECUTORES = "teste.ctx", "1.0", ("stdlib",)

        @staticmethod
        def executar(eventos, params, ctx):
            visto.update(ctx)
            return {"itens": [], "n_total": 0, "avisos": ["aviso_da_tecnica"], "insuficiente": "entrada-truncada",
                    "detalhe": {"k": 1}}

    reg, erros = tecnicas.descobrir()
    tecnicas.descobrir.cache_clear()
    try:
        import cti.motor.runner as r
        orig = r._tecnicas.obter
        r._tecnicas.obter = lambda tid: Falsa if tid == "teste.ctx" else orig(tid)
        out = runner.executar_tecnica(caso, "teste.ctx", P, {})
    finally:
        r._tecnicas.obter = orig
    assert visto["truncado"] is True and visto["execucao_entrada"] == "parcial(truncado)"
    res = Ledger(caso).por_id()[out["resultado"]]
    assert "aviso_da_tecnica" in res["avisos"] and "insuficiente(entrada-truncada)" in res["avisos"]
    assert res["observacao"] == "nao-observado"
    art = json.loads((caso / out["caminho"]).read_text())
    assert art["detalhe"] == {"k": 1} and art["entrada"]["execucao"] == "parcial(truncado)"


def test_receita(pronto, tmp_path):
    caso, P = pronto
    out = runner.executar_tecnica(caso, None, P, {"minimo": 1}, executor="stdlib", receita="mfa-fatigue")
    regs = Ledger(caso).por_id()
    assert regs[out["resultado"]]["receita"] == "mfa-fatigue" and regs[out["artefato"]]["receita"] == "mfa-fatigue"
    art = json.loads((caso / out["caminho"]).read_text())
    assert art["parametros"]["minimo"] == 1 and art["parametros"]["filtro"]["classe"] == "autenticacao"
    assert out["n_total"] >= 1  # ana: mfa_negado no Okta e no Entra


def test_registro_descobre_tecnicas_e_pula_auxiliares():
    reg, erros = tecnicas.descobrir()
    assert "estatistica.stacking" in reg and not any(k.startswith("_") for k in erros)
    lista, _ = tecnicas.listar()
    st = next(t for t in lista if t["id"] == "estatistica.stacking")
    assert st["sql"] is True and st["executores"] == ["stdlib", "duckdb"]


def test_cli_tecnica_e_tecnicas(pronto):
    caso, P = pronto
    r = rodar("scripts/motorctl", "tecnica", "estatistica.stacking", "--caso", caso.name, "--passo", P,
              "--params", json.dumps(PARAMS), "--executor", "stdlib", env={"CTI_MOTOR_SEM_VENV": "1"})
    d = json.loads(r.stdout)
    assert d["execucao"] == "completo" and d["resultado"].startswith("X-")
    r = rodar("scripts/motorctl", "tecnica", "estatistica.stacking", "--caso", caso.name, "--passo", "P-0042",
              "--params", "{}", env={"CTI_MOTOR_SEM_VENV": "1"}, check=False)
    assert r.returncode == 2 and json.loads(r.stdout)["motivo"] == "passo-inexistente"
    r = rodar("scripts/motorctl", "tecnicas", env={"CTI_MOTOR_SEM_VENV": "1"})
    assert "estatistica.stacking" in r.stdout
    assert Ledger(caso).verificar_cadeia()[0]


def test_volume_acima_do_teto_stdlib(pronto, monkeypatch):
    caso, P = pronto
    import cti.motor.runner as r
    monkeypatch.setattr(r, "tetos", lambda: {**store_tetos(), "eventos_stdlib": 5})
    with pytest.raises(runner.ErroRunner) as e:
        runner.executar_tecnica(caso, "estatistica.stacking", P, PARAMS)
    assert e.value.motivo == "volume-acima-do-fallback"


def store_tetos():
    from cti.motor import tetos
    return tetos()


def test_store_estado(pronto):
    caso, _ = pronto
    est = store.estado(caso)
    assert est["n_eventos"] == store.indice(caso)["n_eventos"] and len(est["ingestoes"]) == 4
    assert est["executores"]["stdlib"] == "disponivel"
