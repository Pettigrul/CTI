"""Disponibilidade calculada (ADR 0022; spec §10): camadas de instalação, runtime e caso."""
import json

import pytest
from conftest import rodar

from cti import disponibilidade as D


@pytest.fixture
def sem_duckdb(monkeypatch):
    real = D._modulo_disponivel
    monkeypatch.setattr(D, "_modulo_disponivel", lambda n: False if n == "duckdb" else real(n))


def _cap(r, cid):
    return next(c for c in r["capacidades"] if c["id"] == cid)


def test_sem_duckdb_tecnicas_caem_para_stdlib_ou_indisponivel(casos, sem_duckdb):
    r = D.calcular()
    assert r["dependencias"]["duckdb"] is False
    tecs = {t["id"]: t["estado"] for c in r["capacidades"] for t in c["tecnicas"]}
    from cti.kb import tecnicas_analiticas
    for t in tecnicas_analiticas():
        ld = [e for e in t.get("executores") or [] if e.get("tipo") == "L-D"]
        if t["id"] in tecs and ld and {e.get("runtime") for e in ld} == {"stdlib", "duckdb"}:
            assert tecs[t["id"]] in ("fallback(dependencia: duckdb)", "disponivel"), t["id"]
    assert any(e == "fallback(dependencia: duckdb)" for e in tecs.values())
    so_duck = [t["id"] for t in tecnicas_analiticas()
               if [e.get("runtime") for e in t.get("executores") or [] if e.get("tipo") == "L-D"] == ["duckdb"]
               and not [e for e in t["executores"] if e.get("tipo") != "L-D"]]
    for tid in so_duck:
        if tid in tecs:
            assert tecs[tid] == "indisponivel(dependencia: duckdb)"
    assert _cap(r, "C12")["estado"] == "fallback(dependencia: duckdb)"


def test_c13_sem_detctl_indisponivel_com_alternativa(casos, monkeypatch):
    ferr = D.ferramentas()
    monkeypatch.setattr(D, "ferramentas", lambda: {**ferr, "detctl": False})
    c = D.calcular(capacidade="C13")["capacidades"][0]
    assert c["estado"] == "indisponivel(ferramenta: detctl)" and "alternativa" in c


def test_runtime_nao_medido_e_medido(casos):
    rc = D.capacidades_runtime("agy")
    assert all(v["estado"] == "nao-verificada" for v in rc.values())
    d = D.medir("agy")
    assert (casos.parent / ".cti" / "disponibilidade" / "agy.json").exists()
    assert set(d["capacidades"]) == set(D.CAP_RUNTIME)
    linha = D.resumo("agy")
    assert linha.startswith("Disponibilidade agy (medido ") and "hook-pre-tool: " in linha
    # verificação humana gravada sobrevive a nova medição
    p = casos.parent / ".cti" / "disponibilidade" / "agy.json"
    dado = json.loads(p.read_text())
    dado["capacidades"]["revisao-isolada"] = {"estado": "disponivel", "verificacao": "humana", "em": "x"}
    p.write_text(json.dumps(dado))
    assert D.medir("agy")["capacidades"]["revisao-isolada"]["estado"] == "disponivel"


def test_estado_capacidade_contrato_do_ciclo(casos):
    e = D.estado_capacidade(capacidade="C12")
    assert set(e) == {"estado", "motivos"} and e["estado"].split("(")[0] in D.SEV
    e = D.estado_capacidade(capacidade="runtime:revisao-isolada")
    assert e["estado"] == "nao-verificada" and e["motivos"]
    assert D.estado_capacidade(capacidade="runtime:inexistente")["estado"] == "nao-verificada"


def test_camada_do_caso(caso):
    r = D.calcular(caso, "C2")
    assert _cap(r, "C2")["estado"].startswith("indisponivel(dado: telemetria")
    (caso / "work").mkdir(exist_ok=True)
    (caso / "work" / "eventos.jsonl").write_text("{}\n")
    assert not D.calcular(caso, "C2")["capacidades"][0]["estado"].startswith("indisponivel(dado")
    sem_caso = D.calcular(capacidade="C2")["capacidades"][0]
    assert sem_caso["pendente_caso"] == ["dado:telemetria-no-caso"]


def test_cli_disponivel_e_status(caso):
    r = rodar("scripts/cases.py", "disponivel", caso.name, "--capacidade", "C13")
    assert "C13 " in r.stdout and "capacidades de runtime:" in r.stdout
    st = rodar("scripts/cases.py", "status").stdout
    assert sum(1 for x in st.splitlines() if x.startswith("Disponibilidade ")) == len(D.RUNTIMES)
    r = rodar("scripts/cases.py", "disponivel", "--capacidade", "C99", check=False)
    assert r.returncode == 1
