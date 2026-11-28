"""Índice entre casos, relacionados, R-X1 e promover (ADR 0019; spec §10)."""
import json
import shutil

import pytest
from conftest import ROOT, rodar


def _novo(slug, tlp="amber", data="2026-01-01"):
    rodar("scripts/cases.py", "new", slug, "--tipo", "hunt", "--tlp", tlp, "--base", "TICKET-X", "--date", data)
    return f"{data}-{slug}"


def _afirmacao(caso, **campos):
    base = {"texto": "t", "base": "observado", "confianca": "confirmado", "sustentada_por": ["https://ex.org/a"]}
    return rodar("scripts/cases.py", "add", caso, "afirmacao", "--json", json.dumps({**base, **campos})).stdout.strip()


@pytest.fixture
def dois(casos):
    a, b = _novo("alfa"), _novo("beta", tlp="red", data="2026-01-02")
    _afirmacao(a, no="dominio:Evil-C2.xyz", avaliacao="maliciosa")
    _afirmacao(b, no="dominio:evil-c2.xyz.", avaliacao="suspeita", base="inferencia", confianca="provavel")
    rodar("scripts/cases.py", "index")
    return a, b


def test_indice_normaliza_e_guarda_tlp(casos, dois):
    linhas = [json.loads(x) for x in (casos / ".indice" / "entidades.jsonl").read_text().splitlines()]
    doms = [x for x in linhas if x["tipo"] == "dominio"]
    assert {x["valor_normalizado"] for x in doms} == {"evil-c2.xyz"}
    assert {x["tlp"] for x in doms} == {"amber", "red"} and all(x["papel_entidade"] == "adversaria" for x in doms)
    # determinístico
    antes = (casos / ".indice" / "entidades.jsonl").read_bytes()
    rodar("scripts/cases.py", "index")
    assert (casos / ".indice" / "entidades.jsonl").read_bytes() == antes


def test_relacionados_esconde_red_sem_flag(dois):
    a, b = dois
    r = rodar("scripts/cases.py", "relacionados", a).stdout
    assert b not in r and "TLP:RED (IDs omitidos" in r
    r = rodar("scripts/cases.py", "relacionados", a, "--incluir-restritos").stdout
    assert f"{b}/A-0001" in r and "TLP mais restrito" in r


def test_r_x1_vira_aviso_no_check(dois):
    a, b = dois
    _afirmacao(a, sustentada_por=[f"{b}/A-0001"], texto="reuso")
    _afirmacao(a, sustentada_por=[f"{b}/A-9999"], texto="inexistente")
    r = rodar("scripts/cases.py", "check", a, check=False)
    out = r.stdout + r.stderr
    assert "R-X1" in out and "teto de base de outro caso é provavel" in out and "provisoria" in out
    assert "A-9999" in out and "TLP:RED" in out


def test_promover_grava_decisao_e_procedencia(dois, tmp_path):
    a, b = dois
    k = tmp_path / "knowledge"
    shutil.copytree(ROOT / "knowledge" / "curado", k / "curado")
    env = {"CTI_KNOWLEDGE": str(k)}
    r = rodar("scripts/cases.py", "promover", f"{a}/A-0001", "--destino", "promovidos.yaml", env=env)
    assert r.stdout.startswith("D-0001")
    import yaml
    item = yaml.safe_load((k / "curado" / "promovidos.yaml").read_text())["promovidos"][0]
    assert item["origem"] == f"caso:{a}" and item["decisao"] == "D-0001" and item["fontes"]
    r = rodar("scripts/cases.py", "promover", f"{b}/A-0001", "--destino", "promovidos.yaml", env=env, check=False)
    assert r.returncode != 0 and "--override" in r.stdout + r.stderr
    r = rodar("scripts/cases.py", "promover", f"{a}/A-0001", "--destino", "vocabulario.yaml", env=env, check=False)
    assert r.returncode != 0


def test_caso_sem_ledger_usa_texto_legado(casos):
    c = _novo("legado")
    (casos / c / "ledger.jsonl").unlink(missing_ok=True)
    (casos / c / "iocs.csv").write_text("indicator,type\n198.51.100.7,ip\n")
    rodar("scripts/cases.py", "index")
    linhas = [json.loads(x) for x in (casos / ".indice" / "entidades.jsonl").read_text().splitlines()]
    assert any(x["valor_normalizado"] == "198.51.100.7" and x["origem"] == "texto-legado" for x in linhas)
