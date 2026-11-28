"""kbctl e catálogo (ADR 0009; spec §10; NF-03 sem rede, NF-04 rebuild determinístico)."""
import json
import shutil
import socket

import pytest
from conftest import ROOT, rodar

from cti import kb
from cti.kb import build, cli, consulta

FIX = ROOT / "tests" / "fixtures" / "kb"


@pytest.fixture
def sem_rede(monkeypatch):
    def recusa(*a, **k):
        raise AssertionError("kbctl tentou abrir socket")

    monkeypatch.setattr(socket, "socket", recusa)
    monkeypatch.setattr(socket, "create_connection", recusa)


@pytest.fixture
def kb_tmp(tmp_path, monkeypatch):
    """knowledge/ temporário com fontes.yaml de fixture (nunca toca o catálogo real)."""
    k = tmp_path / "knowledge"
    (k / "catalogo").mkdir(parents=True)
    shutil.copytree(ROOT / "knowledge" / "curado", k / "curado")
    (k / "catalogo" / "fontes.yaml").write_text(
        "fontes:\n"
        "  - {id: attack-enterprise, nome: fixture, classe: attack, arquivo: attack/enterprise.jsonl, "
        "compilador: attack-stix, licenca: LicenseRef-MITRE-ATTACK, url: \"https://attack.mitre.org/\", versao: auto}\n"
        "  - {id: lolbas, nome: lolbas, classe: lol, arquivo: lol/lolbas.jsonl, compilador: lolbas-json, "
        "licenca: GPL-3.0-only, url: \"https://lolbas-project.github.io/\", versao: auto}\n", encoding="utf-8")
    monkeypatch.setenv("CTI_KNOWLEDGE", str(k))
    return k


def _origens():
    return {"attack-enterprise": str(FIX / "mini-attack.json"), "lolbas": str(FIX / "mini-lolbas.json")}


def test_build_deterministico_e_manifesto(kb_tmp, sem_rede):
    m1 = build.build(_origens(), log=lambda *_: None)
    bytes1 = (kb_tmp / "catalogo" / "attack" / "enterprise.jsonl").read_bytes()
    m2 = build.build(_origens(), log=lambda *_: None)
    assert m1 == m2
    assert (kb_tmp / "catalogo" / "attack" / "enterprise.jsonl").read_bytes() == bytes1
    assert m1["fontes"]["attack-enterprise"]["versao"] == "2026-01-03"
    assert m1["fontes"]["attack-enterprise"]["por_tipo"] == {"software": 1, "tatica": 1, "tecnica": 3}
    assert (kb_tmp / "catalogo" / "NOTICE").exists()
    assert (kb_tmp / "catalogo" / "LICENSES" / "GPL-3.0-only.txt").exists()
    assert all(e == "ok" for _, e, _ in build.verificar())
    # arquivo adulterado é detectado
    p = kb_tmp / "catalogo" / "attack" / "enterprise.jsonl"
    p.write_bytes(bytes1 + b"\n")
    assert ("attack-enterprise", "divergente") in {(f, e) for f, e, _ in build.verificar()}


def test_registro_de_catalogo_tem_procedencia(kb_tmp):
    build.build(_origens(), log=lambda *_: None)
    for linha in (kb_tmp / "catalogo" / "attack" / "enterprise.jsonl").read_text().splitlines():
        r = json.loads(linha)
        assert {"fonte", "url", "versao", "licenca"} <= set(r) and r["licenca"]


def test_revogada_vira_canonica_e_deteccao(kb_tmp, sem_rede):
    build.build(_origens(), log=lambda *_: None)
    linhas, rc = consulta.tecnica("T9001")
    texto = "\n".join(linhas)
    assert rc == 0 and "REVOGADA → canônica: T9002" in texto and "DET9001" in texto and "DC0032 Process Creation" in texto
    assert "subtécnicas: T9002.001" in texto
    assert "kb:attack-enterprise:T9002@2026-01-03" in texto
    linhas, rc = consulta.lol("certutil.exe")
    assert rc == 0 and "T1105" in "\n".join(linhas)


def test_catalogo_real_t1562_001_canonica_t1685(sem_rede):
    linhas, rc = consulta.tecnica("T1562.001")
    if not kb.registros("attack-enterprise"):
        pytest.skip("catálogo ATT&CK não compilado")
    assert rc == 0 and "canônica: T1685" in linhas[0]


def test_catalogo_real_em_sincronia_com_manifesto():
    estados = {f: e for f, e, _ in build.verificar()}
    assert all(e in ("ok", "nao-compilada") for e in estados.values()), estados


def test_todos_os_subcomandos_sem_rede(sem_rede, capsys):
    cmds = [["tecnica", "T1059.001"], ["fase", "credential-access"], ["regras"], ["regras", "R-X1"],
            ["exemplos", "estatistica.stacking"], ["campos", "udm", "--validar", "network.ip"], ["cartao", "kerberoasting"],
            ["chave", "ProcessGuid"], ["lol", "certutil.exe"], ["termo", "motivador"], ["ameaca", "grandoreiro"],
            ["estado"], ["capacidade", "C8"], ["analitica", "estatistica.stacking"], ["kb", "fetch"]]
    for c in cmds:
        cli.main(c)
    out = capsys.readouterr().out
    assert "nada baixado" in out and "kb:" in out


def test_campos_validar_udm():
    linhas, rc = consulta.campos("udm", "network.ip")
    if "sem catálogo" in linhas[0]:
        pytest.skip("mapa secops-udm ausente")
    assert rc == 1 and "inexistente" in linhas[0]
    linhas, rc = consulta.campos("udm", "principal.ip")
    assert rc == 0


def test_chave_ativa_e_a_provar():
    linhas, rc = consulta.chave("ProcessGuid")
    if "ausente" in linhas[0]:
        pytest.skip("chaves.yaml ausente")
    texto = "\n".join(linhas)
    assert rc == 0 and "escopo" in texto and "sentinelas" in texto and "caminho" in texto
    nao_ativa = next((c for c in kb.chaves() if c.get("estado") != "ativa"), None)
    if nao_ativa:
        linhas, rc = consulta.chave(nao_ativa["id"])
        assert rc == 1 and "R-G1" in "\n".join(linhas)


def test_capacidade_lista_tecnicas_de_serve_a():
    linhas, rc = consulta.capacidade("C8")
    tecs = [t["id"] for t in kb.tecnicas_analiticas() if "C8" in (t.get("serve_a") or [])]
    assert rc == 0 and all(t in "\n".join(linhas) for t in tecs)


def test_kbctl_executavel_e_fetch_so_imprime():
    r = rodar("scripts/kbctl", "kb", "fetch")
    assert "baixaria https://" in r.stdout and "nada baixado" in r.stdout
    assert not (ROOT / "knowledge" / "cache").exists()


def test_indice_cabe_no_orcamento():
    assert len(kb.indice_texto().encode()) <= 1536
