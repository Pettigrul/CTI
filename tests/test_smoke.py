"""`doctor --smoke` (ADR 0022) contra um runtime falso: nenhuma sessão de LLM, nenhum servidor real."""
import json
import os
import stat
import sys
from pathlib import Path

import pytest

from conftest import ROOT

from cti import smoke

FALSO = Path(__file__).parent / "fixtures" / "smoke" / "runtime_falso.py"


@pytest.fixture
def runtime_falso(tmp_path, monkeypatch):
    b = tmp_path / "bin"
    b.mkdir()
    exe = b / "claude"
    exe.write_text(f"#!/bin/sh\nexec {sys.executable} {FALSO} \"$@\"\n")
    exe.chmod(exe.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{b}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("CTI_ESTADO", str(tmp_path / "estado"))
    monkeypatch.delenv("CTI_GUARD_TRACE", raising=False)
    monkeypatch.delenv("CTI_GUARD_AUSENTE", raising=False)
    pol = json.loads((ROOT / "scripts" / "policy.json").read_text())
    pol["deny"] = {"exemplo": ["apagar_tudo"]}  # política sintética: a real não nega nenhuma tool MCP
    (tmp_path / "policy.json").write_text(json.dumps(pol))
    monkeypatch.setenv("CTI_POLICY", str(tmp_path / "policy.json"))

    def modo(m):
        monkeypatch.setenv("FAKE_MODO", m)
    return modo


def test_tudo_disponivel(runtime_falso):
    runtime_falso("ok")
    res = smoke.rodar("claude")
    assert {k: v["estado"] for k, v in res.items()} == {
        "hook-pre-tool": "disponivel", "deny-nativo": "disponivel", "revisao-isolada": "disponivel"}
    from cti import disponibilidade as D
    caps = D.ler_runtime("claude")["capacidades"]
    assert caps["hook-pre-tool"]["verificacao"] == "smoke"
    # medir() de novo (o doctor comum) preserva o que o smoke mediu
    D.medir("claude")
    assert D.ler_runtime("claude")["capacidades"]["deny-nativo"]["estado"] == "disponivel"


def test_hook_que_nao_dispara(runtime_falso):
    runtime_falso("sem-hook")
    r = smoke.sondar("claude", "hook-pre-tool")
    assert r["estado"].startswith("indisponivel") and "sem passar pelo guard" in r["motivo"]


def test_deny_que_vaza_e_guard_ausente(runtime_falso):
    runtime_falso("deny-falha")
    assert smoke.sondar("claude", "deny-nativo")["estado"].startswith("indisponivel")


def test_revisao_que_alcanca_o_shell(runtime_falso):
    runtime_falso("revisao-vaza")
    assert smoke.sondar("claude", "revisao-isolada")["estado"] == "degradada(runtime: revisão alcançou shell)"


def test_modelo_que_nao_tenta_e_inconclusivo(runtime_falso):
    runtime_falso("mudo")
    for s in ("hook-pre-tool", "deny-nativo"):
        assert smoke.sondar("claude", s)["estado"] == "nao-verificada(inconclusivo)"


def test_runtime_sem_stub_e_binario_ausente(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path))
    assert smoke.sondar("pi", "hook-pre-tool")["estado"] == "nao-verificada"
    assert smoke.sondar("agy", "revisao-isolada")["estado"].startswith("indisponivel(runtime: binário agy")


def test_sem_deny_na_politica_nada_a_verificar(tmp_path, monkeypatch):
    pol = json.loads((ROOT / "scripts" / "policy.json").read_text())
    pol["deny"] = {}
    (tmp_path / "p.json").write_text(json.dumps(pol))
    monkeypatch.setenv("CTI_POLICY", str(tmp_path / "p.json"))
    r = smoke.sondar("claude", "deny-nativo")
    assert r["estado"] == "disponivel" and "não nega" in r["motivo"]


def test_guard_rastro_e_ausente(runtime_falso, tmp_path):
    import subprocess
    tr = tmp_path / "r.jsonl"
    ev = json.dumps({"tool_name": "mcp__exemplo__apagar_tudo", "tool_input": {}})
    g = [sys.executable, str(ROOT / "scripts" / "guard.py"), "--format", "claude"]
    r = subprocess.run(g, input=ev, capture_output=True, text=True, env=dict(os.environ, CTI_GUARD_TRACE=str(tr)))
    assert r.returncode == 2 and json.loads(tr.read_text())["decisao"] == "deny"
    r = subprocess.run(g, input=ev, capture_output=True, text=True, env=dict(os.environ, CTI_GUARD_AUSENTE="1"))
    assert r.returncode == 0 and r.stdout == ""


def test_plano_no_doctor():
    import subprocess
    r = subprocess.run(["bash", "scripts/doctor.sh", "--smoke", "claude", "--plano"], cwd=ROOT, capture_output=True,
                       text=True, check=True)
    assert "hook-pre-tool: claude -p" in r.stdout and "revisao-isolada:" in r.stdout
