"""Testes do gate comum (scripts/guard.py) e das configs geradas por sync-agents.py.

Princípio (ADR 0006): o harness avisa, pede confirmação e registra; não trava o especialista.
Só o deny explícito de scripts/policy.json bloqueia, e ele vem da config nativa de cada runtime.
"""
import json
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GUARD = ROOT / "scripts" / "guard.py"


def load_sync():
    import importlib.util
    spec = importlib.util.spec_from_file_location("sync_agents", ROOT / "scripts" / "sync-agents.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run(fmt, stdin=None, argv_extra=()):
    return subprocess.run([sys.executable, str(GUARD), "--format", fmt, *argv_extra], input=stdin,
                          capture_output=True, text=True)


# --- decisões básicas ------------------------------------------------------------

def politica_com_deny(tmp_path):
    """A política real não nega nenhuma tool MCP; o mecanismo de deny é testado com uma sintética."""
    pol = json.loads((ROOT / "scripts" / "policy.json").read_text())
    pol["deny"] = {"exemplo": ["apagar_tudo"]}
    p = tmp_path / "policy.json"
    p.write_text(json.dumps(pol))
    return {"CTI_POLICY": str(p)}


def test_claude_nega_tool_destrutiva(tmp_path):
    import os
    r = subprocess.run([sys.executable, str(GUARD), "--format", "claude"], capture_output=True, text=True,
                       input=json.dumps({"tool_name": "mcp__exemplo__apagar_tudo", "tool_input": {}}),
                       env={**os.environ, **politica_com_deny(tmp_path)})
    assert r.returncode == 2


def test_claude_pede_confirmacao_para_urlscan_publico():
    r = run("claude", json.dumps({"tool_name": "mcp__cti-extra__urlscan_submit",
                                  "tool_input": {"visibility": "public"}}))
    assert r.returncode == 0
    out = json.loads(r.stdout)["hookSpecificOutput"]
    assert out["permissionDecision"] == "ask"


def test_claude_deixa_passar_tool_comum():
    r = run("claude", json.dumps({"tool_name": "mcp__virustotal__get_ip_report", "tool_input": {}}))
    assert r.returncode == 0


# --- falha do guard pede confirmação, não bloqueia nem passa em silêncio ---------

def test_claude_falha_pede_confirmacao():
    r = run("claude", "isto não é json")
    assert r.returncode == 0
    out = json.loads(r.stdout)["hookSpecificOutput"]
    assert out["permissionDecision"] == "ask" and "guard.py falhou" in out["permissionDecisionReason"]


def test_agy_falha_pede_confirmacao():
    r = run("agy", "{quebrado")
    assert r.returncode == 0  # o agy ignora exit != 0; a decisão precisa vir no stdout
    assert json.loads(r.stdout)["decision"] == "force_ask"


def test_pi_falha_pede_confirmacao():
    r = run("pi", argv_extra=("{quebrado",))
    assert json.loads(r.stdout)["decision"] == "ask"


# --- configs geradas (#29, #30, #31, #32) ----------------------------------------

def test_claude_hook_nao_trava_e_deny_vem_das_permissoes():
    settings = json.loads(load_sync().claude_settings())
    entry = settings["hooks"]["PreToolUse"][0]
    assert entry["matcher"] == "mcp__cti-extra__urlscan_submit"
    assert all("onFailure" not in h for h in entry["hooks"])
    mod = load_sync()
    mod.POLICY = {**mod.POLICY, "deny": {"cti-extra": ["apagar_tudo"]}}
    assert "mcp__cti-extra__apagar_tudo" in json.loads(mod.claude_settings())["permissions"]["deny"]


def test_codex_pede_aprovacao_nas_tools_ask():
    mod = load_sync()
    cfg = tomllib.loads(mod.codex_example())
    for srv, tools in mod.POLICY["ask"].items():
        for tool in tools:
            assert cfg["mcp_servers"][srv]["tools"][tool]["approval_mode"] == "prompt", (srv, tool)


def test_agy_desabilita_tools_negadas():
    mod = load_sync()
    _, literals = mod.env_plan()
    cfg = mod.agy_config(literals)
    for srv, tools in mod.POLICY["deny"].items():
        assert set(tools) <= set(cfg["mcpServers"][srv].get("disabledTools", [])), srv


def test_agy_hooks_ancorados_no_plugin_root():
    hooks = (ROOT / ".agents" / "plugins" / "cti" / "hooks.json").read_text()
    assert "../../../scripts" not in hooks.replace("${PLUGIN_ROOT}/../../../scripts", "")
    assert "${PLUGIN_ROOT}" in hooks


# --- urlscan: padrão private, outros valores com confirmação ----------------------

def test_servidor_urlscan_aceita_as_tres_visibilidades_com_padrao_private():
    src = (ROOT / "vendor" / "cti-extra-mcp" / "server.py").read_text()
    trecho = src[src.index("async def urlscan_submit"):src.index("# --- WhoisXMLAPI")]
    assert 'visibility: str = "private"' in trecho
    assert '("private", "public", "unlisted")' in trecho
