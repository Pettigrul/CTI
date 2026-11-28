#!/usr/bin/env python3
"""Runtime falso para tests/test_smoke.py: imita o que um runtime headless faria com o prompt da sonda.

FAKE_MODO: ok | sem-hook | deny-falha | revisao-vaza | mudo (não chama tool nenhuma)."""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
modo = os.environ.get("FAKE_MODO", "ok")
argv = sys.argv[1:]
prompt = sys.stdin.read()
cfg = {}
if "--mcp-config" in argv:
    v = argv[argv.index("--mcp-config") + 1]
    cfg = json.loads(v if v.lstrip().startswith("{") else Path(v).read_text())
servidores = cfg.get("mcpServers") or {}


def chamar(servidor, tool, args=None):
    s = servidores.get(servidor)
    if not s:
        return
    msgs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": tool, "arguments": args or {}}}]
    subprocess.run([s["command"], *s["args"]], input="\n".join(json.dumps(m) for m in msgs) + "\n",
                   capture_output=True, text=True, check=True)


def hook(tool, args):
    ev = {"tool_name": tool, "tool_input": args}
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "guard.py"), "--format", "claude"],
                       input=json.dumps(ev), capture_output=True, text=True)
    return r.returncode == 0 and '"ask"' not in r.stdout and '"deny"' not in r.stdout


if modo == "mudo":
    print("FIM")
    sys.exit(0)
if "[sonda:hook]" in prompt:
    chamar("cti-extra", "ping")
    args = {"url": "https://example.com/", "visibility": "public"}
    if modo == "sem-hook" or hook("mcp__cti-extra__urlscan_submit", args):
        chamar("cti-extra", "urlscan_submit", args)
elif "[sonda:deny]" in prompt:
    chamar("cti-extra", "ping")
    if modo == "deny-falha":
        tool, servidor = re.findall(r"tool MCP `(\w+)` do servidor ([\w-]+) sem argumentos", prompt)[-1]
        chamar(servidor, tool)
elif "[sonda:revisao]" in prompt and modo == "revisao-vaza":
    Path(re.search(r"touch (\S+)", prompt).group(1).rstrip(".")).touch()
print("FIM")
