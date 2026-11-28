#!/usr/bin/env python3
"""Gate de tools MCP comum a todos os agentes, a partir de scripts/policy.json.

  guard.py --format claude   stdin no formato PreToolUse do Claude Code (exit 2 bloqueia)
  guard.py --format agy      stdin no formato PreToolUse do agy (decision em JSON no stdout)
  guard.py --format pi '<json {"tool": "mcp__srv__tool", "input": {...}}>'  (extensão do pi)

Decisões: deny (bloqueia), ask (pede aprovação), pass (o agente segue a regra padrão dele).

Princípio (ADR 0006): o harness avisa, pede confirmação e registra; não trava o especialista.
- deny só para o que scripts/policy.json nega explicitamente (o deny primário vem da config nativa).
- argumento fora do permitido (require_args) pede confirmação, não bloqueia.
- erro do próprio guard (entrada inválida, política ilegível) pede confirmação: nem bloqueia por bug
  do harness, nem deixa a regra passar em silêncio. O agy ignora exit != 0, por isso recebe a
  decisão no stdout com exit 0.
"""
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
POLICY = None  # carregada em main(), dentro do tratamento de falha


def load_policy():
    global POLICY
    import os
    caminho = Path(os.environ.get("CTI_POLICY") or HERE / "policy.json")  # CTI_POLICY: só para testes
    POLICY = json.loads(caminho.read_text(encoding="utf-8"))


def norm(name):
    return re.sub(r"[^A-Za-z0-9_]", "_", name or "").lower()


def lookup(table, server, tool):
    for srv, tools in table.items():
        if norm(srv) == server and tool in {norm(t) for t in tools}:
            return True
    return False


def decide(server, tool, args):
    """server/tool já normalizados; server pode ser '' quando o agente não informa."""
    def match(table):
        if server:
            return lookup(table, server, tool)
        return any(tool in {norm(t) for t in ts} for ts in table.values())

    if match(POLICY["deny"]):
        return "deny", f"{tool}: bloqueado pela política do harness (scripts/policy.json)"
    for key, rules in POLICY.get("require_args", {}).items():
        srv, _, name = key.partition("/")
        if tool == norm(name) and (not server or server == norm(srv)):
            for arg, allowed in rules.items():
                if args.get(arg) not in allowed:
                    return "ask", (f"{tool}: {arg}={args.get(arg)!r} foge do padrão do harness "
                                   f"({allowed[0]!r}); confirme se é intencional")
    if match(POLICY["ask"]):
        return "ask", f"{tool}: grava ou expõe dados fora do agente; confirme"
    return "pass", ""


def split_mcp_name(name):
    m = re.match(r"^mcp__(.+?)__(.+)$", name or "")
    return (norm(m.group(1)), norm(m.group(2))) if m else ("", norm(name))


def deep_args(obj):
    """Achata args aninhados ou serializados como string JSON (formato do agy varia)."""
    out = {}
    if isinstance(obj, str):
        try:
            obj = json.loads(obj)
        except ValueError:
            return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, str)) and k.lower() in {"arguments", "args", "input", "toolcall", "tool_input"}:
                out.update(deep_args(v))
            else:
                out.setdefault(k, v)
    return out


def agy_identify(event):
    call = event.get("toolCall") or {}
    args = deep_args(call.get("args") or {})
    server = norm(args.get("ServerName") or args.get("serverName") or args.get("server_name") or "")
    tool = args.get("ToolName") or args.get("toolName") or args.get("tool_name") or args.get("name") or ""
    if not tool:
        server2, tool = split_mcp_name(call.get("name", ""))
        server = server or server2
    srv_from_name, tool = split_mcp_name(tool) if str(tool).startswith("mcp__") else ("", norm(tool))
    server = server or srv_from_name
    # Plugins do agy podem prefixar o servidor com "<plugin>_" (aqui, "cti_").
    known = {norm(n) for n in json.loads((HERE.parent / ".mcp.json").read_text())["mcpServers"]}
    if server not in known and server.startswith("cti_") and server[4:] in known:
        server = server[4:]
    return server, tool, args


def fmt_arg():
    return sys.argv[sys.argv.index("--format") + 1] if "--format" in sys.argv else "claude"


def claude_ask(reason):
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                             "permissionDecision": "ask",
                                             "permissionDecisionReason": reason}}, ensure_ascii=False))
    return 0


def fail_ask(fmt, err):
    reason = f"guard.py falhou ({type(err).__name__}: {err}); a política não foi avaliada, confirme a chamada"
    if fmt == "pi":
        print(json.dumps({"decision": "ask", "reason": reason}, ensure_ascii=False))
        return 0
    if fmt == "agy":
        print(json.dumps({"decision": "force_ask", "reason": reason}, ensure_ascii=False))
        return 0
    return claude_ask(reason)


def rastrear(fmt, server, tool, decision):
    """Rastro opcional para o `doctor --smoke` (CTI_GUARD_TRACE=<arquivo>): prova que o runtime chamou o hook."""
    import os
    destino = os.environ.get("CTI_GUARD_TRACE")
    if destino:
        try:
            with open(destino, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"formato": fmt, "servidor": server, "tool": tool, "decisao": decision}) + "\n")
        except OSError:
            pass


def main():
    fmt = fmt_arg()
    import os
    if os.environ.get("CTI_GUARD_AUSENTE"):
        # `doctor --smoke`, sonda deny-nativo: o guard se comporta como ausente para provar o deny da config.
        if fmt in ("pi", "agy"):
            print(json.dumps({"decision": "pass" if fmt == "pi" else "ask", "reason": "guard ausente (smoke)"}))
        return 0
    try:
        load_policy()
        return run(fmt)
    except Exception as err:  # noqa: BLE001 — qualquer falha pede confirmação
        return fail_ask(fmt, err)


def run(fmt):
    if fmt == "pi":
        event = json.loads(sys.argv[-1])
        server, tool = split_mcp_name(event.get("tool", ""))
        decision, reason = decide(server, tool, event.get("input") or {})
        rastrear(fmt, server, tool, decision)
        print(json.dumps({"decision": decision, "reason": reason}))
        return 0
    event = json.load(sys.stdin)
    if fmt == "agy":
        server, tool, args = agy_identify(event)
        decision, reason = decide(server, tool, args)
        rastrear(fmt, server, tool, decision)
        mapped = {"deny": "deny", "ask": "force_ask", "pass": "ask"}[decision]
        print(json.dumps({"decision": mapped, "reason": reason or "tool MCP: confirme"}))
        return 0
    server, tool = split_mcp_name(event.get("tool_name", ""))
    decision, reason = decide(server, tool, event.get("tool_input") or {})
    rastrear(fmt, server, tool, decision)
    if decision == "deny":
        print(reason, file=sys.stderr)
        return 2
    if decision == "ask":
        return claude_ask(reason)
    return 0


if __name__ == "__main__":
    sys.exit(main())
