#!/usr/bin/env python3
"""Gera a configuração de cada agente a partir das duas fontes únicas:

  .mcp.json            servidores MCP (formato Claude Code; é o que você edita)
  scripts/policy.json  guardrails (deny / ask / require_args)

Saídas geradas (não edite à mão):
  .claude/settings.json            bloco "permissions" (hooks preservados)
  .pi/mcp.json                     pi
  .agents/plugins/cti/mcp_config.json   agy (plugin de workspace)
  .codex/config.example.toml       Codex (modelo; o real é local)
  scripts/env-aliases.sh           aliases e padrões de variáveis, lido por with-env.sh

  sync-agents.py          grava tudo
  sync-agents.py --check  sai com 1 se algum arquivo estiver desatualizado
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MCP = json.loads((ROOT / ".mcp.json").read_text(encoding="utf-8"))["mcpServers"]
POLICY = json.loads((ROOT / "scripts" / "policy.json").read_text(encoding="utf-8"))
VAR = re.compile(r"^\$\{([A-Z0-9_]+)(?::-(.*))?\}$")
PLUGIN_ROOT_TO_REPO = "${PLUGIN_ROOT}/../../.."


def env_plan():
    """Para cada servidor: variáveis literais e aliases que o shell precisa exportar."""
    aliases, literals = {}, {}
    for name, srv in MCP.items():
        literals[name] = {}
        for key, value in (srv.get("env") or {}).items():
            m = VAR.match(value)
            if not m:
                literals[name][key] = value
                continue
            src, default = m.group(1), m.group(2)
            if key != src or default:
                aliases[key] = (src, default or "")
    return aliases, literals


def env_aliases_sh(aliases):
    lines = ["# Gerado por scripts/sync-agents.py a partir de .mcp.json. Não edite.",
             "# Nomes que alguns MCPs esperam, derivados das chaves do .env, e valores padrão.",
             "# O pi não expande ${VAR:-padrão} e o agy não expande nenhum ${VAR}; por isso o shell exporta tudo antes."]
    for key, (src, default) in sorted(aliases.items()):
        inner = f"${{{src}:-{default}}}" if src != key else default
        lines.append(f'export {key}="${{{key}:-{inner}}}"')
    return "\n".join(lines) + "\n"


def pi_config(literals):
    out = {}
    for name, srv in MCP.items():
        entry = {"command": srv["command"]}
        if srv.get("args"):
            entry["args"] = srv["args"]
        if literals[name]:
            entry["env"] = literals[name]
        hidden = POLICY["deny"].get(name, [])
        if hidden:
            entry["toolExposure"] = {t: "hidden" for t in hidden}
        out[name] = entry
    return {"mcpServers": out}


def agy_config(literals):
    out = {}
    for name, srv in MCP.items():
        args = list(srv.get("args") or [])
        args = [a.replace("./", PLUGIN_ROOT_TO_REPO + "/", 1) if a.startswith("./") else a for a in args]
        entry = {"command": srv["command"]}
        if args:
            entry["args"] = args
        if literals[name]:
            entry["env"] = literals[name]
        if POLICY["deny"].get(name):
            # deny por config nativa: o hook do agy falha aberto (decisão #29)
            entry["disabledTools"] = list(POLICY["deny"][name])
        out[name] = entry
    return {"mcpServers": out}


def toml_list(items):
    return "[" + ", ".join(json.dumps(i) for i in items) + "]"


def codex_example():
    head = """# Gerado por scripts/sync-agents.py a partir de .mcp.json e scripts/policy.json. Não edite.
# Modelo do .codex/config.toml (o real NÃO é versionado: contém chaves).
#   cp .codex/config.example.toml .codex/config.toml   e preencha os valores abaixo
# Instruções do agente: AGENTS.md. Skills: .agents/skills/. Inicie com: scripts/with-env.sh codex

[shell_environment_policy]
inherit = "core"

# Variáveis visíveis aos comandos de shell (ex.: dorkctl usa SERPER_API_KEY).
# Preencha só no config.toml local.
[shell_environment_policy.set]
"""
    keys = ["VIRUSTOTAL_API_KEY", "SHODAN_API_KEY", "CENSYS_API_KEY", "URLSCAN_API_KEY", "WHOISXMLAPI_KEY",
            "OTX_API_KEY", "ABUSEIPDB_API_KEY", "ABUSECH_AUTH_KEY", "PULSEDIVE_API_KEY", "HYBRID_API_KEY",
            "SERPER_API_KEY"]
    body = head + "".join(f'{k} = ""\n' for k in keys)
    for name, srv in MCP.items():
        body += f"\n[mcp_servers.{name}]\ncommand = {json.dumps(srv['command'])}\n"
        if srv.get("args"):
            body += f"args = {toml_list(srv['args'])}\n"
        env = list((srv.get("env") or {}).keys())
        if env:
            body += f"env_vars = {toml_list(env)}\n"
        if POLICY["deny"].get(name):
            body += f"disabled_tools = {toml_list(POLICY['deny'][name])}\n"
        if name == "misp":
            body += f"\n[mcp_servers.{name}.tools.search_by_attribute]\napproval_mode = \"approve\"\n"
        for tool in POLICY["ask"].get(name, []):
            # "ask" por tool: o Codex pede sempre com approval_mode = "prompt" (#32)
            body += f"\n[mcp_servers.{name}.tools.{tool}]\napproval_mode = \"prompt\"\n"
    return body


def claude_settings():
    path = ROOT / ".claude" / "settings.json"
    settings = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    deny = ["Read(./.env)", "Read(./.env.*)", "Read(./**/.env)"]
    deny += [f"mcp__{s}__{t}" for s, ts in POLICY["deny"].items() for t in ts]
    ask = [f"mcp__{s}__{t}" for s, ts in POLICY["ask"].items() for t in ts]
    settings["permissions"] = {"deny": deny, "ask": ask}
    # O deny e o ask vêm das permissões nativas; o hook só olha argumentos (require_args) e pede
    # confirmação. Sem onFailure: block, para um bug do harness não travar o especialista (ADR 0006).
    matcher = "|".join(f"mcp__{k.replace('/', '__')}" for k in POLICY.get("require_args", {}))
    hooks = settings.setdefault("hooks", {})
    hooks["PreToolUse"] = [{"matcher": matcher, "hooks": [
        {"type": "command", "command": "python3 \"$CLAUDE_PROJECT_DIR\"/scripts/guard.py --format claude"}]}]
    return json.dumps(settings, ensure_ascii=False, indent=2) + "\n"


def agents_md():
    """AGENTS.md com o bloco de skills gerado de .agents/skills/*/skill.yaml (ADR 0014)."""
    sys.path.insert(0, str(ROOT / "scripts"))
    from skills_check import bloco_agents
    texto = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
    ini, fim = "<!-- gerado:skills (scripts/sync-agents.py; não edite) -->", "<!-- /gerado:skills -->"
    a, b = texto.index(ini) + len(ini), texto.index(fim)
    recuo = texto[texto.rindex("\n", 0, b) + 1:b]
    linhas = [recuo + x for x in bloco_agents().strip().splitlines()]
    return texto[:a] + "\n" + "\n".join(linhas) + "\n" + recuo + texto[b:]


def outputs():
    aliases, literals = env_plan()
    js = lambda o: json.dumps(o, ensure_ascii=False, indent=2) + "\n"
    return {
        ROOT / ".claude" / "settings.json": claude_settings(),
        ROOT / ".pi" / "mcp.json": js(pi_config(literals)),
        ROOT / ".agents" / "plugins" / "cti" / "mcp_config.json": js(agy_config(literals)),
        ROOT / ".codex" / "config.example.toml": codex_example(),
        ROOT / "scripts" / "env-aliases.sh": env_aliases_sh(aliases),
        ROOT / "AGENTS.md": agents_md(),
    }


def main():
    check = "--check" in sys.argv
    stale = []
    for path, content in outputs().items():
        current = path.read_text(encoding="utf-8") if path.exists() else None
        if current == content:
            continue
        stale.append(path.relative_to(ROOT))
        if not check:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
    if check and stale:
        print("desatualizados (rode python3 scripts/sync-agents.py): " + ", ".join(map(str, stale)))
        return 1
    print(("atualizados: " + ", ".join(map(str, stale))) if stale else "configs dos agentes em dia")
    return 0


if __name__ == "__main__":
    sys.exit(main())
