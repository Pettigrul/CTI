@AGENTS.md

## Específico do Claude Code

- `.claude/settings.json` é versionado e tem as `permissions` geradas de `scripts/policy.json`, o hook PreToolUse (`scripts/guard.py`) e o SessionStart (`.claude/hooks/session-start.sh`). Suas preferências e chaves pessoais ficam em `.claude/settings.local.json`, fora do git.
- `/mcp` mostra os servidores ativos. Se um aparecer como "Connection closed", siga `docs/AMBIENTE.md` §6.
