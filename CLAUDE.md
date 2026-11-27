@AGENTS.md

## Específico do Claude Code

- `.claude/settings.json` é versionado e tem as `permissions` geradas de `scripts/policy.json`, o hook PreToolUse (`scripts/guard.py`) e o SessionStart (`.claude/hooks/session-start.sh`). Suas preferências e chaves pessoais ficam em `.claude/settings.local.json`, fora do git.
- `/mcp` mostra os servidores ativos. Se um aparecer como "Connection closed", siga `docs/AMBIENTE.md` §6.

## Agent skills

### Issue tracker

Issues do harness ficam no GitHub Issues de `Pettigrul/CTI`, via `gh`. See `docs/agents/issue-tracker.md`.

### Triage labels

Os cinco papéis canônicos com os nomes padrão (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: `GLOSSARY.md` e `docs/adr/` na raiz, criados sob demanda. See `docs/agents/domain.md`.
