@AGENTS.md

## Específico do Claude Code

- Os guardrails ficam em `.claude/settings.json` (versionado): bloqueio das tools destrutivas do MISP, aprovação para escrita no MISP e para `urlscan_submit`, leitura de `.env` negada, e os hooks em `.claude/hooks/`. Suas preferências e chaves pessoais ficam em `.claude/settings.local.json`, fora do git.
- `/mcp` mostra os servidores ativos. Se um aparecer como "Connection closed", siga `docs/AMBIENTE.md` §6.
