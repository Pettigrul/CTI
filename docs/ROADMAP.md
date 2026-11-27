# Roadmap do harness

Estado do próprio harness: o que falta e o que foi decidido. Casos de investigação ficam em `cases/`.
Atualize este arquivo quando fechar um item ou descobrir um gap.

## Pendente

| # | Item | Por quê | Aceite |
|---|---|---|---|
| H-1 | Rotacionar as chaves expostas no commit `d2e22b0` (VT, Shodan, Censys, OTX, Pulsedive, AbuseIPDB, abuse.ch, urlscan, WhoisXML, Hybrid, Serper, GitHub, MISP admin) | Foram enviadas ao GitHub antes de entrar no `.gitignore`. O histórico não foi reescrito, por decisão de 2026-11-27. | Cada chave revogada no painel do serviço e a nova só em `.env` / `settings.local.json` / `.codex/config.toml` |
| H-2 | Revisar os 6 casos `legado` | Migrados sem a base de autorização nem o TLP confirmados | `cases.py check` sem avisos de legado |
| H-3 | Smoke test de MCP no `doctor` (handshake + `tools/list` por servidor) | Hoje o doctor confere caminhos, não se o servidor sobe | `doctor.sh --mcp` lista as tools de cada servidor ou a falha |
| H-4 | MISP read-only por construção (P0-1 de `research/cti-benchmark/04-roadmap.md`) | O bloqueio atual é por permissão de cliente (Claude e Codex), não no servidor | Nenhuma tool destrutiva em `tools/list` |
| H-5 | Conjunto de avaliação: 3–5 casos-ouro com veredito conhecido, para comparar o harness antes e depois de cada mudança | Hoje só há teste do `dorkctl` | Script que roda os casos-ouro e compara veredito e lacunas |
| H-6 | Envelope de proveniência para conteúdo não confiável (páginas, pastes, kits) que chega ao LLM | Risco de prompt injection vindo de infraestrutura adversária | Conteúdo bruto entra marcado como dado, nunca como instrução |
| H-8 | Confirmar em sessão real do agy o nome da tool MCP no hook (`matcher: mcp_tool`) e o formato dos `args` | Derivado da documentação embutida (`CORTEX_STEP_TYPE_MCP_TOOL`), sem sessão real; o `guard.py --format agy` aceita as variações prováveis | Em sessão do agy, `misp.delete_event` é negado e `urlscan_submit` público é bloqueado |
| H-9 | "Pedir aprovação" por tool no Codex | `config.example.toml` só gera `disabled_tools` (deny); as tools de `ask` seguem a aprovação padrão do Codex | Mecanismo de aprovação por tool confirmado e gerado por `sync-agents.py` |
| H-7 | Gaps de fonte: passive DNS dedicado (SecurityTrails/DomainTools), Timesketch, case management (TheHive), OpenCTI | Ver avaliação em `docs/AMBIENTE.md` e `research/` | Decisão registrada aqui para cada um |

## Decisões

- **2026-11-27 — Reorganização.** Casos unificados em `cases/` (antes `incidents/`, `research/dork-cases/` e `IPsIoCs.md` na raiz), mantidos no git (repo privado). Skills com fonte única em `.agents/skills/`. Segredos fora do git sem reescrever o histórico. `CTI-pipeline/` saiu do repositório: vive em `../CTI-pipeline`.
- **Escopo de projeto, não global.** Skills e MCPs de CTI ficam no projeto (`docs/AMBIENTE.md` §7).
- **2026-11-27 — Quatro agentes.** Claude Code, Codex, pi e agy a partir de duas fontes (`.mcp.json`, `scripts/policy.json`) e um gate comum (`scripts/guard.py`). Configs geradas por `sync-agents.py`; chaves só pelo ambiente (`with-env.sh`).
- **Gates estruturais em vez de prosa** para as regras de maior risco: hook do urlscan privado, permissões do MISP, `cases.py check`.
