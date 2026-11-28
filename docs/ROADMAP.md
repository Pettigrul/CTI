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
| H-5 | Conjunto de avaliação: 3–5 casos-ouro com veredito conhecido, para comparar o harness antes e depois de cada mudança | Hoje só há teste do `dorkctl` | Script que roda os casos-ouro e compara veredito e lacunas. **Decidido (ADR 0021):** suíte sintética S01–S12 com gabarito e `scripts/avaliar.py`; casos reais só como suíte local fora do git |
| H-6 | Envelope de proveniência para conteúdo não confiável (páginas, pastes, kits) que chega ao LLM | Risco de prompt injection vindo de infraestrutura adversária | Conteúdo bruto entra marcado como dado, nunca como instrução. **Decidido (ADR 0013, 0021):** envelope `dado_nao_confiavel{}` no motor; cenário S08 de injeção via log |
| H-8 | Confirmar em sessão real do agy o nome da tool MCP no hook (`matcher: mcp_tool`) e o formato dos `args` | Derivado da documentação embutida (`CORTEX_STEP_TYPE_MCP_TOOL`), sem sessão real; o `guard.py --format agy` aceita as variações prováveis | Em sessão do agy, `misp.delete_event` é negado e `urlscan_submit` público é bloqueado |
| H-9 | "Pedir aprovação" por tool no Codex | `config.example.toml` só gera `disabled_tools` (deny); as tools de `ask` seguem a aprovação padrão do Codex | Mecanismo de aprovação por tool confirmado e gerado por `sync-agents.py` |
| H-10 | `ask` no agy ainda depende só do hook, que falha aberto | O agy não tem `ask` por tool confirmado em config (premissa P-08 da decisão #29); `deny` já vem de `disabledTools` | Em sessão real do agy, `permissions.ask` com `mcp(srv/tool)` confirmado e gerado, ou lacuna aceita por escrito |
| H-11 | Perfis de sessão `externo`/`interno` e sandbox de rede **opcionais** | Decisão #29, revista pelo ADR 0006: ferramenta que o operador liga, não padrão | `with-env.sh <agente> --perfil interno` disponível e desligado por padrão |
| H-12 | Mock de fonte com perfis (RF-10): latência, retenção, buraco e truncamento configuráveis | Hoje o mock cobre os caminhos do contrato, não perfis de ambiente | `fonte executar mock --perfil <x>` reproduz cada motivo de `insuficiente()` |
| H-13 | Forma comum de consulta traduzida para SecOps e Datadog | Hoje a forma comum roda no motor local e em `arquivo`; nos SIEMs a consulta é nativa | Mesmo filtro comum gera UDM Search e busca Datadog equivalentes, com teste contra mock |
| H-14 | Subcomandos de `detctl` não feitos: `pacote`, `lint`, `estado`, `descartado` | Fora da primeira entrega de C13 | Cada um com teste em `tests/test_detctl.py` |
| H-15 | Cartões de fraude no canal do cliente (Pix, mula, mão fantasma) em `knowledge/curado/cartoes/` | A skill `fraude-canal-cliente` existe; o conhecimento curado de apoio, não | `kbctl capacidade C10` lista os cartões |
| H-16 | Rodar o smoke de runtime em sessão real: `bash scripts/doctor.sh --smoke claude` (depois `codex`, `pi`, `agy`) | O `doctor --smoke` existe (sondas `hook-pre-tool`, `deny-nativo`, `revisao-isolada` com MCP falso e controle positivo; testado contra runtime falso), mas abrir o runtime usa a conta de LLM do operador e não foi executado. As flags conferem com o `--help` dos binários instalados, exceto `-c mcp_servers.*` do Codex. pi e agy não trocam MCP por linha de comando: hook e deny deles seguem por checklist | `cases.py disponivel` com `verificacao: smoke` nas três capacidades de cada runtime, ou o checklist do especialista registrado (`verificacao: humana`) |
| H-17 | Métricas K-1, K-2, K-9 (precisam de LLM, N execuções ou rubrica humana); IC por bootstrap em `avaliar.py comparar`; revisão humana dos gabaritos (`revisao_humana: pendente`) | Fora da entrega determinística do ADR 0021 | `avaliar.py comparar` com IC e gabaritos revisados |
| H-7 | Gaps de fonte: passive DNS dedicado (SecurityTrails/DomainTools), Timesketch, case management (TheHive), OpenCTI | Ver avaliação em `docs/AMBIENTE.md` e `research/` | Decisão registrada aqui para cada um |

## Decisões

- **2026-11-27 — Reorganização.** Casos unificados em `cases/` (antes `incidents/`, `research/dork-cases/` e `IPsIoCs.md` na raiz), mantidos no git (repo privado). Skills com fonte única em `.agents/skills/`. Segredos fora do git sem reescrever o histórico. `CTI-pipeline/` saiu do repositório: vive em `../CTI-pipeline`.
- **Escopo de projeto, não global.** Skills e MCPs de CTI ficam no projeto (`docs/AMBIENTE.md` §7).
- **2026-11-27 — Quatro agentes.** Claude Code, Codex, pi e agy a partir de duas fontes (`.mcp.json`, `scripts/policy.json`) e um gate comum (`scripts/guard.py`). Configs geradas por `sync-agents.py`; chaves só pelo ambiente (`with-env.sh`).
- **2026-11-27 — Guard sem travas** (#30, #32, #33; ADR 0006). O especialista não é travado: `deny` só o explícito de `policy.json`, pela config nativa (Claude `permissions`, Codex `disabled_tools`, pi `hidden`, agy `disabledTools`); argumento fora do padrão e falha do guard pedem confirmação; Codex com `approval_mode = "prompt"` nas tools de `ask`; hooks do agy ancorados em `${PLUGIN_ROOT}`; `urlscan_submit` com padrão `private`. Testes em `tests/test_guard.py`, rodados pelo `doctor`.
- **2026-11-28 — Evolução de TH implementada** (Etapa D, issue 38). Ledger, motor, técnicas, fontes SIEM só leitura, sonda, reconstrução, detecção offline, ciclo, grounding, relatório, conhecimento, 14 skills e avaliação por gabarito. Estado e demonstração em `docs/specs/th-harness-evolution/ESTADO.md` §3.1.
- **Gates estruturais em vez de prosa** para as regras de maior risco: hook do urlscan privado, permissões do MISP, `cases.py check`.
