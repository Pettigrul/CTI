# Cobertura da pesquisa

Registro vivo. Uma frente só passa a CONCLUÍDA quando o arquivo dela existe em disco e foi conferido. Despachar uma frente não basta.

Iniciada em 2026-11-27. Insumo herdado: `docs/research/threat-hunting-benchmark/` e `docs/research/cti-benchmark/` (2026-10-13). O baseline do harness dessas duas pesquisas está defasado; os relatórios de projetos externos continuam valendo.

## Frentes

| ID | Frente | Arquivo | Estado |
|---|---|---|---|
| CS | Current State Assessment (orquestrador) | `00-current-state.md` | **CONCLUÍDA** (2026-11-27) |
| R1 | Harnesses A: Hecate, SHERLOCK, Anthropic defending-code, Vigil | `sources/R1-harnesses-a.md` | **CONCLUÍDA** (296 ln, conferido) |
| R2 | Harnesses B: CrowdSentinels, huntbot, Vectra, SecurityClaw, security-investigator, ThreatDefence, OpenCTI, awesome-security-agent-harnesses | `sources/R2-harnesses-b.md` | **CONCLUÍDA** (388 ln, conferido) |
| R3 | Skills e playbooks: sivolko, Masriyan, secskills, awesome-security-skills, adversarygraph, OTRF | `sources/R3-skills-playbooks.md` | **CONCLUÍDA** (488 ln, conferido) |
| R4 | Metodologias (PEAK, TaHiTI, TTP-Based), modalidades e integração CTI↔TH | `topics/T1-hunting-methodology-cti-integration.md` | **CONCLUÍDA** (490 ln, conferido) |
| R5 | Profundidade investigativa e técnicas analíticas | `topics/T2-investigative-depth-analytics.md` | **CONCLUÍDA** (829 ln, conferido) |
| R6 | Google SecOps e Datadog | `topics/T3-google-secops-datadog.md` | **CONCLUÍDA** (700 ln, conferido) |
| R7 | Análise de logs, modelos de dados, telemetry awareness | `topics/T4-log-analysis-telemetry-awareness.md` | **CONCLUÍDA** (917 ln, conferido) |
| R8 | Bases de conhecimento e ciclo hunt → detecção | `topics/T5-detection-knowledge-engineering.md` | **CONCLUÍDA** (920 ln, conferido) |
| R9 | Relatórios, evidência, rastreabilidade, visualização | `topics/T6-reporting-evidence.md` | **CONCLUÍDA** (741 ln, conferido; sem dados de caso) |
| R10 | Avaliação e benchmarks | `topics/T7-evaluation-benchmarks.md` | **CONCLUÍDA** (421 ln, conferido) |
| R11 | Segurança e governança | `topics/T8-security-governance.md` | **CONCLUÍDA** (481 ln, conferido) |
| SY | Consolidação: catálogo, comparativo, oportunidades, arquitetura, questões, handoff, agentes e skills | `01`–`06`, `08`, `README.md` | **CONCLUÍDA** (2026-11-27) |

## Restrições declaradas

- Só inspeção estática: nenhum código de terceiros foi executado.
- Nenhuma instância de Google SecOps ou Datadog acessível. Tudo o que se diz sobre essas plataformas vem da documentação oficial e do código dos conectores.
- Nenhum dado de caso ou do banco foi enviado a busca externa.
