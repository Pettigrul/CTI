# 01 — Research Catalog

Índice das referências pesquisadas entre 26 e 27/11/2026. Cada linha aponta para a entrada completa: finalidade, maturidade, funcionalidades verificadas com caminho de arquivo, padrões, forças, limitações e cobertura. Os rótulos IMPLEMENTED, PARTIAL, DOCUMENTED ONLY etc. estão nas entradas, não aqui.

**Aplicabilidade** (leitura do orquestrador, sem decisão):
- **A**: padrão ou ativo que responde diretamente a uma lacuna de `00-current-state.md` §5.
- **M**: útil como referência de método ou conteúdo.
- **B**: contexto, contraexemplo ou fora do perfil do banco.

**Cobertura:** *fundo* = código ou documento lido nas partes centrais; *parcial* = amostra dirigida; *meta* = só README, metadados ou abstract; *indisp.* = não acessível.

---

## 1. Estado das referências fornecidas na missão

| Referência da missão | Estado verificado | Onde |
|---|---|---|
| Hecate-Org (Core, Runner, Public) | **Renomeada**: redireciona para `Hecate-CTI/*` | `sources/R1` R1-01 |
| ThalesGroup/sherlock-threathunting-tool (+ 3 docs) | ok, Apache-2.0 | R1-02, `topics/T8` R11-03 |
| anthropics/defending-code-reference-harness | ok; arquivos com SPDX Apache-2.0, API diz NOASSERTION | R1-03, R11-02 |
| thomasxm/CrowdSentinels-AI-MCP | ok, GPL-3.0 | `sources/R2` R2-01 |
| brockbeck7/huntbot | ok, **sem licença**, um dia de atividade | R2-02 |
| vectra-ai-research/vectra-soc-agent-starter | ok, MIT | R2-03 |
| Vigil-SOC/vigil (+ WORKFLOW.md) | ok, Apache-2.0 | R1-04 |
| SecurityClaw/SecurityClaw | ok, MIT | R2-04, R3-08 |
| SCStelz/security-investigator | ok | R2-05 |
| google/mcp-security | ok, Apache-2.0; skills defasadas em relação a `google/skills` | `topics/T3` G1, G4; R3-10; R11-04 |
| OpenCTI-Platform/opencti | ok; delta sobre `cti-benchmark/C03`, `C04` | R2-07 |
| ThreatDefence/agentic-attack-detections | ok, MIT; é **corpus**, não harness | R2-06 |
| sivolko/Security-Skills | ok, **sem licença** | `sources/R3` R3-01 |
| Masriyan/Claude-Code-CyberSecurity-Skill | ok, MIT + NOTICE | R3-02 |
| trilwu/secskills | ok, MIT | R3-03 |
| securityfortech/awesome-security-skills | ok, inventário | R3-04 |
| Ed-Marcavage/awesome-security-agent-harnesses | ok, inventário CC0 | R2-08 |
| anpa1200/adversarygraph (+ guia) | ok; **licença proíbe uso organizacional** sem aprovação escrita | R3-05 |
| OTRF/ThreatHunter-Playbook | ok; **default branch voltou a `master`**, sem as skills | R3-06, `topics/T6` R9-03, `topics/T5` T5-13 |
| Cisco-Talos/PEAK | ok; **o repositório não contém os templates** (substituto rotulado: HEARTH) | `topics/T1` R4-01–R4-04, R9-01 |
| MITRE TTP-Based Hunting | ok (MTR180158) | R4-06 |
| attack.mitre.org | ok, v20.1 | R4-07, T5-01 |
| TaHiTI (betaalvereniging / nvb.nl PDF) | landing **301 sem conteúdo**, PDF **404**; v1.0 lida pelo endereço antigo; v2 não encontrada | R4-05, R9-02 |
| SigmaHQ/sigma | ok | T5-03 |
| Line of Departure, "Agents on the Hunt" | **indisponível**: HTTP 403 em 3 tentativas, sem cópia no Wayback | R4-08 |
| detection.fyi | ok; operador não identificado; índice só com título e descrição | T5-12 |
| elastic/detection-rules | ok, ELv2 | T5-09, R9-04 |
| splunk/security_content | ok, Apache-2.0 | T5-10 |
| OTRF/Security-Datasets | ok; sem conteúdo novo desde 2023; licença ambígua (MIT × GPL-3.0) | `topics/T4` T4-23, `topics/T7` T7-04, T5-13 |
| mitre-attack/attack-stix-data | ok | T5-01 |
| mitre-attack/attack-data-model | ok, Apache-2.0 | T4-20, T5-02 |
| redcanaryco/atomic-red-team | ok, MIT | T5-14 |
| loldrivers.io, lolbas, gtfobins | ok; todos publicam JSON agregado | T5-15–T5-17 |
| arXiv 2604.19533 | ok; confirmado = simbianai/cyber_defense_benchmark | T7-01 |
| DeepTempo/socbench | ok, Apache-2.0 | T7-02 |
| maveryn.github.io/cti-bench | ok; é o CTIBench do NeurIPS 2024; **CC BY-NC-SA 4.0** | T7-03 |
| splunk/bots | ok; v1–v9 documentados, **downloads bloqueados** | T7-05 |
| CyberSOCEval (Meta) | ok; código em PurpleLlama, MIT | T7-06 |
| Docs Chronicle e UDM field list | ok; `cloud.google.com` redireciona 301 para `docs.cloud.google.com` | G6, T4-03 |
| Docs Datadog (logs, security, search syntax) | ok | `topics/T3` D2 |
| schema.ocsf.io, ocsf-schema | ok, v1.10 | T4-01 |
| ECS | ok, v9.5 | T4-02 |
| SigmaHQ/pySigma | ok, 2.1.2 | T4-06, T5-04 |

---

## 2. Harnesses, agentes e plataformas de investigação

| ID | Referência | Categoria | Cob. | Apl. | Por que importa |
|---|---|---|---|---|---|
| R1-01 | Hecate (Core/Runner/Public) | pipeline CTI → hunt → Sigma | fundo | M | COUNT-FIRST com texto fixo de "não observado"; eval com casos congelados; saída publicada que viola a própria política |
| R1-02 | SHERLOCK (Thales) | harness agêntico | fundo | **A** | cliente UDM Search, guardrail anti-YARA-L, teto que devolve só agregados, pseudonimização, egress por fase, orçamento, audit |
| R1-03 | defending-code-reference-harness | harness de referência | fundo | **A** | método `dnr-hunt` (ledger, seed sweeps, parada), envelope `<untrusted_data>` com nonce, gabarito fora do contêiner |
| R1-04 | Vigil | plataforma SOC agêntica | fundo | **A** | regras de prova em código, lacuna tipada, `data_starved`, crítico sem tools, eval com conjuntos `blind` e `injection` |
| R2-01 | CrowdSentinels-AI-MCP | MCP + laço | fundo | M | guarda de população de campo antes de aceitar zero; contraexemplo: amplia a janela em silêncio |
| R2-02 | huntbot | script agêntico | fundo | B | plano tipado com enum de tabelas; sem licença |
| R2-03 | vectra-soc-agent-starter | skills + instruções | parcial | M | matriz artefato → tabela → campo, lacuna obrigatória |
| R2-04 | SecurityClaw | agente SOC | parcial | M | avaliação de suficiência com `missing[]`; aprovação presa ao hash dos argumentos |
| R2-05 | security-investigator | harness por instruções | parcial | M | biblioteca de queries verificada consultada antes de escrever; portão de "caçabilidade" |
| R2-06 | agentic-attack-detections | corpus de detecção | parcial | M | validação KQL em 3 níveis com execução em CI |
| R2-07 | OpenCTI | plataforma CTI | parcial (delta) | M | sighting com `x_opencti_negative`, `pattern_type` aberto, decay |
| R2-08 | awesome-security-agent-harnesses | inventário | parcial | B | fonte de descoberta |
| R2-09 | SamiGPT / AI-SOC-Agent | plataforma IR | parcial | B | fila de aprovação com payload congelado |
| R2-10 | Agentic SOC Platform | SOAR | parcial | B | janela e LIMIT injetados pelo servidor; sem licença |
| R2-11 | ADEF (Nebulock) | framework de DE | parcial | M | promoção hunt → detecção por chave estável; anti-objetivos como teste |
| R2-12 | AiSOC | plataforma AI SOC | amostra | M | `HuntPlan` sem campo de texto livre, conferido em CI; corpus de injeção por campo |
| R5-13 | ATHF (Nebulock) | framework de hunting | fundo | **A** | "telemetria sozinha nunca chega a `confirmed`" |
| R5-14 | agentic-threat-hunter (ATH) | investigador medido | fundo | **A** | hipóteses concorrentes, `abstain`, LLM não emite FACT, orçamento por código, holdout pré-registrado |
| R5-15 | PEAK-Assistant | assistente PEAK | parcial | M | avaliador de hipótese com 8 critérios (nenhum de refutabilidade) |
| R5-16 | huntagent (kogunlowo123) | hunts por hipótese | parcial | M | analítica declara `required` e `unavailable(ctx)` |

## 3. Skills, playbooks e inventários

| ID | Referência | Cob. | Apl. | Por que importa |
|---|---|---|---|---|
| R3-09 | **google/skills** `secops-hunt`, `secops-detection-engineering` | fundo | **A** | melhor skill de hunting encontrada: árvore de 4 métodos, queries UDM, limiares, validador YARA-L de 633 linhas sem teste |
| R3-10 | google/mcp-security `extensions/google-secops` | fundo | B | versão antiga com campo UDM inválido e runbook inexistente |
| R3-11 | datadog-labs/agent-skills | parcial | M | `dd-logs`, `dd-audit`; nenhuma skill de Cloud SIEM |
| R3-12 | claude-tag-plugins `datadog-api` | parcial | M | coletor `dd_logs.sh` com paginação, truncamento e códigos de saída |
| R3-03 | trilwu/secskills | parcial | M | único eval de ativação com `trap_for`, checado em CI |
| R3-02 | Masriyan (delta) | parcial | M | schema de evidência, `refang`, testes; description sem gatilho |
| R3-01 | sivolko (delta) | fundo | B | "Inconclusive" como veredito; sem licença |
| R3-05 | adversarygraph | parcial | M (só ideias) | prontidão de telemetria por requisito; disposições `telemetry_gap` e `query_failure`; licença restritiva |
| R3-06 | OTRF Playbook (delta) | delta | M | sem mudança de conteúdo; branch default mudou |
| R3-07 | mukul975/Anthropic-Cybersecurity-Skills | amostra 6/818 | B | contraexemplo: limiar da skill ≠ limiar do script |
| R3-04 | awesome-security-skills | fundo | B | inventário |

## 4. Metodologias e frameworks

| ID | Referência | Cob. | Apl. | Por que importa |
|---|---|---|---|---|
| R4-01–02 | PEAK (blog original + repositório) | fundo | **A** | Prepare/Execute/Act, ABLE, entregáveis; três tipos com método próprio (hipótese, baseline, M-ATH) |
| R4-03 | THORCollective/HEARTH | parcial | M | **substituto** dos templates PEAK; pipeline CTI → hipótese, dedup, checagem de injeção |
| R4-05 | TaHiTI v1.0 | fundo (PDF inteiro) | **A** | gatilho tipado, abstract, backlog, três desfechos, handover; a ponte CTI↔TH |
| R4-06 | MITRE TTP-Based Hunting (MTR180158) | fundo | **A** | "V" caracterização portátil × execução no terreno; ator prioriza, nunca descarta TTP |
| R4-07 | ATT&CK v18–v20.1 | fundo | **A** | Detection Strategies → Analytics → Log Sources + Mutable Elements |
| R4-08 | "Agents on the Hunt" | **indisp.** | — | HTTP 403 |
| R4-09 | Sqrrl Hunting Loop, HMM | fundo | M | histórico |
| R4-10 | SANS, Lee & Bianco 2016 | meta | M | autoria corrigida; texto restrito a membros |
| R4-11 | Splunk "Hunting with Splunk: The Basics" | **não lido** | — | pendente |
| R4-12 | FIRST CTI SIG, PIR | parcial | **A** | requisitos de inteligência; o harness perdeu os PIRs |
| R4-13 | Pyramid of Pain, Summiting the Pyramid | parcial | M | robustez por campo |
| R4-14 | Diamond Model, Kill Chain | parcial | M | |
| R4-15 | Detection Engineering Maturity Matrix | meta | B | |
| R4-16 | Relatórios setoriais de fraude bancária BR | `[EXTERNO]` | M | a maior parte da CTI bancária BR descreve ameaça ao **cliente**, não à rede |

## 5. Profundidade investigativa, raciocínio e analítica

| ID | Referência | Cob. | Apl. | Por que importa |
|---|---|---|---|---|
| R5-01 | ALERT-BENCH + AIDA (arXiv 2610.10608) | parcial | **A** | ReAct descartou 98,6% dos ataques com busca vazia; tese antes da contestação, revisor só com evidência, F1 0,958 × 0,744 |
| R5-02 | Trajetórias de RCA + DiagGuard (2608.21310) | parcial | **A** | "silêncio lido como saúde"; verificador melhora 14/14 |
| R5-03 | Beyond Success Rate (2607.15263) | parcial | **A** | custo × sucesso plano na defesa; BOTS v1 contaminado (50,5% sem tools) |
| R5-04 | ExCyTIn-Bench (2507.14201) | parcial | M | correlação 0,86 sucesso de query × recompensa |
| R5-05–08 | SherAgent, ProvSeek, HunterAgent, OpenSec | meta | M | propostas sem código ou só abstract |
| R5-09 | estudo de raciocínio dinâmico em D&R (2611.33470) | meta | M | |
| R5-10 | Popper, falsificação sequencial (2502.09858) | parcial | M | e-valores com controle de erro tipo I |
| R5-11 | LLM-as-an-Investigator (2606.13220) | meta | M | investigador contrafactual |
| R5-12 | Huang et al., ICLR 2024 | meta | **A** | autocorreção intrínseca degrada o raciocínio |
| R5-17 | RITA v5 | fundo | **A** | beaconing de referência, determinístico |
| R5-18 | Funções YARA-L 2.0 | doc | **A** | `window.*`, `geo_distance`, entity graph; sem entropia; página de *metrics* 404 |
| R5-19 | Métodos do Datadog Cloud SIEM | doc | **A** | New Value, Anomaly, Impossible Travel, Sequence |
| R5-20 | Especificação de correlação Sigma | fundo | M | |
| R5-21 | Semântica de resultado em STIX, OCSF, MISP | fundo | **A** | nenhum distingue "não observado com cobertura" de "sem cobertura" |
| R5-22 | Probabilidade estimativa em pt-BR (USP 2026) | parcial | M | compressão dos extremos em pt-BR; favorece faixa numérica |
| R5-23 | Dhami et al. 2019 (ACH em humanos) | meta | M | ACH sem redução consistente do viés de confirmação |
| R5-24 | SATs vendorizadas | fundo | **A** | contradição interna: vazio = achado (vendor) × vazio = inconclusivo (AGENTS.md) |

## 6. Google SecOps e Datadog

| ID | Referência | Cob. | Apl. | Por que importa |
|---|---|---|---|---|
| G1 | google/mcp-security, servidor `secops` | fundo | **A** | 62 tools, **sem modo read-only**, tenant nos argumentos (ver R11-04) |
| G2 | MCP remoto gerenciado do SecOps | doc | **A** | IAM, Model Armor, audit; não verificado em execução |
| G3 | google/secops-wrapper (SDK) | parcial | **A** | cliente Python oficial |
| G4 | extensão `google-secops` | fundo | B | ver R3-10 |
| G5 | chronicle/detection-rules | parcial | **A** | 410 regras YARA-L community; `content_manager` com `verify` e `test` |
| G6 | Docs SecOps (UDM, Search, YARA-L, limites) | doc | **A** | semântica e limites |
| D1 | Datadog MCP Server oficial | doc | **A** | `mcp_read`/`mcp_write`, Audit Trail por chamada |
| D2 | Docs Datadog (Log Management, Cloud SIEM) | doc | **A** | facets, Flex, rehydration, DDSQL |
| D3–D5 | MCPs Datadog comunitários | meta | B | D5 arquivado |
| D6 | DataDog/gemini-plugin | fundo | B | só `.mcp.json` |
| R11-05 | IAM e Data RBAC do SecOps | fundo | **A** | **Viewer não é só leitura** |
| R11-06 | Keys, RBAC e MCP do Datadog | parcial | **A** | app key sem escopo herda o usuário |

## 7. Modelos de dados, análise de logs e telemetry awareness

| ID | Referência | Cob. | Apl. | Por que importa |
|---|---|---|---|---|
| T4-01 | OCSF 1.10 | fundo | M | `raw_data`, `raw_data_hash`, `unmapped`: envelope |
| T4-02 | ECS 9.5 | parcial | M | `event.original` |
| T4-03 | UDM | doc | **A** | |
| T4-04 | ASIM (Sentinel) | parcial | **A** | normalização na query com filtro aplicado no bruto |
| T4-05 | OSSEM | parcial | B | baixa atividade |
| T4-06 | pySigma (delta) | parcial | **A** | `sigma.matching` local (2.1.0) |
| T4-07 | rsigma | parcial | M | motor Rust com MCP; jovem |
| T4-08 | Tenzir / tenzir/library | parcial | M | mapa UDM↔OCSF que **perde dados** |
| T4-09 | Datadog Cloud SIEM OCSF | doc | M | grava OCSF ao lado do original |
| T4-10 | DuckDB 2.0 + MCP MotherDuck | parcial | **A** | teto com `truncated`; sandbox de diretório |
| T4-11 | Polars, jq, jaq | meta | B | |
| T4-12 | Chainsaw | parcial | M | `analyse gaps`; repositório renomeado; GPL-3.0 |
| T4-13 | Hayabusa | meta | M | métricas de log; AGPL-3.0 |
| T4-14 | Zircolite | parcial | M | `row_id` estável |
| T4-15 | evtx | meta | B | |
| T4-16 | Plaso, Timesketch | parcial | M | |
| T4-17 | Drain3, LILAC, LogParser-LLM, Loghub | meta | M | template mining; Drain3 parado desde 2025-02 |
| T4-18 | Literatura "agente consulta, não lê" e log adversarial | meta | **A** | arXiv 2605.24421: injeção por campo de log é eficaz |
| T4-19 | DeTT&CT (Rabobank) | parcial | **A** | 5 eixos de qualidade; visibilidade por data component; outro banco |
| T4-20 | ATT&CK data model v18+ | parcial | **A** | chave `(name, channel)` |
| T4-21 | CTID Sensor Mappings | parcial | M | parado desde 2025-06 |
| T4-22 | CTID Security Stack Mappings | meta | B | **arquivado** |
| T4-23 | Security-Datasets (delta) | delta | M | |

## 8. Conhecimento de detecção e engenharia de detecção

| ID | Referência | Cob. | Apl. | Por que importa |
|---|---|---|---|---|
| T5-01 | ATT&CK STIX v20.1 | fundo | **A** | 706 detection strategies, 1.773 analytics, 0 queries; revogação de T1562 |
| T5-02 | ADM, mitreattack-python, `mitre-mcp` | fundo | **A** | o MCP do harness não expõe a camada v18+; a biblioteca 6.4.1 expõe |
| T5-03 | SigmaHQ (delta) | parcial | **A** | já migrou para T1685 |
| T5-04 | pySigma 2.x, sigma-cli 4.x | parcial | **A** | avisos de RCE por pipeline não confiável |
| T5-05 | pySigma-backend-secops | fundo | M | YARA-L de evento único; validador UDM offline reutilizável |
| T5-06 | pySigma-backend-datadog | fundo | B | **arquivado**, não mapeia campos |
| T5-07 | chronicle/detection-rules | parcial | **A** | ver G5 |
| T5-08 | Datadog Cloud SIEM OOTB, API de validação e teste | doc | **A** | teste exige permissão de escrita |
| T5-09 | elastic/detection-rules `rules/` | parcial | M | ainda em T1562 |
| T5-10 | splunk/security_content (delta) | parcial | M | único corpus com gate de replay |
| T5-11 | Sentinel Hunting Queries (delta) | parcial | B | |
| T5-12 | detection.fyi | parcial | B | só título e descrição |
| T5-13 | OTRF Playbook e Datasets (delta) | delta | M | |
| T5-14 | atomic-red-team (delta) | delta | M | |
| T5-15–20 | LOLDrivers, LOLBAS, GTFOBins, HijackLibs, LOFLCAB, LOOBins, LOLRMM | parcial (sub-pesquisa) | **A** | JSON agregado consultável |
| T5-21 | MITRE CAR | parcial | M | |
| T5-22 | Summiting the Pyramid | parcial | **A** | tabela de junção data component → logsource Sigma → campo, com robustez |
| T5-23 | Attack Flow | parcial | M | |
| T5-24 | M3TID, Sensor Mappings, Mappings Explorer, TIE | meta | B | M3TID arquivado |
| T5-25 | SANS Hunt Evil | meta | B | |
| T5-26 | rsigma | parcial | M | ver T4-07 |

## 9. Relatórios, evidência e proveniência

| ID | Referência | Cob. | Apl. | Por que importa |
|---|---|---|---|---|
| R9-01 | PEAK (deliverables) | parcial | **A** | |
| R9-02 | TaHiTI (artefatos) | fundo | **A** | handover tipado |
| R9-03 | OTRF notebooks (delta) | delta | M | |
| R9-04 | Elastic `hunting/` (delta) | parcial | M | Markdown gerado de TOML |
| R9-05 | The DFIR Report | parcial | M | estrutura de relatório |
| R9-06 | Zeltser (substituto do template SANS) | parcial | M | brief derivado do relatório |
| R9-07 | Timesketch + DFIQ | fundo | **A** | pergunta → abordagem → busca → conclusão; `not_covered` |
| R9-08 | TheHive | parcial | B | |
| R9-09 | DFIR-IRIS | parcial | **A** | registro de execução dos fluxos de IA; `AiSuggestion` |
| R9-10 | STIX 2.1 | fundo | **A** | observed-data × sighting × note × opinion |
| R9-11 | CASE/UCO | parcial | M | proveniência de ações investigativas |
| R9-12 | W3C PROV-O | parcial | B | |
| R9-13 | Attack Flow | parcial | M | Mermaid, Graphviz, matriz gerados |
| R9-14 | ATT&CK Navigator | fundo | **A** | `unscored` ≠ `0` |
| R9-15 | DeTT&CT | parcial | **A** | `score_logbook` datado |
| R9-16 | Splunk ES investigações | doc | B | |
| R9-17 | Threat Hunt Agent do SecOps | doc | M | **contraexemplo**: veredito ternário confunde sem ameaça com sem dado |

## 10. Avaliação e benchmarks

| ID | Referência | Cob. | Apl. | Por que importa |
|---|---|---|---|---|
| T7-01 | Cyber Defense Benchmark (2604.19533) | delta | M | |
| T7-02 | **SOCBench** | fundo | **A** | isolamento de gabarito em código, clamp de observação, manifesto de reprodutibilidade |
| T7-03 | CTIBench | parcial | B | **CC BY-NC-SA**; não mede hunting |
| T7-04 | Security-Datasets (delta) | delta | M | fixture candidata |
| T7-05 | Splunk BOTS v1–v9 | parcial | M | v4–v9 bloqueados; v1–v3 contaminados |
| T7-06 | CyberSOCEval | parcial | B | gabarito público |
| T7-07 | ExCyTIn-Bench | parcial | M | gabarito gerado por LLM com e-mails inventados |
| T7-08 | CTI-REALM (delta) | delta | M | erro de juiz virava 0,0 até 2026-11-19 |
| T7-09 | ACESEvals (delta) | meta | B | |
| T7-10 | Beyond Success Rate | parcial | **A** | ver R5-03 |
| T7-11 | Coding Agents Aren't Enough (2609.30345) | parcial | **A** | "amostra e generaliza"; grounding como portão do crédito |
| T7-12–14 | CyberClear, CyberTeam, SIABench | meta | B | |
| T7-15 | SecBench, CyberMetric, SEvenLLM | meta | B | conhecimento, não hunting |
| T7-16 | LogHub, LogEval | meta | B | |
| T7-17 | OpTC, LANL, CIC-IDS, AIT-LDS | meta | M | licenças não verificadas |
| T7-18 | CyberDefenders, BTLO | **não lido** | — | pendente |
| T7-19 | inspect_ai, inspect_swe, inspect_cyber | meta | M | roda o agente fora dos hooks do projeto |
| T7-20 | promptfoo | meta | M | sem pi nem agy |
| T7-21 | `claude plugin eval` | doc | M | não carrega `CLAUDE.md`, hooks nem `.mcp.json` |
| T7-22 | Braintrust, LangSmith | meta | B | SaaS: **não** para fixtures TLP:AMBER |
| T7-23 | Confiabilidade de LLM-as-judge | meta | **A** | correção factual difícil perto do acaso |

## 11. Segurança, governança e normas

| ID | Referência | Cob. | Apl. | Por que importa |
|---|---|---|---|---|
| R11-01 | Controles atuais do harness | fundo | **A** | gate só por nome de tool MCP; hook fail-open |
| R11-02 | defending-code (segurança) | parcial | **A** | fases de rede; "mitigação, não garantia" |
| R11-03 | SHERLOCK (segurança) | parcial | **A** | melhor modelo de gateway próprio |
| R11-04 | MCP `secops` (superfície) | fundo | **A** | `create_rule_exclusion`, `ingest_udm_events` |
| R11-07–08 | OWASP LLM Top 10 2025; OWASP Agentic | parcial | M | |
| R11-09 | MITRE ATLAS | meta | B | o YAML antigo está deprecado |
| R11-10 | MCP spec 2025-11-25, Security Best Practices | fundo | M | |
| R11-11 | Claude Code permissions, hooks, sandbox, data usage | parcial | **A** | sandbox não cobre MCP nem hooks |
| R11-12 | Codex CLI config e MCP | parcial | M | `approval_mode` sem semântica documentada |
| R11-13 | NIST AI 600-1 | parcial | B | |
| R11-14 | CaMeL; Design Patterns for Securing LLM Agents | parcial | **A** | não protege contra manipulação texto→texto |
| R11-15 | Invariant Labs, tool poisoning | fundo | M | |
| R11-16 | CMN 4.893 e **5.274/2025**, LGPD | parcial | **A** | trilha de auditoria fim a fim; processamento no exterior; pede jurídico |

---

## 12. Indisponíveis ou pendentes

| Referência | Situação | O que falta |
|---|---|---|
| "Agents on the Hunt" | 403, sem Wayback | outra via de acesso (pedir o PDF ao usuário) |
| TaHiTI v2 | não encontrada | confirmar se existe |
| SANS Lee & Bianco | restrito a membros | texto completo |
| PEAK ebook | exige cadastro | — |
| Splunk "Hunting with Splunk: The Basics" | não lido | leitura |
| CyberDefenders, BTLO | não lidos | termos de uso |
| BOTS v4–v9 | downloads bloqueados | aguardar liberação |
| Licenças de OpTC, LANL-2015, AIT-LDS, CIC-IDS | não verificadas | leitura na fonte |
| Resolução BCB 538/2025 | não lida | leitura |
| Código do AIDA | não localizado | — |
| Papers SherAgent, HunterAgent, OpenSec, CORTEX, CyberClear, CyberTeam, SIABench | só abstract | leitura integral |
| Gateways MCP de mercado | não pesquisados | pesquisa |
| Nebulock ATHF (lido por R5, não por R2), branches não-`main` do Vectra, código de novembro do OpenCTI | parcial | — |

Os IDs da pesquisa anterior (`threat-hunting-benchmark/projects/A01`–`E06` e `cti-benchmark/projects/A01`–`D02`) continuam válidos. Este catálogo cita só o delta deles.
