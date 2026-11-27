# R3 — Skills de agentes, playbooks e inventários de segurança (hunting, logs, investigação)

Data: 2026-11-27. Pesquisador R3. Inspeção estática de clones em
`/tmp/claude-1000/-home-pettigrul-projetos-CTI/4bb0407f-a5d4-43fb-9cb1-9ec2fb11a2ee/scratchpad/clones/`
(alguns via `--sparse`) e da API do GitHub. Nenhum código de terceiros foi executado.
Caminhos de arquivo de terceiros são relativos à raiz de cada repositório.

Regra de delta aplicada a R3-01 (A04), R3-02 (A05) e R3-06 (A01/A02) de
`docs/research/threat-hunting-benchmark/projects/`.

---

## 1. Síntese para consolidação

### 1.1 Os achados que mais importam

1. **Existe skill oficial do Google para SecOps, e ela é a melhor referência de hunting encontrada.**
   `google/skills` (Apache-2.0, ~24,7 mil stars, push em 2026-11-27) publica `skills/cloud/secops-hunt`,
   `secops-detection-engineering`, `secops-triage`, `secops-investigate`, `secops-cases` e
   `detection-engineering-coverage-evaluation`. `[FATO]` árvore da API e clone esparso, commit `4d3b452`.
   A `secops-hunt` tem árvore de decisão com quatro métodos (hipótese/TTP, retro-IOC, prevalência,
   outlier), queries UDM reais, limiares numéricos (prevalência ≤ 2 ativos = prioridade alta) e
   módulos de referência carregados sob condição. `[FATO]` `skills/cloud/secops-hunt/SKILL.md`.
   A `secops-detection-engineering` traz um validador determinístico de YARA-L 2.0 (633 linhas,
   `scripts/validate_yaral_rule.py`) e um portão de aprovação antes de `create_rule`. `[FATO]`
   Não há teste automatizado desse validador no repositório; o único workflow é `link-checker.yml`. `[FATO]`
2. **A versão antiga da mesma skill, em `google/mcp-security/extensions/google-secops`, está defasada e tem erros.**
   Ela ainda usa `network.ip` em UDM (`extensions/google-secops/skills/hunt/SKILL.md`), campo que o
   commit `48502db` (2026-11-09) de `google/skills` corrigiu como inválido. O `GEMINI.md` promete um
   runbook `triage_alerts.md` que não existe no repositório. `[FATO]` grep no clone `7dceed2`.
   `[INFERÊNCIA]` Para o harness, a fonte de verdade de skill SecOps é `google/skills`, e o MCP
   continua em `google/mcp-security/server/secops`.
3. **Para Datadog, há skill oficial de investigação de Audit Trail, mas não de Cloud SIEM.**
   `datadog-labs/agent-skills` (MIT, push 2026-11-23) tem `dd-logs`, `dd-pup` (com `pup security signals list`)
   e `dd-audit/security-investigation` e `dd-audit/key-compromise`, todos apoiados no CLI `pup`.
   `[FATO]` árvore e clone esparso `08f6988`. Nenhuma skill trata detection rules nem hunting em Cloud SIEM. `[FATO]`
   A `datadog-api` de `anthropics/claude-tag-plugins` (Apache-2.0) traz `scripts/dd_logs.sh`, um busca-logs
   determinístico com paginação por cursor, códigos de saída e aviso de truncamento em stderr. `[FATO]`
4. **O melhor exemplo de *teste de ativação* de skill é o `trilwu/secskills`.** `evals/cases.jsonl` (186 casos)
   rotula cada pedido com `expect_skill`, `also_acceptable` e `trap_for` (skills que **não** podem ganhar);
   `scripts/run_evals.py --check` exige ao menos um caso por skill, e o CI roda `validate.py --strict`,
   `sync_attack.py --check` e `run_evals.py --check`. `[FATO]` `.github/workflows/validate.yml`.
   O próprio repo admite que isso mede forma, não verdade, e que a medição real de roteamento exige um
   Claude novo. `[FATO]` `.claude/skills/verifying-skill-accuracy/SKILL.md` ("Green CI means the skill is well-formed").
5. **O Masriyan saiu de "prompt com anexos" para algo testado, mas o contrato do agente continua fraco.**
   Desde 2026-10-13: CI com pytest em 3.10/3.12, `cyberskill/indicators.py` com `refang()`, STIX validado
   contra o schema OASIS, schema de proveniência `schemas/evidence.schema.json` e uma seção
   "Evidence contract" obrigatória em todas as 22 skills. Os três defeitos de A05 foram corrigidos ou
   documentados (refang, `--actor`, marketplace). `[FATO]` `CHANGELOG.md` 3.3.0, `tests/`.
   Mas a `description` de `06-threat-hunting` não diz *quando* usar, e os gatilhos ficam no corpo, que só
   carrega depois da ativação. `[FATO]` `skills/06-threat-hunting/SKILL.md` L1-11 e L44-57.
6. **O `adversarygraph` não é skill: é uma plataforma com licença que proíbe uso organizacional.**
   `LICENSE` exige aprovação escrita para qualquer uso "inside a company or organization". `[FATO]`
   O `docs/threat-hunting-guide.md` (3.624 linhas) é a melhor *metodologia* lida nesta frente:
   prontidão de telemetria por requisito (`ready/partial/unverified/missing/failed`, §8.4) e nove
   disposições controladas que separam `no_matches` de `telemetry_gap` e `query_failure` (§12.1). `[FATO]`
   Só as ideias são reaproveitáveis. `[INFERÊNCIA]`
7. **A coleção com mais stars é a mais fraca por skill.** `mukul975/Anthropic-Cybersecurity-Skills`
   (36,8 mil stars, 818 skills) usa um molde único (`SKILL.md` + `scripts/agent.py` + `references/api-reference.md`).
   A skill de beaconing declara CV < 0,20 e ≥ 50 conexões, e o script usa `max_cv: 0.25` e `min_connections: 20`.
   `[FATO]` `skills/hunting-for-beaconing-with-frequency-analysis/SKILL.md` passo 1 vs `scripts/process.py`
   `BEACON_THRESHOLDS`. A skill de Datadog é de *implantação*, não de hunting, e traz metadados D3FEND
   desconexos ("Biometric Authentication"). `[FATO]` frontmatter de `implementing-security-monitoring-with-datadog`.
8. **OTRF: zero commits novos; o branch default voltou a ser `master`, onde as skills não existem.**
   `main` continua em `d310f38` (2026-01-12), mas a API agora devolve `default_branch: master`
   (`9b52b40`, sem `.github/`). `[FATO]` `gh api repos/OTRF/ThreatHunter-Playbook` e `/branches`.
   Um `git clone` padrão não traz as 5 skills de A02. `[FATO]` clone local, branch `master`.
9. **O harness CTI já faz várias coisas melhor que qualquer referência.** O `google-dorking` tem o que
   nenhuma skill de hunting lida tem junto: CLI determinístico com `plan/run/ingest/triage/calibrate`,
   escopo aplicado em código (recusa sufixo público), zero resultado tratado como inconclusivo *em código
   e em teste*, evidência com SHA-256 e 40 testes (`scripts/test_dorkctl.py`). `[FATO]` E o harness tem o
   que nenhuma tem: o caso como memória e um `cases.py check` que recusa `concluido` sem relatório. `[FATO]`
10. **A lacuna é de conteúdo e de teste de ativação, não de formato.** O harness não tem skill de log,
    SIEM, query language, Sigma ou YARA-L; não tem portão de prontidão de telemetria; não tem disposição
    `telemetry_gap`/`query_failure` fora dos dorks; e não tem eval de roteamento. `[FATO]` leitura das 5 skills.

### 1.2 Padrões reutilizáveis (independentes de produto)

| # | Padrão | Onde está | Como reimplementar |
|---|---|---|---|
| P1 | **Descrição com roteamento negativo** ("Don't use for X (use Y)") | `google/skills` `secops-hunt` frontmatter; `dd-logs` ("Not for ... local or server log files"); `secskills` `## When NOT to Use` | Cada skill nova de hunting nomeia na `description` as irmãs que **não** deve disputar (`cti-investigation`, `dork-threat-hunt`). |
| P2 | **Árvore de decisão no topo** escolhendo o procedimento | `secops-hunt` (4 métodos), `secops-detection-engineering` (W1 autoria × W2 cobertura) | Tabela "objetivo → procedimento" antes de qualquer passo. |
| P3 | **Mapa de capacidade com fallback** (remoto preferido, local como reserva) | `google/mcp-security/extensions/google-secops/TOOL_MAPPING.md`; `secops-hunt` "Tool Selection" | Uma tabela "capacidade → tool MCP → alternativa (export do operador)" para Chronicle, Datadog e arquivo local. |
| P4 | **Descoberta de schema antes da query** | `SecurityClaw/skills/opensearch_querier/manifest.yaml` (`prerequisites: fields_querier, must_succeed: true`); `fields_baseliner/instruction.md` | Passo obrigatório: amostrar campos reais (UDM, facets Datadog, colunas do CSV) e só então montar a query. |
| P5 | **Prontidão de telemetria por requisito** | `adversarygraph/docs/threat-hunting-guide.md` §8.1-8.4; `secskills` "Telemetry required: (verified present: yes/no)" | Campo no `case.md` com estado por fonte (`pronta/parcial/não verificada/ausente/falhou`) antes de executar. |
| P6 | **Disposições controladas que distinguem "não achei" de "não consegui ver"** | `adversarygraph` §12.1 (`no_matches`, `telemetry_gap`, `query_failure`); `sivolko` "Inconclusive"; harness `zero_results_inconclusive` | Estender o vocabulário de veredito do harness para hunts em log. |
| P7 | **Validador determinístico da linguagem de detecção** | `secops-detection-engineering/scripts/validate_yaral_rule.py` | Pré-checagem offline antes do `validate_rule` remoto; mesma ideia do `dorkctl lint`. |
| P8 | **Script de coleta com contrato de saída** (paginação, truncamento, códigos de saída) | `claude-tag-plugins/datadog/skills/datadog-api/scripts/dd_logs.sh` | Um coletor por fonte que grava em `raw/` e devolve contagem e truncamento, como o `dorkctl run`. |
| P9 | **Execução limitada**: janela explícita, limite de linhas, cadência de polling | `secops-hunt` "Query Optimization Guardrails"; `secops-detection-engineering` passo 4 (poll a cada 60 s) | Parâmetros obrigatórios no plano, e o corte registrado como lacuna. |
| P10 | **Limiares numéricos de triagem** | `secops-hunt` §3 (≤ 2 / 3-10 / > 100 ativos); `secops-detection-engineering` passo 3 (< 10 / > 100 detecções) | Limiares por padrão de hunt, explicitados e ajustáveis. |
| P11 | **Portão de aprovação antes de escrita** | `secops-detection-engineering` passos 4 e 8 | Já existe no harness para MISP; estender para criação de regra no SIEM. |
| P12 | **Eval de roteamento com armadilhas** | `secskills/evals/cases.jsonl` + `scripts/run_evals.py` | `evals/cases.jsonl` com `expect_skill` e `trap_for` para as 5 skills atuais e as novas. |
| P13 | **"Rationalizations to Reject"** | `secskills/secskills-defense/skills/hunting-threats/SKILL.md` | Lista curta das desculpas típicas ("nada achado, estamos limpos") com a resposta certa. |
| P14 | **Baseline de lint que só pode diminuir** | `mukul975` `.github/workflows/validate-skills.yml` ("baseline is allowed to shrink and never to grow") | Útil se o harness ganhar lint de skills com dívida pré-existente. |

### 1.3 Lacunas comprovadas do harness atual

- Nenhuma skill cobre log, SIEM, query language, Sigma ou YARA-L. `[FATO]` as 5 `SKILL.md` de `.agents/skills/`.
- Não existe passo de descoberta de schema nem de prontidão de telemetria. `[FATO]`
- O vocabulário de veredito não tem `telemetry_gap` nem `query_failure`; o `inconclusivo` existe só para dorks. `[FATO]` `google-dorking/references/handling.md`, `dorkctl.py`.
- Não há eval de ativação. O `doctor.sh` confere só que `name:` bate com o diretório (L46-48). `[FATO]`
- Nada confere que as tools citadas nas skills (`darknet.stealer_domain`, `cti-extra.censys_host`…) existem no inventário MCP. `[FATO]` ausência em `scripts/doctor.sh`. `[HIPÓTESE]` Um teste que cruze nomes `servidor.tool` das skills com o inventário pegaria deriva.
- `cti-investigation` tem 132 linhas e 13,1 KB, com uma tabela que repete o inventário de `.mcp.json` e `docs/AMBIENTE.md`. `[FATO]` `[INFERÊNCIA]` Pelo critério de `writing-for-agents`, é um *cache* do ambiente e risco de *sediment*.

### 1.4 Oportunidades

- `[OPORTUNIDADE]` Skill `log-hunt` (nome a decidir) com quatro procedimentos copiados da árvore da `secops-hunt`, uma tabela de capacidade Chronicle/Datadog/arquivo exportado e um script de análise de arquivo exportado. Trade-off: mais uma descrição sempre carregada; ganho alto porque cobre o pedido explícito da organização.
- `[OPORTUNIDADE]` Adotar `google/skills` `secops-hunt` e `secops-detection-engineering` como dependência vendorizada (Apache-2.0), como já se faz com `vendor/osint-agent-skills`. Trade-off: as referências `01..05` têm afirmações datadas e densas (percentuais do M-Trends 2026, avisos CISA `AA26-*`) que envelhecem rápido; o bloco "Usage Attribution" manda marcar chamadas `gcloud`/REST com `CLOUDSDK_METRICS_REQUEST_ATTRIBUTION`, o que um banco pode não querer.
- `[OPORTUNIDADE]` `evals/cases.jsonl` com armadilhas entre `cti-investigation`, `dork-threat-hunt`, `osint-investigation` e a futura skill de logs. Trade-off: mede só estrutura sem um Claude "B"; a parte viva exige rodadas manuais.
- `[OPORTUNIDADE]` Estender o vocabulário de veredito do caso com `telemetry_gap` e `query_failure`, e fazer o `cases.py check` recusar `concluido` com `no_matches` sem a prontidão das fontes declarada. Trade-off: mais um campo obrigatório no `case.md`.
- `[REC. PRELIMINAR]` Não adotar `mukul975` nem `adversarygraph` como dependência: o primeiro por qualidade irregular e deriva corpo/script, o segundo pela licença. Usar ambos só como fonte de ideias citadas.

---

## 2. Entradas de catálogo

### R3-01 — sivolko/Security-Skills (delta de A04)
- Agent Skills (5, só Markdown) · https://github.com/sivolko/Security-Skills · ok · sem licença (`license: null`) · último push 2026-07-13
- Finalidade: skills de SOC, hunting, arquitetura e vulnerabilidades para Claude.
- Maturidade: DOCUMENTED ONLY, inalterada. `[FATO]` 3 commits, todos de 2026-07-13 (`git log`); nada depois de A04.
- Funcionalidades verificadas: as de A04 seguem válidas. Delta de qualidade de skill não coberto por A04:
  - Description de `threat-hunter/SKILL.md` tem gatilhos concretos e fronteira com a irmã ("Trigger whenever the user wants to go looking for threats, not triage one"). `[FATO]` IMPLEMENTED.
  - Roteador explícito em `cybersecurity-fundamentals/SKILL.md` (tabela "Situação → Skill"). `[FATO]` IMPLEMENTED.
  - `soc-analyst/references/kql-quick-reference.md` (70 linhas) é a única referência com sintaxe de query; KQL/Sentinel apenas. `[FATO]` PARTIAL.
- Arquivos relevantes: `threat-hunter/SKILL.md`, `threat-hunter/references/hypothesis-library.md`, `cybersecurity-fundamentals/SKILL.md`.
- Padrões identificados: roteamento por fronteira reativo × proativo; ABLE; veredito de três valores (A04 P2-P3).
- Pontos fortes: descriptions bem escritas; progressive disclosure correta (48 linhas no `SKILL.md`, detalhes em `references/`).
- Limitações: nenhuma query de hunting, nenhum script, nenhum teste, sem licença (impede cópia).
- Aplicabilidade ao harness: só como modelo de description e de fronteira entre skills.
- Cobertura desta análise: delta lido a fundo; o resto está em `threat-hunting-benchmark/projects/A04.md`.

### R3-02 — Masriyan/Claude-Code-CyberSecurity-Skill (delta de A05)
- Agent Skills (22) + scripts Python + pacote `cyberskill/` · https://github.com/Masriyan/Claude-Code-CyberSecurity-Skill · ok · MIT com cláusula de atribuição via `NOTICE` (API devolve `NOASSERTION`) · último push 2026-10-20 (v3.3.0)
- Finalidade: coleção ampla de skills de segurança para Claude Code.
- Maturidade: subiu de prompt-com-anexos para PARTIAL com testes. `[FATO]` 20 commits desde 2026-10-12, CI novo `.github/workflows/check.yml`.
- Funcionalidades verificadas:
  - `cyberskill/indicators.py`: `refang()` (hxxp, `[.]`, `[@]`…) e `observable_bundle()` que exporta SCOs STIX 2.1 sem afirmar maliciosidade, com TLP 2.0 como *statement marking*. `[FATO]` IMPLEMENTED.
  - `ioc_extractor.py` agora chama `refang()` antes de extrair (L21, L89), corrigindo o defeito 1 de A05. `[FATO]` IMPLEMENTED.
  - `--actor` não existe e a skill passou a dizer isso ("there is no `--actor` lookup", `SKILL.md` L21), resolvendo o defeito 2 por documentação. `[FATO]`
  - O regex de caminho Unix (`ioc_extractor.py` L61, `\b/(?:usr|...)`) continua igual. `[FATO]` `[INFERÊNCIA]` o defeito do PR #5 citado em A05 permanece.
  - `tests/test_intelligence.py`: refang, round-trip STIX, validação OASIS em 5 TLPs, hash válido não vira malicioso, `to_ids: false`. `[FATO]` IMPLEMENTED.
  - `tests/test_repository.py`: frontmatter (nome, tamanho da description ≤ 1024, chaves permitidas), presença de `## Evidence contract`, marketplace igual ao disco, `--help` e argumento inválido em todo script. `[FATO]` IMPLEMENTED.
  - `schemas/evidence.schema.json` + `tools/evidence_manifest.py`: registro de proveniência (sha256, modo `offline/passive/authorized-active/simulation`, `epistemic_status`, `maliciousness: unknown` por padrão). `[FATO]` IMPLEMENTED.
  - `--demo` offline em ~35 scripts com asserções de comportamento. `[DOC]` `CHANGELOG.md` 3.3.0; não executado.
  - `docs/QUALITY.md` declara que os testes "do not measure detection precision or Claude activation quality" e lista benchmarks de ativação como roadmap. `[FATO]` DOCUMENTED ONLY (ativação).
  - `12-log-analysis/scripts/log_parser.py` (syslog, auth_log, apache, nginx, JSON) + `anomaly_detector.py` (brute force, z-score, fora de horário, fonte rara, escalada, lateral). `[FATO]` IMPLEMENTED; limiares fixos por argumento (`--zscore 3.0`, `--brute-threshold 10`).
- Arquivos relevantes: `cyberskill/indicators.py`, `cyberskill/evidence.py`, `schemas/evidence.schema.json`, `tests/*.py`, `docs/QUALITY.md`, `skills/06-threat-hunting/SKILL.md`, `skills/12-log-analysis/scripts/*`.
- Padrões identificados: "evidence contract" no topo de cada skill (observado/inferido/não verificado; extração ≠ maliciosidade); modo de execução declarado; exportação neutra (SCO, não Indicator).
- Pontos fortes: honestidade explícita sobre o que os testes não medem; separação entre confiança de extração e de maliciosidade.
- Limitações: `description` sem gatilho de uso ("IOC extraction, threat intelligence correlation…") e "Activation Triggers" no corpo (L44-57), onde não servem para ativar; nome com prefixo numérico (`06-threat-hunting`); `SKILL.md` de 433 linhas misturando SPL, KQL, EQL e Sigma inline; commits "Add files via upload" continuam (impede revisão por diff).
- Aplicabilidade ao harness: o par `refang()` + exportação neutra e o schema de proveniência são ideias diretas para `iocs.csv`/`evidence-log.md`. O harness já rotula confiança; falta separar "confiança de extração" de "confiança de maliciosidade".
- Cobertura desta análise: delta lido a fundo nas skills 06 e 12, `cyberskill/`, `tests/`, `docs/QUALITY.md`, `CHANGELOG.md`. Skills 01-05 e 07-22 não relidas.

### R3-03 — trilwu/secskills
- Agent Skills (94, só documentação) em 3 plugins · https://github.com/trilwu/secskills · ok · MIT · último commit 2026-08-07 (push 2026-09-04)
- Finalidade: "encode the judgment professionals bring, not another wrapper around a scanner". `[DOC]` `README.md`.
- Maturidade: IMPLEMENTED como coleção de conteúdo com CI de forma; sem scripts executáveis nas skills. `[FATO]` 50 commits; `ROADMAP-adopted-learnings.md` registra que a escolha de não gerar scripts foi deliberada ("keeps the repo documentation-only").
- Funcionalidades verificadas:
  - `secskills-defense/skills/hunting-threats/SKILL.md` (285 linhas): hipótese com **discriminador** obrigatório ("If you cannot name the discriminator ... the hunt is not ready"), "If true / If false / Telemetry required (verified present)", stack counting e outlier com SPL, KQL e ES|QL, loop de 8 etapas, conclusão `found / not found / could-not-determine`, "When a Hunt Hits" (pare e preserve), "Rationalizations to Reject" e entregável com queries *verbatim*. `[FATO]` IMPLEMENTED (conteúdo).
  - `## When NOT to Use` em todas as skills, verificado como *warning* por `scripts/validate.py` (L137). `[FATO]`
  - `verified: AAAA-MM-DD` no frontmatter, validado por formato; skills sem o carimbo contam como "unverified drafts". `[FATO]` `scripts/validate.py` L120-127.
  - `evals/cases.jsonl` (186 casos) e `scripts/run_evals.py --check/--report`: integridade e cobertura de toda skill; `trap_for` como teste negativo. `[FATO]` IMPLEMENTED (estrutura); roteamento vivo DOCUMENTED ONLY (`evals/README.md` "Judging the queries").
  - `secskills-core/ttp-index.json` + `scripts/sync_attack.py --check`: seção ATT&CK gerada entre marcadores `<!-- attack:start -->` em cada skill. `[FATO]` IMPLEMENTED.
  - `.claude/skills/verifying-skill-accuracy/SKILL.md`: método de checagem de fatos, com taxa medida "31 factual errors across 11 of 12 skills". `[DOC]` (medição não reproduzida).
  - `writing-sigma-rules`: pipeline `chronicle_default` para Chronicle. `[FATO]` texto; `[EXTERNO]` o backend comunitário conhecido é `pySigma-backend-secops` (AttackIQ), com `secops_udm_pipeline` e saída YARA-L "in development". Nome `chronicle_default`: UNVERIFIED.
  - Seção "Reading External Sources" manda buscar páginas via `https://defuddle.md/<url>`, com a ressalva de nunca passar infraestrutura adversária nem hosts de cliente. `[FATO]` `hunting-threats/SKILL.md`. `[INFERÊNCIA]` Num banco, isso envia URLs a terceiro; conflita com a regra de discrição do harness.
- Arquivos relevantes: `secskills-defense/skills/hunting-threats/SKILL.md`, `engineering-detections/SKILL.md`, `writing-sigma-rules/SKILL.md`, `evals/README.md`, `evals/cases.jsonl`, `scripts/validate.py`, `scripts/run_evals.py`, `.claude/skills/authoring-security-skills/SKILL.md`, `.claude/skills/verifying-skill-accuracy/SKILL.md`.
- Padrões identificados: P1, P5, P12, P13; skills de autoria e de verificação dentro do próprio repo (meta-skills); carimbo `verified`.
- Pontos fortes: a melhor disciplina de *forma e roteamento*; texto de alta densidade de julgamento; armadilhas de roteamento como dado.
- Limitações: nenhuma ferramenta concreta executável; queries de exemplo genéricas (Sysmon, Defender), nenhuma para UDM ou Datadog; skills de 285-443 linhas, perto do teto de 600 do validador.
- Aplicabilidade ao harness: alta para o *processo* de manutenção de skills (eval de roteamento, `When NOT to Use`, carimbo de verificação). Baixa como conteúdo de Chronicle/Datadog.
- Cobertura desta análise: lidos a fundo `hunting-threats`, `evals/`, `validate.yml`, `verifying-skill-accuracy` (80 linhas iniciais), cabeçalhos de `engineering-detections` e `writing-sigma-rules`. Outras 90 skills não lidas.

### R3-04 — securityfortech/awesome-security-skills
- Lista curada (inventário) · https://github.com/securityfortech/awesome-security-skills · ok · CC0 (declarada no README; API sem licença) · último commit 2026-03-29
- Finalidade: lista de skills de segurança para agentes.
- Maturidade: inventário pequeno e parado. `[FATO]` README de 55 linhas, 2 arquivos, 10 commits.
- Funcionalidades verificadas: três seções; a de defesa ("Threat Detection & SOC") tem **um** item, `SecurityClaw/SecurityClaw`. `mukul975/Anthropic-Cybersecurity-Skills` está em "Offensive Security", embora tenha centenas de skills defensivas. `[FATO]` `README.md`.
- Arquivos relevantes: `README.md`.
- Padrões identificados: nenhum.
- Pontos fortes: aponta `mukul975` e `SecurityClaw`.
- Limitações: nenhum item de SIEM, Google SecOps ou Datadog; sem critério de curadoria. `[FATO]`
- Aplicabilidade ao harness: só como ponto de partida. As referências de fornecedor (R3-09 a R3-12) foram achadas por busca própria (`gh search code "YARA-L" --filename SKILL.md`, WebSearch), não por esta lista.
- Cobertura desta análise: lido inteiro. Dele saíram R3-07 e R3-08.

### R3-05 — anpa1200/adversarygraph
- Plataforma web self-hosted (workbench CTI→detecção), **não é skill** · https://github.com/anpa1200/adversarygraph · ok · "AdversaryGraph Personal Use License" (uso organizacional exige aprovação escrita) · último push 2026-10-20 (v8.1.2)
- Finalidade: mapeamento ATT&CK, IOC/CVE, Threat Radar, triagem de malware, simulação e validação de SIEM.
- Maturidade: IMPLEMENTED como produto, com testes (149 arquivos `.py` em `backend/tests/`) e e2e de frontend (`frontend/tests/e2e/`), releases frequentes (8.1.0 a 8.1.2 em outubro de 2026, `docs/release-summary-v8.1.*.md`). `[FATO]`
- Funcionalidades verificadas:
  - `docs/threat-hunting-guide.md`: ciclo de 7 estágios (§4), requisito de telemetria em 10 campos (§8.1), teste de aptidão de dados em 8 passos (§8.2), prontidão `ready/partial/unverified/missing/failed` (§8.4), analítica abstrata separada da sintaxe de backend (§9.1), *stop conditions* (§10.4), nove disposições (§12.1), dimensões de decisão separadas (confiança, severidade, impacto, disposição, status; §12.2), 20 playbooks com "Minimum telemetry / Candidate analytic / Procedure / Triage / Safe validation" (§17). `[FATO]` DOCUMENTED (metodologia).
  - `backend/app/services/query_library.py` `build_ioc_query()` (L306): gera Sigma, YARA-L, YARA, SPL, EQL, KQL e Lucene a partir de IOCs, com dedup, limite de 200 e escape testado contra injeção (`tests/unit/test_query_library.py` L69). `[FATO]` IMPLEMENTED.
  - No YARA-L gerado, IP mapeia só para `$e.target.ip` e domínio só para `network.dns.questions.name`. `[FATO]` L333. `[INFERÊNCIA]` Perde `principal.ip`, `src.ip` e `intermediary.ip`, que a `secops-hunt` do Google manda cobrir.
  - Query Library importa SigmaHQ, Yara-Rules e `chronicle/detection-rules` (Apache-2.0, 530 stars, push 2026-11-19). `[DOC]` `docs/query-library.md`; `[FATO]` metadados de `chronicle/detection-rules` via API.
- Arquivos relevantes: `docs/threat-hunting-guide.md`, `docs/query-library.md`, `backend/app/services/query_library.py`, `LICENSE`.
- Padrões identificados: P5, P6; analítica em pseudocódigo portável antes da sintaxe; "Safe validation" por playbook.
- Pontos fortes: a metodologia mais completa e mais honesta sobre resultado negativo.
- Limitações: licença impeditiva; produto inteiro (Docker, Postgres, frontend) fora da categoria skill; guia longo demais para virar skill sem corte.
- Aplicabilidade ao harness: ideias de §8 e §12 entram como padrão reimplementado com texto próprio. Nada de código.
- Cobertura desta análise: guia lido nas §8, §12 e §17.3, mais o índice; `query_library.py` lido na função de IOC. Frontend, simulação, PCAP e MCP não lidos.

### R3-06 — OTRF/ThreatHunter-Playbook (delta de A01/A02)
- Base de conhecimento + 5 Agent Skills de planejamento · https://github.com/OTRF/ThreatHunter-Playbook · ok · MIT · `main` parado em 2026-01-12
- Finalidade: hunts guiados Windows e skills de planejamento de hunt.
- Maturidade: inalterada desde A01/A02.
- Funcionalidades verificadas (delta):
  - Nenhum commit novo em `main` (`d310f38`), `master` (`9b52b40`), `cyb3rward0g/agent-skills`, `THP2.0` ou `otrd`. Zero releases, nenhum issue desde 2026-10-01. `[FATO]` API.
  - **O branch default mudou de `main` para `master`.** A02 registrou `default_branch=main`; hoje a API devolve `master`, branch sem `.github/`. `[FATO]` `gh api repos/OTRF/ThreatHunter-Playbook`; clone padrão sem `.github/skills`.
  - Qualidade de skill pelo critério local (o que A02 não avaliou): as skills dirigem quase só por proibição ("MUST NOT", "Do NOT"), que `writing-for-agents` chama de falha de *negation*; cada passo termina em critério de conclusão ("This step is complete when…"); a disclosure por passo ("within this step ONLY") é a mais granular vista. `[FATO]` `.github/skills/hunt-focus-definition/SKILL.md` em `main`. `[INFERÊNCIA]` sobre o efeito.
- Arquivos relevantes: `.github/skills/*/SKILL.md` (só em `main`), `references/hypothesis-template.md`.
- Padrões identificados: pipeline de skills encadeadas por artefato (A02); critério de conclusão por passo.
- Pontos fortes: separação pesquisa de internals × tradecraft (A01).
- Limitações: quem clonar sem `-b main` não recebe as skills; nenhuma queries para Chronicle ou Datadog.
- Aplicabilidade ao harness: inalterada em relação a A01/A02. Vendorizar exige fixar `main` e commit.
- Cobertura desta análise: delta lido; conteúdo integral em A01.md e A02.md.

### R3-07 — mukul975/Anthropic-Cybersecurity-Skills (via R3-04)
- Agent Skills (818) com scripts · https://github.com/mukul975/Anthropic-Cybersecurity-Skills · ok · Apache-2.0 · último push 2026-08-31
- Finalidade: "734+ structured cybersecurity skills" mapeadas a ATT&CK, NIST CSF, D3FEND. `[DOC]`
- Maturidade: PARTIAL. Volume alto com molde único; CI valida frontmatter, não conteúdo. `[FATO]` árvore (818 `SKILL.md`, 1.916 `scripts/`, 2.275 `references/`), `.github/workflows/validate-skills.yml`.
- Funcionalidades verificadas (6 skills lidas por clone esparso):
  - `hunting-for-beaconing-with-frequency-analysis/scripts/process.py` (248 linhas): lê JSON, CSV e Zeek `conn.log`, normaliza campos por mapa (`ts`/`@timestamp`/`_time` → `timestamp`, `id.resp_h`/`dst_ip`/`DestinationIp` → `dst_ip`…), calcula CV de intervalo e de bytes, entropia de domínio e escore. `[FATO]` IMPLEMENTED. É o exemplo mais próximo de "analisar log exportado pelo operador".
  - Limiar divergente entre corpo e script (CV 0,20/50 conexões vs 0,25/20). `[FATO]`
  - `mitre_attack` da skill de beaconing lista T1046, T1057, T1082, T1083 (descoberta), enquanto o corpo fala de T1071/T1573/T1568. `[FATO]` frontmatter vs "Key Concepts".
  - `implementing-security-monitoring-with-datadog`: implantação de Agent, content packs, regras de Cloud SIEM via UI, dashboards e um exemplo `datadog_api_client` de `search_security_monitoring_signals`. `[FATO]` DOCUMENTED (passos de UI); `scripts/agent.py` faz GET/POST com `requests`. Não há procedimento de hunting.
  - Lição registrada no CI: "604/817 broken descriptions" por parser de regex; agora proíbe parser feito à mão e mantém baseline de lint que só diminui. `[FATO]` `validate-skills.yml`.
- Arquivos relevantes: os 6 diretórios de skill citados; `.github/workflows/validate-skills.yml`.
- Padrões identificados: P14; mapa de normalização de campos entre formatos.
- Pontos fortes: alguns scripts úteis e autocontidos; cobertura temática ampla.
- Limitações: sem testes de script; metadados parecem gerados (D3FEND "Biometric Authentication" para monitoramento Datadog); 818 descrições competiriam pela ativação se instaladas juntas.
- Aplicabilidade ao harness: o mapa de normalização e o cálculo de CV são ideias para um script de análise de export. Não instalar a coleção.
- Cobertura desta análise: 6 de 818 skills lidas; o resto só pela árvore.

### R3-08 — SecurityClaw/SecurityClaw (via R3-04)
- Harness de SOC autônomo com "skills" próprias (não Agent Skills) · https://github.com/SecurityClaw/SecurityClaw · ok · MIT · push 2026-10-19 (clone local `dbccec5`, 2026-07-20)
- Finalidade: agente SOC sobre OpenSearch, com skills de baseline, busca e triagem.
- Maturidade: IMPLEMENTED como sistema (`main.py`, `core/`, `tests/`); categoria harness, não skill. `[FATO]`
- Funcionalidades verificadas:
  - Formato de skill = `manifest.yaml` + `logic.py` + `instruction.md`, com `prerequisites`, `can_answer`/`cannot_answer`, `artifact_inputs`/`artifact_outputs` e regex de roteamento. `[FATO]` `skills/opensearch_querier/manifest.yaml`.
  - `opensearch_querier` exige `fields_querier` antes (`must_succeed: true`) e recusa campos fixos ("DATA-AGNOSTIC… DO NOT add hardcoded field name assumptions"). `[FATO]`
  - Zero resultado devolvido como está, sem retry nem diagnóstico ("This skill does NOT guess or retry"). `[FATO]` `instruction.md`.
  - `fields_baseliner` amostra até 5.000 registros e grava catálogo de campos com tipo, frequência e exemplos reais. `[DOC]` `instruction.md`; lógica em `logic.py` (514 linhas) não lida a fundo.
- Arquivos relevantes: `skills/opensearch_querier/{manifest.yaml,instruction.md}`, `skills/fields_baseliner/instruction.md`.
- Padrões identificados: P4 (schema antes da query) como pré-requisito declarado em dado, não em prosa.
- Pontos fortes: contrato de entrada/saída explícito por skill.
- Limitações: só OpenSearch; formato proprietário; avaliação de harness fica para outra frente.
- Aplicabilidade ao harness: o padrão "descobrir campos e gravar o catálogo no caso" serve para UDM e facets Datadog.
- Cobertura desta análise: parcial (2 skills). Outras frentes podem cobrir o sistema.

### R3-09 — google/skills, skills SecOps (fornecedor; achado por busca, não pela lista)
- Agent Skills oficiais do Google · https://github.com/google/skills/tree/main/skills/cloud · ok · Apache-2.0 · push 2026-11-27; `secops-hunt` 1.2.1 (último commit 2026-11-09)
- Finalidade: triagem, investigação, hunting, detection engineering, casos e cobertura no Google SecOps.
- Maturidade: IMPLEMENTED como conteúdo + 1 script; sem testes do script. `[FATO]` histórico: criadas em 2026-09-16 (`5fd3ca4`), attribution em 2026-10-22, módulos de hunt em 2026-11-09.
- Funcionalidades verificadas:
  - `secops-hunt/SKILL.md` (279 linhas): diretiva contra prompt injection; tools remotas e locais; guardrails de janela e limite; árvore de 4 métodos; queries UDM por tipo de IOC com aliases agrupados (`ip`, `hash`, `domain`) e o aviso de que eles valem só no UDM Search, não em YARA-L; prevalência com faixas numéricas; tabela de outliers com padrão UDM; "Patient Zero" e janela ±2 h; relatório com "Telemetry Examined". `[FATO]` IMPLEMENTED.
  - Leitura obrigatória condicional dos módulos `references/01..05` ao caçar ator, aviso, ransomware, edge ou OT/IA. `[FATO]`
  - `secops-detection-engineering/SKILL.md` (323 linhas): W1 (autoria → `validate_rule` → `list_rule_detections` → aprovação → `create_rule` → `get_rule`) e W2 (CTI → TDO → eventos sintéticos → `evaluate_rule_coverage_long_running` → `generate_rules` só para lacuna confirmada). Polling a cada 60 s; regra de protobuf (`alertingEnabled` ausente = falso); esquema de saída obrigatório. `[FATO]` IMPLEMENTED (como procedimento; depende do MCP remoto).
  - `scripts/validate_yaral_rule.py` (633 linhas): ordem canônica das seções, chaves balanceadas ignorando literais, janela do `match:`, agregação obrigatória em `outcome:`, posição de `nocase`, `net.ip_in_range_cidr()`. `[FATO]` IMPLEMENTED; sem teste.
  - `references/yaral_compiler_and_udm_guardrails.md` (278 linhas): invariantes do compilador, latência de `match:` (~25-30 min P90 vs streaming), guardrails por log type (`WINEVTLOG`, `GCP_CLOUDAUDIT`, `PFSENSE`…) e regras-modelo verificadas. `[DOC]` (não conferido contra o compilador).
  - `references/attribution.md`: manda prefixar todo `gcloud` com `CLOUDSDK_METRICS_REQUEST_ATTRIBUTION` e marcar chamadas REST/MCP. `[FATO]`
  - Módulos de hunt densos em afirmações datadas (M-Trends 2026, `AA26-222A`, percentuais por ferramenta). `[FATO]` `references/02_ransomware_and_ecrime_operations.md`. Não verificados.
- Arquivos relevantes: `skills/cloud/secops-hunt/SKILL.md`, `skills/cloud/secops-hunt/references/*.md`, `skills/cloud/secops-detection-engineering/{SKILL.md,scripts/validate_yaral_rule.py,references/yaral_compiler_and_udm_guardrails.md}`.
- Padrões identificados: P1, P2, P3, P7, P9, P10, P11; leitura condicional de módulo; esquema de saída fixo.
- Pontos fortes: a única referência que ensina a linguagem e o schema reais do SIEM da organização, com validador.
- Limitações: validador sem teste; referências de intel envelhecem; atribuição de uso pode ser indesejada; depende do MCP SecOps e de permissões de escrita para W2.
- Aplicabilidade ao harness: alta e direta. Candidata a vendor, com revisão da política de attribution.
- Cobertura desta análise: `secops-hunt` e `secops-detection-engineering` lidos a fundo (validador lido nas docstrings e assinaturas); `triage`, `investigate`, `cases` e `coverage-evaluation` só pelo tamanho e frontmatter; módulos de referência 02 lido parcialmente.

### R3-10 — google/mcp-security, `extensions/google-secops` (fornecedor; versão anterior)
- Agent Skills + extensão Gemini CLI · https://github.com/google/mcp-security/tree/main/extensions/google-secops · ok · Apache-2.0 · repo push 2026-11-20; skills tocadas por último em 2026-08-13
- Finalidade: skills `secops-triage`, `secops-investigate`, `secops-hunt` e setup.
- Maturidade: PARTIAL e defasada em relação a R3-09. `[FATO]`
- Funcionalidades verificadas:
  - `TOOL_MAPPING.md`: tabela remoto × local por capacidade, incluindo `validate_rule`, `create_retrohunt` (local) e a diferença de duas etapas no NL search remoto. `[FATO]` IMPLEMENTED.
  - `skills/hunt/SKILL.md` (87 linhas): ainda consulta `network.ip`, corrigido como inválido em R3-09. `[FATO]`
  - `GEMINI.md` L74 e `docs/google_secops_extension.md` citam runbook `triage_alerts.md` inexistente. `[FATO]` grep no repo.
- Arquivos relevantes: `extensions/google-secops/TOOL_MAPPING.md`, `extensions/google-secops/skills/*/SKILL.md`, `server/secops/README.md` (retrohunt).
- Padrões identificados: P3 (o melhor exemplo).
- Pontos fortes: a tabela de mapeamento é reutilizável tal como é.
- Limitações: descrições fracas ("Use this when the user asks to 'hunt'"); ponteiros quebrados.
- Aplicabilidade ao harness: usar `TOOL_MAPPING.md` como referência; preferir as skills de R3-09.
- Cobertura desta análise: as 5 skills, `TOOL_MAPPING.md` e `GEMINI.md` lidos.

### R3-11 — datadog-labs/agent-skills (fornecedor)
- Agent Skills oficiais do Datadog (~80) · https://github.com/datadog-labs/agent-skills · ok · MIT · push 2026-11-23
- Finalidade: operar Datadog pelo CLI `pup` (logs, monitors, APM, audit, integrações).
- Maturidade: IMPLEMENTED como conteúdo; teste em Rust só de embutimento de nomes. `[FATO]` `tests/embedded_skills.rs`.
- Funcionalidades verificadas:
  - `dd-logs/SKILL.md`: description com fronteira ("Not for writing application logging code or reading local or server log files"); "Command Execution Order (Token-Efficient)" (contexto → descoberta → perguntar → executar → evitar comando especulativo); sintaxe de busca; `pup logs search/aggregate/patterns`; aviso de que `--help` instalado vence o exemplo. `[FATO]`
  - `dd-audit/security-investigation/SKILL.md`: 7 queries `pup audit-logs search` com projeção `jq`, regra de atribuição `@usr.id` vs `@delegator.id` quando um agente age pelo usuário, tabela de `@evt.name` e "Anomaly Flags to Surface" (`SUPPORT_USER`, deleção em massa, geografia nova, ASN novo). `[FATO]`
  - `dd-pup/SKILL.md`: `pup security signals list --query "status:open severity:critical"`. `[FATO]`
  - Nenhuma skill de Cloud SIEM detection rules, de hunting em logs de segurança nem de Workload Protection. `[FATO]` árvore (só `dd-security/csm/ownership-agent`).
- Arquivos relevantes: `dd-logs/SKILL.md`, `dd-audit/SKILL.md`, `dd-audit/security-investigation/SKILL.md`, `dd-audit/key-compromise/SKILL.md`, `dd-pup/SKILL.md`.
- Padrões identificados: P1, P8 (via `pup`), roteador `dd-audit` com sub-skills.
- Pontos fortes: queries concretas com projeção pronta; regra de atribuição de agente; ordem de execução econômica.
- Limitações: Audit Trail é o log da própria conta Datadog, não da telemetria do banco; nada sobre Cloud SIEM; exige o binário `pup`.
- Aplicabilidade ao harness: média. Serve para investigar a conta Datadog e como modelo de skill de log; a skill de hunting em Datadog terá de ser escrita.
- Cobertura desta análise: 4 skills lidas; as demais só pela árvore.

### R3-12 — anthropics/claude-tag-plugins, `datadog/skills/datadog-api` (fornecedor de agente)
- Agent Skill com script · https://github.com/anthropics/claude-tag-plugins/tree/main/datadog · ok · Apache-2.0 · push 2026-11-23
- Finalidade: consultar a API Datadog (v1/v2) por `curl` + `jq`.
- Maturidade: IMPLEMENTED. `[FATO]`
- Funcionalidades verificadas: aviso de conteúdo não confiável no topo; checagem de site (`/api/v1/validate`); helper `ddog` com `-g`; paginação por cursor, número e offset; rate limit por cabeçalho; tabela de erros. `scripts/dd_logs.sh`: `--from/--to` com normalização, `--index` repetível, `--limit` (0 = tudo), `--json`, contagem e truncamento em stderr, saída 0/1. `[FATO]`
- Arquivos relevantes: `datadog/skills/datadog-api/SKILL.md`, `scripts/dd_logs.sh`, `references/api.md`.
- Padrões identificados: P8 no estado da arte; "report, don't debug auth".
- Pontos fortes: contrato de script claro e verificável.
- Limitações: genérico de observabilidade; sem endpoints de Security Monitoring; pressupõe credencial injetada pelo runtime.
- Aplicabilidade ao harness: modelo direto para um coletor `raw/` de logs Datadog.
- Cobertura desta análise: `SKILL.md` e cabeçalho do script lidos; `references/api.md` não lido.

---

## 3. Análise aprofundada

### 3.1 Critério de qualidade usado

O critério local é `~/.claude/skills/writing-for-agents/SKILL.md` e `SKILL-MECHANICS.md`: a description é um
*context pointer* sempre carregado, que deve abrir pela palavra-guia e ter um gatilho por ramo; o corpo segue
uma hierarquia (passo no arquivo → referência no arquivo → referência revelada por ponteiro); cada passo termina
em critério de conclusão claro e exigente; o texto evita *negation*, *duplication*, *cache* do ambiente e
*sediment*. A isso somei o que o prompt pede: contrato de I/O, ferramenta concreta, script determinístico,
query de exemplo, árvore de decisão, critério de validação, granularidade, sobreposição, manutenção e prova de teste.

### 3.2 Quadro comparativo

Legenda: ● forte · ◐ parcial · ○ ausente.

| Critério | THP (R3-06) | sivolko (01) | Masriyan 06 (02) | secskills hunt (03) | mukul975 beacon (07) | google secops-hunt/DE (09) | Datadog dd-audit (11) | DD api (12) | Harness `google-dorking` |
|---|---|---|---|---|---|---|---|---|---|
| Description com gatilho e fronteira | ◐ | ● | ○ | ● | ◐ | ● | ◐ | ● | ● |
| Progressive disclosure | ● | ● | ○ (433 l. inline) | ◐ | ● | ● | ● | ● | ● |
| Árvore de decisão | ○ | ○ | ○ | ○ | ○ | ● | ● (roteador) | ○ | ● (passo 2) |
| Ferramenta concreta | ◐ (Sentinel/Tavily) | ○ | ◐ | ○ | ◐ | ● (MCP SecOps) | ● (`pup`) | ● (`curl`) | ● (`dorkctl`) |
| Query na linguagem real | ○ | ○ | ◐ (genérica) | ◐ (genérica) | ○ | ● (UDM, YARA-L) | ● | ● | ● (dorks) |
| Script determinístico | ○ | ○ | ● | ○ | ● | ● (validador) | ○ | ● | ● |
| Contrato de I/O | ◐ (template) | ◐ | ● (schema) | ● (entregável) | ◐ | ● (esquema de saída) | ◐ | ● | ● (`plan.json`, `triage.md`) |
| Critério de validação / conclusão | ● | ◐ | ◐ | ● | ◐ | ● | ◐ | ● | ● ("Concluído quando") |
| Resultado negativo legítimo | ○ | ● | ◐ | ● | ○ | ◐ ("Zero Detections") | ○ | ○ | ● (em código) |
| Prova de teste | ○ | ○ | ● (pytest, CI) | ◐ (CI de forma, evals) | ○ | ○ | ○ | ○ | ● (40 testes) |
| Eval de ativação | ○ | ○ | ○ (roadmap) | ● (estrutural) | ○ | ○ | ○ | ○ | ○ |

### 3.3 O que as skills do harness CTI já fazem melhor

- **Determinismo com escopo em código.** `dorkctl.py` recusa alvo em sufixo público e só emite dork do catálogo com `site:` autorizado; os testes `test_mass_targets_refused`, `test_all_catalog_rows_stay_in_scope` e `test_scope_note_required` provam isso. `[FATO]` `google-dorking/scripts/test_dorkctl.py`. Nenhuma skill de hunting lida aplica escopo em código; a mais próxima é a `secops-detection-engineering`, que tem portão de aprovação em prosa.
- **Negativo inconclusivo provado por teste.** `test_zero_results_retried_and_reported_inconclusive` e `test_zero_then_results_recovers`. `[FATO]` O sivolko, o secskills e o adversarygraph dizem a mesma coisa em texto; o harness executa.
- **Evidência e redação.** `test_masks_secrets_and_pii`, `test_run_evidence_redaction_resume`. `[FATO]` O schema do Masriyan é comparável, mas o harness grava no caso.
- **Build reprodutível do conteúdo.** `test_build_is_deterministic` e `test_catalog_on_disk_is_clean`. `[FATO]` Só o secskills (`sync_attack.py --check`, `build_site.py --check`) tem equivalente.
- **Critério de conclusão em cada passo.** As 5 skills usam "Concluído quando…" (por exemplo `dork-exposure-audit` passos 1-2). `[FATO]` Só OTRF e secskills têm algo parecido.
- **Tamanho.** Quatro das cinco skills têm 34-57 linhas, com o detalhe em `references/` e no CLI. `[FATO]` As referências de fornecedor têm 224-449 linhas no `SKILL.md`.
- **Memória e portão de fechamento fora da skill.** O caso (`cases/<id>/`) e o `cases.py check` são o que faltam a todas as coleções: nenhuma tem um verificador do *resultado* do agente. `[FATO]` `scripts/cases.py` L115 `check_case`. O secskills admite o limite: "These are **not** enforceable by `scripts/validate.py`… findings live in engagement output the repo never sees". `[FATO]` `ROADMAP-adopted-learnings.md` A2.

Onde o harness fica atrás: `cti-investigation` é longa (132 linhas, 13 KB), duplica o inventário MCP (`AGENTS.md` manda o inventário para `docs/AMBIENTE.md`) e tem description de 746 caracteres com sinônimos que nomeiam o mesmo ramo. `[FATO]` `[INFERÊNCIA]` Pelo critério local, é candidata a corte. A description de `osint-investigation` abre por "Metodologia OSINT da base osint-agent-skills", identidade que o corpo já carrega. `[FATO]`

### 3.4 Respostas por referência ao que o prompt pediu

- **R3-02, skill 06.** Melhor que em A05 nos scripts; igual no prompt. A skill continua sem MCP por trás e com SPL/KQL/EQL genéricos. O "Evidence contract" é a ideia nova que vale (`[FATO]` L16-36). Não ensina Chronicle nem Datadog. `[FATO]` grep sem resultado.
- **R3-03.** O valor está no processo de manutenção (evals com armadilha, carimbo `verified`, meta-skills de autoria e de verificação), não em ferramenta. `[INFERÊNCIA]`
- **R3-04.** A lista não serve para descobrir conteúdo de SIEM, Google SecOps ou Datadog. `[FATO]` Registrado como lacuna da referência.
- **R3-05.** O `threat-hunting-guide.md` responde à pergunta "quando um resultado negativo vale": só com telemetria `ready` e execução completa (§12.1). `[FATO]` É o complemento metodológico que falta ao `secops-hunt`, que trata zero detecções como "típico para ameaça nova" sem exigir prontidão. `[INFERÊNCIA]`
- **Busca de fornecedor.** Chronicle/YARA-L: `google/skills` (R3-09) é a fonte; `google/mcp-security` (R3-10) é a versão anterior. Corpus de regras: `chronicle/detection-rules` (Apache-2.0, ativo). Datadog: `datadog-labs/agent-skills` (R3-11) e `claude-tag-plugins/datadog` (R3-12); nenhum com Cloud SIEM. Sigma → SecOps: `pySigma-backend-secops` (AttackIQ), em desenvolvimento. `[EXTERNO]`
- **Skills com scripts, queries ou datasets.** Scripts: R3-02 (`log_parser.py`, `anomaly_detector.py`), R3-07 (`process.py` de beaconing), R3-09 (validador YARA-L), R3-12 (`dd_logs.sh`). Queries: R3-09 (UDM, YARA-L), R3-11 (`pup` + `jq`). Datasets: nenhuma skill lida traz dataset de teste; o dataset de referência continua sendo OTRF/Security-Datasets (E01 da pesquisa anterior). `[FATO]`

### 3.5 Anatomia de uma skill de hunting que amplia o repertório do agente

Os elementos abaixo aparecem juntos nas melhores skills lidas. Cada um vem com o arquivo onde está bem feito.
Uma skill que amplia o repertório ensina o que o modelo não sabe sozinho: o schema real, a sintaxe que compila,
o limiar que separa ruído de sinal e o jeito de provar que não viu. O resto o modelo já sabe.

1. **Description que dispara no pedido certo e se cala no vizinho.** Abre pela ação e pela plataforma,
   lista os ramos, e nomeia as irmãs que ficam com o resto.
   Exemplo: `google/skills/skills/cloud/secops-hunt/SKILL.md` ("Use when proactively hunting…, retroactively
   analyzing IoCs, performing prevalence searches… Don't use for incoming alert triage (use secops-triage)…").
   Contraexemplo: `Masriyan/skills/06-threat-hunting/SKILL.md`, cuja description só enumera temas.

2. **Escolha do procedimento antes do primeiro passo.** Uma árvore ou tabela "objetivo → procedimento".
   Exemplo: a árvore de 4 métodos de `secops-hunt` e a seção "When to Author New Rules vs. When to Evaluate
   Detection Coverage Gaps" de `secops-detection-engineering/SKILL.md`. No harness: passo 2 de `google-dorking/SKILL.md`.

3. **Mapa de capacidade com alternativa.** Diz qual tool cobre cada capacidade e o que fazer quando ela falta.
   Exemplo: `google/mcp-security/extensions/google-secops/TOOL_MAPPING.md`. No harness, o equivalente é o
   passo 4 de `google-dorking` (Serper, SerpAPI ou ingestão manual).

4. **Prontidão de dados antes da query.** Descobrir o schema e provar que a fonte cobre a população e a janela.
   Exemplos: `SecurityClaw/skills/opensearch_querier/manifest.yaml` (`fields_querier` como pré-requisito que
   precisa ter sucesso); `adversarygraph/docs/threat-hunting-guide.md` §8.2 (volume, taxa de nulos, eventos
   brutos, cobertura, atraso de ingestão); `secskills/.../hunting-threats/SKILL.md` ("Telemetry required: …
   (verified present: yes/no)").

5. **Hipótese com discriminador e expectativa dos dois lados.** O que torna o caso malicioso diferente dos
   benignos, o que se espera ver se for verdade e se for falso.
   Exemplo: o bloco "Hypothesis Before Query" de `secskills/.../hunting-threats/SKILL.md`.

6. **Queries na linguagem e no schema reais, com a pegadinha de campo ao lado.** A query curta e o aviso
   que evita o erro mais caro.
   Exemplos: `secops-hunt` (aliases agrupados só no UDM Search; em YARA-L, campos explícitos por papel);
   `datadog-labs/dd-audit/security-investigation/SKILL.md` (`@usr.id` vs `@delegator.id` quando um agente age
   pelo usuário).

7. **Script determinístico onde o modelo erra.** Sintaxe, paginação, estatística.
   Exemplos: `secops-detection-engineering/scripts/validate_yaral_rule.py` (sintaxe);
   `claude-tag-plugins/datadog/skills/datadog-api/scripts/dd_logs.sh` (paginação, truncamento, saída);
   `mukul975/.../hunting-for-beaconing-with-frequency-analysis/scripts/process.py` (CV de intervalo e de bytes).
   No harness: `dorkctl.py`.

8. **Limites de execução explícitos.** Janela, número de linhas, cadência de polling, e o corte registrado.
   Exemplos: "Query Optimization Guardrails" de `secops-hunt`; passo 4 de `secops-detection-engineering`
   ("poll … once a minute… Never poll in a continuous tight loop").

9. **Limiares numéricos de triagem.** Números que o agente aplica sem reinventar.
   Exemplos: faixas de prevalência de `secops-hunt` §3; "< 10 / > 100 detections" de
   `secops-detection-engineering` passo 3. Risco: número no corpo divergindo do script (R3-07).

10. **Vocabulário de resultado que separa ausência de cegueira.**
    Exemplos: `adversarygraph/docs/threat-hunting-guide.md` §12.1 (`no_matches`, `telemetry_gap`,
    `query_failure`); `secskills` (`could-not-determine`); no harness, `zero_results_inconclusive` do `dorkctl run`.

11. **Portão humano antes de escrever no ambiente.**
    Exemplo: passos 4 e 8 de `secops-detection-engineering` (mostrar regra, metadados e contagem de teste,
    perguntar, só então `create_rule`, e confirmar com `get_rule`). No harness: gravação no MISP confirmada
    por `get_event_by_id` (`cti-investigation`).

12. **Dado recuperado é dado.** Uma linha no topo, positiva e específica.
    Exemplos: a diretiva de `secops-hunt` e o "Security note" de `datadog-api/SKILL.md`. No harness:
    `google-dorking/references/handling.md` ("Conteúdo não confiável").

13. **Conteúdo pesado atrás de um ponteiro condicional.** Referência que só carrega quando o caso pede.
    Exemplo: "Mandatory Reference Module Lookup" de `secops-hunt` → `references/01..05`. Risco: referências
    densas em intel datada envelhecem e viram *sediment*.

14. **Entregável com a query *verbatim*, o escopo e as limitações.**
    Exemplos: "Deliverable" de `secskills/.../hunting-threats/SKILL.md`; "Hunt Report" de `secops-hunt`
    ("Telemetry Examined: UDM event types, lookback duration, and query syntax"); esquema obrigatório do
    passo 7 de `secops-detection-engineering`.

15. **Desculpas típicas já respondidas.** Fecha a porta da conclusão prematura.
    Exemplo: "Rationalizations to Reject" de `secskills/.../hunting-threats/SKILL.md` ("Nothing found, so we're
    clean. You searched one hypothesis over one data set for one window.").

16. **Prova de que funciona.** Teste do script, teste de forma e teste de ativação.
    Exemplos: `Masriyan/tests/test_intelligence.py` (comportamento de script); `secskills/evals/cases.jsonl`
    (ativação com armadilha); `google-dorking/scripts/test_dorkctl.py` (comportamento e escopo). Nenhuma
    referência de fornecedor (R3-09 a R3-12) mostrou teste do conteúdo da skill de segurança.

Anti-padrões observados, todos com arquivo:
- Gatilho no corpo e não na description (`Masriyan/skills/06-threat-hunting/SKILL.md` L44-57).
- Número do corpo diferente do número do script (`mukul975` beaconing).
- Metadado gerado sem relação com o conteúdo (`mukul975` Datadog, D3FEND).
- Ponteiro para arquivo inexistente (`google/mcp-security/extensions/google-secops/GEMINI.md` L74).
- Campo de schema inválido que sobrevive numa cópia antiga (`network.ip` em `google/mcp-security/.../hunt/SKILL.md`).
- Direção só por proibição (OTRF, 18 MUST/MUST NOT e 26 "Do NOT" segundo A02).
- Envio de URL a serviço de extração de terceiro (`secskills` "Reading External Sources", `defuddle.md`).

### 3.6 Trade-offs para o harness

- **Vendorizar × escrever.** Vendorizar `google/skills` traz schema e validador mantidos pelo fornecedor, mas
  também a attribution de uso, referências de intel que envelhecem e 279-368 linhas por skill em inglês.
  Escrever uma skill própria custa manutenção do schema UDM. `[INFERÊNCIA]` Um meio-termo é vendorizar e apontar
  da skill própria só para `secops-detection-engineering/scripts/validate_yaral_rule.py` e para o guardrail.
- **Uma skill de logs × uma por plataforma.** Chronicle e Datadog têm linguagens e tools diferentes;
  arquivos exportados não têm tool nenhuma. Uma skill com árvore e três referências (uma por fonte) gasta uma
  description; três skills gastam três e disputam ativação. `[HIPÓTESE]` Testável com o eval de roteamento (P12).
- **Eval estrutural × vivo.** O estrutural é barato e roda no `doctor.sh`; o vivo exige rodadas com outro agente
  e custo de modelo. O secskills admite que só o primeiro roda no CI. `[FATO]`
- **Riscos.** Credenciais de SIEM no agente; queries que exfiltram dado sensível para o contexto do modelo;
  regras criadas no SIEM de produção. As referências tratam isso com aprovação em prosa (R3-09) ou credencial
  injetada (R3-12). O harness já tem `scripts/guard.py` e `scripts/policy.json` para impor aprovação por tool.
  `[OPORTUNIDADE]` Pôr `create_rule`, `update_rule` e afins do MCP SecOps em "pedir aprovação" na policy.

---

## 4. Limitações desta investigação

- Nada foi executado: o validador YARA-L, os `--demo` do Masriyan, `run_evals.py` e `dd_logs.sh` foram lidos,
  não rodados. As afirmações de comportamento vêm de código e testes lidos.
- Clones esparsos: de `mukul975` li 6 de 818 skills; de `google/skills`, 2 de 6 skills SecOps a fundo; de
  `datadog-labs/agent-skills`, 4 skills; de `secskills`, 1 skill a fundo e 3 em parte.
- O clone de `SecurityClaw` no scratchpad é de 2026-07-20 (`dbccec5`), anterior ao push de 2026-10-19 na API;
  as observações valem para aquele commit.
- Os módulos de intel de `google/skills/secops-hunt/references/` e o guardrail YARA-L não foram conferidos contra
  fontes primárias nem contra o compilador.
- O nome de pipeline `chronicle_default` (secskills) e a existência de técnicas como T1685 nos metadados do
  `mukul975` não foram verificados.
- O `adversarygraph` foi lido como metodologia; frontend, simulação, PCAP e MCP ficaram fora.
- A busca de skills de fornecedor usou `gh search code` e uma WebSearch; o marketplace oficial de plugins do
  Claude Code (`anthropics/claude-plugins-official`) não tem plugin de SIEM na árvore consultada. Pode haver
  skills de SecOps ou Datadog em outros repositórios não indexados pela busca.
- Nenhum dado do projeto CTI foi pesquisado na web.
