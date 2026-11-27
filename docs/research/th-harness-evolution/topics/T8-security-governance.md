# T8 — Segurança, governança e confiabilidade do harness agêntico de hunting (R11)

Data: 2026-11-27 · Frente R11 · Etapa de Discovery & Deep Research. Pesquisa e documentação, sem decisão de arquitetura.
Método: leitura estática do harness (`scripts/guard.py`, `scripts/policy.json`, `scripts/sync-agents.py`, `.claude/settings.json`, `.pi/extensions/cti-guardrails.ts`, `.codex/config.example.toml`, `.claude/hooks/session-start.sh`, `scripts/doctor.sh`, `scripts/cases.py`, `scripts/with-env.sh`, `scripts/test_pi_extension.mjs`, `.agents/plugins/cti/hooks.json`, `AGENTS.md`, `docs/ROADMAP.md`, `docs/AMBIENTE.md` §5 e §8), leitura de código de terceiros sem execução (SHERLOCK, defending-code-reference-harness, google/mcp-security) e documentação primária (OWASP, MITRE ATLAS, especificação MCP, Claude Code, Codex, Google Cloud IAM, Datadog, NIST, BCB, LGPD). `.env`, `.claude/settings.local.json` e `.codex/config.toml` não foram lidos. Nenhum dado do repositório foi enviado a serviço externo.

Rótulos: `[FATO]` (observado, com caminho) · `[DOC]` (documentação, não verificada em código) · `[EXTERNO]` (terceiro que não é dono do assunto) · `[INFERÊNCIA]` · `[HIPÓTESE]` · `[OPORTUNIDADE]` · `[REC. PRELIMINAR]`. Nada aqui é parecer jurídico.

---

## 1. Síntese para consolidação

### 1.1 Achados que mais importam

1. **O harness impõe em código só a política de nomes de tools MCP. Bash, WebFetch, WebSearch e leitura de arquivos ficam fora do `guard.py` nos quatro agentes.** `[FATO]` No Claude Code, o único hook PreToolUse tem `matcher: "mcp__cti-extra__urlscan_submit"` (`.claude/settings.json`); o resto da política vira regras `permissions.deny/ask` com nome de tool MCP. No pi, `tool_call` só olha `mcp__*` e leitura de `.env` (`.pi/extensions/cti-guardrails.ts:26-33`), e o teste fixa como esperado que `bash` não é interceptado (`scripts/test_pi_extension.mjs`, caso "bash não interceptado"). É o problema de polaridade S-20 da revisão anterior: o artefato existe e trava a ausência do controle. No agy, o matcher é `mcp_tool` (`.agents/plugins/cti/hooks.json`). No Codex só existe `disabled_tools` (H-9). Consequência: a regra "coleta passiva" (`AGENTS.md`, Regras de engajamento) é prosa para `WebFetch`/`curl` contra infraestrutura adversária, e nada impede exfiltração por uma tool que não seja MCP.
2. **As chaves de todos os serviços estão no ambiente de todo processo filho.** `[FATO]` `scripts/with-env.sh` faz `set -a; . ./.env` e depois `exec` do agente. Tudo o que o agente inicia herda o ambiente: Bash, os 9 servidores MCP (inclusive os baixados sem versão por `npx -y`/`uvx`) e os hooks. `[DOC]` O Claude Code diz que o sandbox "cobre só comandos de shell; as tools de arquivo, os servidores MCP e os hooks rodam fora dele", e que as variáveis de ambiente são "herdadas do Claude Code, incluindo segredos", salvo `sandbox.credentials` ou `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB` (code.claude.com/docs/en/sandboxing). O `Read(./.env)` em `permissions.deny` não cobre `settings.local.json` nem `.codex/config.toml`, que o próprio `AGENTS.md` aponta como guardiões de chaves, nem uma leitura feita por um script Python (`[DOC]` code.claude.com/docs/en/permissions: as regras de Read "não se aplicam a subprocessos arbitrários").
3. **O hook do Claude falha aberto.** `[FATO]+[DOC]` `guard.py` bloqueia com exit 2. A documentação de hooks diz que qualquer outro código de saída é "non-blocking error" e "a ação segue", a menos que o hook declare `onFailure: "block"`, e `sync-agents.py:claude_settings()` não declara. Um `policy.json` malformado ou uma exceção do Python liberam o `urlscan_submit` público. A extensão do pi falha fechada: o veredito padrão é `deny` (`cti-guardrails.ts:39`).
4. **No SecOps, "Viewer" não quer dizer só leitura.** `[DOC]` Conferido na lista de permissões do IAM (docs.cloud.google.com/iam/docs/roles-permissions/chronicle). `roles/chronicle.viewer` ("Read-only access…") inclui `chronicle.logs.export`, `chronicle.dashboards.schedule`, `chronicle.searchQueries.create/update/delete`, `chronicle.forwarders.generate`, `chronicle.instances.generateCollectionAgentAuth`, `chronicle.instances.generateSoarAuthJwt`, `chronicle.legacies.legacyRunTestRule` e `chronicle.globalDataAccessScopes.permit`, que dá acesso global e passa por cima dos escopos de Data RBAC. `roles/chronicle.limitedViewer` tira regras e retrohunts, mas mantém `logs.export`, `dashboards.schedule`, `searchQueries.*` e `globalDataAccessScopes.permit`. `roles/chronicle.restrictedDataAccessViewer` não tem `globalDataAccessScopes.permit`. O mínimo real para hunting é um **papel customizado** com `chronicle.events.udmSearch`, `events.get/batchGet`, `events.validateQuery` e as permissões de entidade e IOC necessárias, somado a `roles/chronicle.restrictedDataAccess` e a um escopo de dados `[INFERÊNCIA]`. O SHERLOCK recomenda Chronicle API Viewer ou Limited Viewer (`docs/architecture.md` §4.2) e não percebe esse resíduo `[FATO]`.
5. **O MCP oficial do SecOps traz escrita que neutraliza detecção, e o tenant sai dos argumentos da tool.** `[FATO]` `google/mcp-security`, `server/secops/secops_mcp/tools/` registra 62 tools por import, sem modo read-only (`server.py` faz `from secops_mcp.tools import *`). Entre elas: `create_rule_exclusion`, `update_curated_rule_set_deployment`, `create_rule`/`update_rule`, `ingest_raw_log`/`ingest_udm_events`, `disable_feed`/`delete_feed`, `generate_feed_secret` e `delete_data_table_rows`. Todas recebem `project_id`/`customer_id`/`region` como parâmetros, e há um tenant padrão embutido no código (`server.py:37-41`). Um agente sob injeção, com credencial de escrita, poderia silenciar a detecção dele próprio (exclusão de regra) ou envenenar o SIEM (ingestão). Quem contém isso é o IAM, não o servidor.
6. **O Datadog tem a melhor alavanca nativa de só-leitura do par.** `[DOC]` O MCP remoto separa as permissões `mcp_read` e `mcp_write`. "MCP Write Access" desligado na organização "esconde as tools de escrita de todos os usuários", e toda chamada vai para o Audit Trail com tool, argumentos, usuário e cliente (docs.datadoghq.com/bits_ai/mcp_server/ e /setup/). Duas armadilhas: application key sem escopo "tem os mesmos escopos e permissões do usuário que a criou"; e `logs_read_data` pertence ao Datadog Read Only Role, mas pode ser restringida por *restriction queries* só em Log Management.
7. **Injeção indireta por log é o caminho normal.** Nenhuma linha do harness trata disso, nem como prosa. `[FATO]` `grep` por "prompt injection", "injeção" e "como dado" em `AGENTS.md` e `.agents/skills/*/SKILL.md` não encontra nada. H-6 (envelope de proveniência) está pendente em `docs/ROADMAP.md`. As referências convergem em que delimitar e sanitizar ajuda mas não garante (`defending-code-reference-harness/docs/security.md`: "a mitigation, not a guarantee"). Também convergem em que a defesa estrutural (CaMeL, padrões dual-LLM) **não protege contra manipulação texto→texto** (CaMeL §3.1, "Explicit non-goals"), justamente o ataque que importa em hunting: um campo de log convence o modelo de que a atividade é benigna. A contenção desse vetor vem da evidência, não do prompt: veredito com reprodução, leitura humana e um ledger de hipóteses.
8. **O SHERLOCK é a melhor implementação concreta do padrão "gateway próprio na frente do SIEM".** `[FATO]` Ele tem `guardrails/udm.py`, que rejeita construções YARA-L e passa a janela como parâmetro da API, não como texto da query. Tem `budgets.py`: iterações, queries ao SIEM, tokens e duração, com teto rígido de 100 e `BudgetExhausted` virando parada limpa com relatório parcial. Tem `audit.py`, um journal de eventos tipados que inclui `QUERY_REJECTED` e `ANONYMIZATION_DEGRADED`. Tem `anonymizer.py`: pseudonimização por hunt, modelo local que detecta e código que decide, fail-closed. E tem `egress.py`: só o nome da campanha sai para a busca de TI, com filtro de contexto interno. Os pontos fracos são o audit em JSONL sem integridade ("Development sink") e o fato de a pseudonimização depender da qualidade do detector.
9. **O BCB mudou a norma depois da pesquisa anterior.** `[DOC]` A Resolução CMN nº 5.274, de 18/12/2025 (DOU de 22/12/2025), altera a 4.893. O art. 3º §2º passa a exigir, entre os 14 controles mínimos, "mecanismos de rastreabilidade" (VI) e "ações de inteligência no ambiente cibernético… Deep Web e Dark Web" (XIV). O §3º II aplica os controles "na adoção de novas tecnologias". O §7º exige "trilhas de auditoria do processamento fim a fim", "tempo de retenção" e "retenção segura das trilhas de auditoria" (texto oficial obtido pela API de normativos do BCB). Um agente que consulta o SIEM é nova tecnologia que processa dado da instituição. `[INFERÊNCIA]` As tool calls dele são candidatas naturais a trilha de auditoria nesse sentido, e o envio de dado para um provedor de LLM no exterior pode cair nos arts. 12 a 16 (contratação de processamento e nuvem no exterior). Isso pede jurídico e compliance, não decisão técnica.
10. **O caso é versionado e enviado ao GitHub, e o transcript fica em texto claro fora do caso.** `[FATO]` São 851 arquivos de `cases/` rastreados, com `origin` em `github.com:Pettigrul/CTI` (privado, segundo `docs/ROADMAP.md`). `[DOC]` O Claude Code guarda transcripts "em texto claro em `~/.claude/projects/` por 30 dias" (code.claude.com/docs/en/data-usage). Com o SIEM, o resultado de query (PII de cliente e colaborador) chegaria a esses dois destinos sem minimização. Hoje só passa CTI externa por eles.

### 1.2 Padrões reutilizáveis (independentes de produto)

- **P1 — Credencial só de leitura de fato.** Papel customizado mínimo, conferido permissão a permissão, não pelo nome do papel predefinido. No SecOps: papel custom + Data RBAC + `restrictedDataAccess`. No Datadog: service account + chave com escopo + `mcp_write` desligado. Reimplementação: um script que lista as permissões efetivas da identidade (`gcloud iam roles describe`; API de permissões do Datadog) e falha se aparecer verbo fora da lista. Esse script pode entrar no `doctor`.
- **P2 — Gateway de query como único caminho.** O agente nunca recebe a credencial do SIEM. Fala com uma tool que valida a linguagem (rejeita YARA-L e construções de escrita), parametriza a janela, aplica teto de linhas, conta orçamento, minimiza e pseudonimiza o resultado, envelopa o conteúdo não confiável e registra no audit (modelo: SHERLOCK `src/middleware/`).
- **P3 — Assimetria de fluxo.** A tool que fala com fora (TI, web) não recebe contexto interno, e a fase que lê dado interno não tem tool de saída (SHERLOCK, "temporal confinement"). É a remoção de uma perna do *lethal trifecta* `[EXTERNO]` (Willison, 2025-06-16).
- **P4 — Quarentena: o modelo lê e não age.** A extração sobre conteúdo hostil roda numa chamada sem tools que devolve JSON. O código revalida cada campo: IP privado rejeitado, domínio da própria página excluído, e todo indicador carrega a fonte (SHERLOCK `docs/web-search-security.md` §3 e §5). Nos padrões de Beurer-Kellner et al. (arXiv 2506.08837), isso corresponde a "dual LLM" e "LLM map-reduce".
- **P5 — Envelope com nonce.** Texto do adversário vai em `<untrusted_data id="<nonce aleatório>">`, e a sanitização neutraliza tags de fechamento parecidas (`defending-code-reference-harness/harness/prompts/untrusted.py`). É barato, mas mitiga sem garantir.
- **P6 — Orçamento em estado persistido.** Iterações, queries, tokens e duração ficam num contador fora do modelo. Exceder vira parada com relatório parcial, não falha silenciosa, e a extensão só sai do checkpoint humano com teto rígido (SHERLOCK `budgets.py`). A revisão anterior aponta que em 0/11 referências o orçamento sobrevive a um resume (A-11). O SHERLOCK tem `restore()`, ainda não verificado contra um processo real.
- **P7 — Audit tipado com `blocked` separado de `error`.** Vocabulário fechado de eventos (SHERLOCK `AuditEventType`), registro antes do efeito, encadeamento de hash e envio para fora do processo (revisão anterior, A-3, itens 1 a 12).
- **P8 — Separação de fases de rede.** Instala e congela; a fase de execução só sai para a API do modelo (`defending-code-reference-harness/docs/security.md`, "Separating setup and attack phases"; `docs/agent-sandbox.md`: rede `--internal` + proxy de allowlist).
- **P9 — Fail-closed nos controles de dados.** Se a anonimização cai, mascara em vez de deixar passar, e registra o evento `ANONYMIZATION_DEGRADED` (SHERLOCK `anonymizer.py`). O equivalente no Claude Code é `onFailure: "block"` nos hooks e `sandbox.failIfUnavailable`.
- **P10 — Fixação e hash do manifesto de tools.** Versão fixa do servidor MCP mais hash de `tools/list` (nome, descrição, schema). Divergência bloqueia a sessão. Mitiga rug pull e tool poisoning `[EXTERNO]` (Invariant Labs, 2025-04-01).

### 1.3 Lacunas comprovadas do harness atual

| # | Lacuna | Evidência |
|---|---|---|
| L-1 | Bash, WebFetch e WebSearch fora do gate nos 4 agentes | `.claude/settings.json` (matcher único), `cti-guardrails.ts:33`, `test_pi_extension.mjs`, `hooks.json` (`mcp_tool`) `[FATO]` |
| L-2 | Hook do Claude fail-open | `sync-agents.py:claude_settings()` sem `onFailure` `[FATO]`; semântica em code.claude.com/docs/en/hooks `[DOC]` |
| L-3 | Todas as chaves no ambiente de todo subprocesso, inclusive MCPs de terceiros sem versão fixa | `scripts/with-env.sh`, `.mcp.json` (`npx -y`, `uvx` sem versão) `[FATO]` |
| L-4 | `permissions.deny` cobre `.env`, mas não `settings.local.json` nem `.codex/config.toml` | `.claude/settings.json` `[FATO]`; `AGENTS.md` (Segredos) |
| L-5 | Nenhuma defesa contra injeção, nem como prosa | grep vazio em `AGENTS.md` e skills; H-6 pendente `[FATO]` |
| L-6 | Sem audit próprio de tool calls; só transcripts locais em texto claro | ausência de PostToolUse/telemetria em `.claude/settings.json` `[FATO]`; data-usage `[DOC]` |
| L-7 | O SHA-256 do `evidence-log.md` é declarado e não verificado | `cases.py:check_case` confere só o cabeçalho `EVIDENCE_HEADER` `[FATO]` |
| L-8 | Sem orçamento de query, custo ou iterações | nenhum contador no harness `[FATO]` |
| L-9 | Codex sem "pedir aprovação" por tool (H-9) e `approval_mode = "approve"` com semântica não documentada em `misp.search_by_attribute` | `.codex/config.example.toml`; developers.openai.com/codex/mcp (o valor `approve` não é definido) `[FATO]+[DOC]` |
| L-10 | Memória e contexto persistentes entre casos sem isolamento: auto-memory do usuário e `cases.py status` no SessionStart | `.claude/hooks/session-start.sh`, `cases.py:cmd_status` `[FATO]` |
| L-11 | `cases/` vai para o GitHub; a chegada de dado de SIEM muda a classificação desse fluxo | `git ls-files cases` (851), `git remote -v` `[FATO]` |

### 1.4 Oportunidades (com trade-off)

- `[OPORTUNIDADE]` **Fechar L-1/L-2 sem arquitetura nova.** Estender o matcher do hook do Claude para `Bash|WebFetch|WebSearch|mcp__.*`, declarar `onFailure: "block"` e ensinar o `guard.py` a decidir sobre `Bash` (rede, leitura de segredos) e `WebFetch` (allowlist e destinos adversários pedindo aprovação). Custo: baixo. Trade-off: análise de comando shell por regex é contornável (`[DOC]` permissions: "a deny rule doesn't match the same program by path or inside `sh -c`"). Por isso precisa ser combinado com o sandbox de rede.
- `[OPORTUNIDADE]` **Ativar o sandbox do Claude Code** com `allowUnsandboxedCommands: false`, `failIfUnavailable: true`, `network.allowedDomains` mínimo e `sandbox.credentials` mascarando as chaves para o Bash. Custo: baixo a médio. Trade-off: não cobre MCP nem hooks, que rodam fora do sandbox `[DOC]`, e quebra ferramentas que ignoram proxy.
- `[OPORTUNIDADE]` **Ambiente por servidor MCP.** Em vez de exportar o `.env` inteiro, cada servidor recebe só as próprias chaves (o `env` de `.mcp.json` já declara quais). Custo: médio, porque o pi e o agy não expandem `${VAR:-padrão}` (`sync-agents.py`, docstring de `env_aliases_sh`). Trade-off: nenhum investigativo.
- `[OPORTUNIDADE]` **PostToolUse com `updatedToolOutput`/`updatedMCPToolOutput`** para envelopar e redigir o resultado de MCP antes de o modelo ver (`[DOC]` hooks). Trade-off: só existe no Claude Code; "telemetria… captura a saída original antes do hook rodar"; e se o transcript local guarda o original é `[HIPÓTESE]` a testar.
- `[OPORTUNIDADE]` **Gateway de query próprio para SecOps e Datadog** (§3.10, alternativa C). Concentra P1, P2, P6, P7 e P9 num ponto que vale para os 4 agentes. Custo: alto (código, testes, manutenção de duas linguagens de query). Trade-off: menos expressividade que os MCPs de fornecedor e um componente a mais para manter.
- `[REC. PRELIMINAR]` Antes de qualquer credencial de SIEM existir no harness, convém que L-1, L-2, L-3 e L-5 estejam fechadas em código. A revisão anterior (R-B5) já observava que toda integração de telemetria acrescenta autoridade a uma camada sem gate, sem audit e com credencial legível. Isso continua valendo, com o agravante dos achados 1 a 3.

---

## 2. Entradas de catálogo

### R11-01 — Controles do harness CTI (estado em 2026-11-27)
- Categoria: harness (controles de execução) · Link: repositório local `/home/pettigrul/projetos/CTI` · Estado: ok · Licença: n/a · Última atividade: commit `55c7e11` (branch `reorganiza-harness`)
- Finalidade: aplicar a mesma política de tools MCP em Claude Code, Codex, pi e agy a partir de uma fonte única.
- Maturidade: inicial e coerente. A fonte única e a geração são um bom desenho. A cobertura se limita a nomes de tools MCP e a um argumento (`visibility`).
- Funcionalidades verificadas:
  - deny por nome de tool MCP no Claude (`permissions.deny`) e no Codex (`disabled_tools`); ocultação no pi (`toolExposure: hidden`, `sync-agents.py:pi_config`) — IMPLEMENTED
  - ask por nome de tool MCP no Claude (`permissions.ask`), no pi (`ctx.ui.select`) e no agy (`force_ask`); **ausente no Codex** — PARTIAL
  - `require_args` (`urlscan_submit.visibility ∈ {private, null}`) via `guard.py` nos 4 agentes; testado no `doctor.sh` (bloqueia `public`) e em `test_pi_extension.mjs` — IMPLEMENTED (único controle com artefato de teste nos dois sentidos)
  - bloqueio de leitura de `.env`: Claude (`Read(./.env*)`), pi (regex de caminho em read/edit/write) — PARTIAL (não cobre Bash, scripts nem os outros arquivos de chave)
  - detecção de vazamento de chave em arquivos versionáveis e em `cases/` (`doctor.sh` "Segredos", `cases.py:own_secrets`/`SECRET_RX`) — IMPLEMENTED
  - validação estrutural de caso (`cases.py check`) — IMPLEMENTED; verificação de hash de evidência — ausente
  - gate de Bash, WebFetch e WebSearch — ausente (o pi trava a ausência em teste)
  - audit de tool calls, orçamento, defesa contra injeção — ausentes
- Arquivos relevantes: ver o Método acima.
- Padrões identificados: fonte única → configuração gerada por agente; um gate comum (`guard.py`) com três formatos de entrada; o doctor como verificação de pronto.
- Pontos fortes: `sync-agents.py --check` no doctor impede deriva; o pi falha fechado; `require_args` mostra que o gate sabe olhar argumentos; os gates estruturais estão registrados como decisão em `docs/ROADMAP.md`.
- Limitações: as listadas em §1.3.
- Aplicabilidade: é a base sobre a qual qualquer controle de SIEM vai se apoiar. O `guard.py` pode virar o ponto de decisão para tools não-MCP.
- Cobertura desta análise: lido a fundo. Pendente: comportamento real em sessão do agy (H-8) e o conteúdo de `settings.local.json`, que não foi lido por regra e pode ter `allow` que mude o quadro do Bash.

### R11-02 — Anthropic `defending-code-reference-harness` (trilha de detecção e resposta)
- Categoria: harness de referência · Link: https://github.com/anthropics/defending-code-reference-harness · Estado: ok · Licença: `NOASSERTION` na API (os arquivos trazem `SPDX-License-Identifier: Apache-2.0`) · Última atividade: push em 2026-08-06
- Finalidade: skills `/dnr-hunt` e `/dnr-respond` mais um pipeline autônomo (`dnr-pipeline`) sobre logs.
- Maturidade: referência educacional com sandbox de produção (gVisor) e um alvo sintético de demonstração. O R1 cobre o harness como um todo; aqui entra só segurança.
- Funcionalidades verificadas:
  - isolamento do agente em gVisor e rede `vp-internal` sem rota, com proxy de allowlist (padrão `api.anthropic.com:443`) — DOCUMENTED ONLY nesta leitura (`docs/agent-sandbox.md`, `bin/vp-sandboxed`, `harness/sandbox.py` baixados, sem execução)
  - recusa de iniciar fora do sandbox sem `--dangerously-no-sandbox` — DOC (`docs/security.md`)
  - envelope `<untrusted_data id=nonce>` com neutralização de fechamento — IMPLEMENTED (`harness/prompts/untrusted.py`, 36 linhas)
  - o answer key fica fora do contêiner do hunt "by image construction" — DOC (`docs/detection-response.md`)
  - a skill `dnr-hunt` não tem regra explícita sobre conteúdo de log como instrução — `[FATO]` grep vazio por "untrusted/inject/instruction" em `.claude/skills/dnr-hunt/SKILL.md`; a contenção é o sandbox, mais a regra "telemetry alone never confirms"
- Arquivos relevantes: `docs/detection-response.md`, `docs/security.md`, `docs/agent-sandbox.md`, `harness/prompts/untrusted.py`.
- Padrões identificados: "constraints must be enforced in code, not in prompts"; separação entre a fase com rede e a fase sem rede; `allowed-tools` "shape permission prompts and intent, not security" (`Bash(python3:*)` é execução arbitrária); conectar o agente a MCPs que escrevem no mundo externo é anti-padrão ("Don't connect agents to MCP servers or tools that can write to the outside world").
- Pontos fortes: honestidade sobre o limite de cada controle; credenciais de nuvem com escopo `bedrock:InvokeModel*` e sem IMDS.
- Limitações: o modelo de ameaça é "alvo hostil", não "dado regulado". Não há pseudonimização, orçamento de query nem audit de negócio. A contenção depende de não haver credencial sensível dentro do contêiner, o que um hunting em SIEM real não satisfaz.
- Aplicabilidade: o contêiner com egress restrito é a resposta mais forte para L-1 e L-3, mas briga com os 9 MCPs externos do harness, que precisam de egress.
- Cobertura desta análise: parcial (documentos de segurança e um módulo). Pendente: `harness/sandbox.py` em detalhe e o proxy.

### R11-03 — Thales SHERLOCK (camada de segurança)
- Categoria: harness/plataforma de hunting · Link: https://github.com/ThalesGroup/sherlock-threathunting-tool · Estado: ok · Licença: Apache-2.0 · Última atividade: push em 2026-10-19; último commit listado em 2026-09-28
- Finalidade: hunting agêntico, só leitura, sobre Google SecOps, Sentinel e Defender, com 3 checkpoints humanos.
- Maturidade: protótipo sério, com testes por guardrail (`tests/test_kql_guardrail.py`, `test_ioc_guardrail.py`, `test_budgets.py`, `test_anonymizer.py`, `test_ti_sources.py`). O R1 cobre o harness; aqui entra só segurança.
- Funcionalidades verificadas (código lido, sem execução):
  - `guardrails/udm.py`: rejeita YARA-L (`rule`, `meta:`, `events:`, `match:`, `outcome:`, `condition:`, `{}`), limita a query a 4.000 caracteres e passa janela e teto de linhas como parâmetros da API — IMPLEMENTED. Limite: é uma blocklist por regex, e a garantia de só leitura vem do endpoint `:udmSearch`, que só lê.
  - `clients/secops.py`: `udmSearch` em `v1alpha` com `limit: row_cap` e `truncated` quando o resultado chega ao teto ou há `moreDataAvailable`; OAuth com escopo `cloud-platform` — IMPLEMENTED. `[INFERÊNCIA]` o escopo OAuth é amplo; quem limita é o papel IAM.
  - `budgets.py`: iterações, queries ao SIEM, tokens e duração; `extend()` com tetos rígidos (100 iterações, 100 queries, 5M tokens); `credit_pause()` desconta a espera humana; `restore()` retoma os contadores — IMPLEMENTED
  - `audit.py`: 28 tipos de evento, incluindo `QUERY_REJECTED`, `ANONYMIZATION_DEGRADED`, `BUDGET_EVENT` e `REPORT_VALIDATED` com ator; sink JSONL descrito como "Development sink" — PARTIAL (sem integridade, sem hash; "write-only on the application side" é DOC)
  - `anonymizer.py`: segunda camada semântica com modelo local, envelope `<untrusted_data>`, revalidação (um fragmento inventado não é tokenizado), formas derivadas (URL-encoding, `nome.sobrenome`), fail-closed que mascara o texto livre — IMPLEMENTED
  - `egress.py`: `check_campaign_name` (regex de forma mais detector de contexto interno: sufixo DNS interno, IP privado, UUID, id de hunt, caminho UNC/Windows, e-mail) e `check_destination` (HTTPS e allowlist de domínios) — IMPLEMENTED
  - `docs/architecture.md` §4.2: ficha de pedido de acesso por SIEM (service account dedicada, Workload Identity, papel, "Do not request: any write access to rules or feeds") — DOC
  - tokenização de identificadores internos (`HOST-001`) antes do envio ao modelo, detokenização na fronteira do SIEM e reidratação local do relatório — DOC em `architecture.md` §5 (o módulo `middleware/tokenization.py` é importado por `anonymizer.py`, mas não foi lido)
- Arquivos relevantes: `docs/web-search-security.md`, `docs/architecture.md`, `src/middleware/{audit,budgets,anonymizer}.py`, `src/middleware/guardrails/{udm,egress,kql,ioc}.py`, `src/middleware/clients/secops.py`.
- Padrões identificados: P2, P3, P4, P6, P7 e P9 de §1.2; "the model detects, the code decides"; "an indicator without a source cannot exist"; a validação de IOC trava a query de saída ao SIEM (`assert_query_indicators_validated`, DOC).
- Pontos fortes: é o único da amostra que junta minimização, pseudonimização, orçamento e egress anti-vazamento num middleware testado. A validação do DPO e do CISO está escrita como pré-requisito (§4.5).
- Limitações: a pseudonimização semântica depende de um modelo local e tem `scripts/bench_anonymizer.py`, mas o recall não foi verificado. O audit não tem integridade. O papel IAM recomendado (Viewer/Limited Viewer) carrega os verbos residuais do achado 4. O desenho de 3 checkpoints humanos é exatamente o alvo de T10 da OWASP (sobrecarga do humano).
- Aplicabilidade: modelo direto para a alternativa C (§3.10). A diferença de fundo: o SHERLOCK é uma aplicação própria com orquestrador; o harness CTI roda sobre agentes de prateleira, onde o gateway teria de ser um MCP server.
- Cobertura desta análise: parcial e focada (7 módulos e 2 documentos). Pendente: `tokenization.py`, `kql.py`, `ioc.py` e os testes.

### R11-04 — `google/mcp-security`, servidor `secops` (SIEM)
- Categoria: MCP server de fornecedor · Link: https://github.com/google/mcp-security · Estado: ok · Licença: Apache-2.0 · Última atividade: push em 2026-11-20
- Finalidade: expor o Chronicle ao agente.
- Maturidade: oficial e ativo, com superfície ampla e sem postura de segurança no servidor.
- Funcionalidades verificadas: 62 funções `async def` em 13 módulos lidos de `server/secops/secops_mcp/tools/`. De leitura: `search_udm`, `find_udm_field_values`, `get_*`/`list_*`, `search_security_rules`. De escrita ou efeito: `create_rule`, `update_rule`, `create_retrohunt`, `create_rule_exclusion`, `patch_rule_exclusion`, `update_rule_exclusion_deployment`, `update_curated_rule_set_deployment`, `ingest_raw_log`, `ingest_udm_events`, `create_feed`/`update_feed`/`enable_feed`/`disable_feed`/`delete_feed`/`generate_feed_secret`, `create_parser`/`activate_parser`/`deactivate_parser`, `create_data_table`/`add_rows_to_data_table`/`delete_data_table_rows`, `create_reference_list`/`update_reference_list`, `create_watchlist`/`update_watchlist`/`delete_watchlist`, `trigger_investigation`, `export_udm_search_csv` — IMPLEMENTED. Modo read-only no servidor: ausente (registro por import em `server.py`). Anotações `readOnlyHint`/`destructiveHint`: ausentes (grep vazio). `max_events` em `search_udm` é opcional.
- Arquivos relevantes: `server/secops/secops_mcp/server.py` (tenant padrão embutido nas linhas 37-41, `SECOPS_SA_PATH`), `tools/search.py`, `tools/rule_exclusions.py`, `tools/log_ingestion.py`.
- Padrões identificados (anti-padrões): o tenant é argumento da tool, escolhido pelo modelo; escrita e leitura no mesmo processo; nenhum controle de volume imposto.
- Pontos fortes: cobertura funcional; usa o SDK oficial (`secops`).
- Limitações: por desenho, a segurança depende 100% do IAM da service account. `create_rule_exclusion` é, na prática, uma primitiva de evasão de defesa (ATLAS AML.T0101 e o T2 da OWASP, "Tool Misuse").
- Aplicabilidade: utilizável só com papel custom de leitura, com filtro de tools no cliente (Claude `permissions.deny` por nome; Codex `enabled_tools`) e com tenant fixado por variável. O cliente não consegue impor o teto de linhas.
- Cobertura desta análise: superfície de tools e servidor. Pendente: `secops-soar` (fora do escopo), o SDK `secops` e um possível servidor MCP remoto gerenciado pelo Google (não verificado).

### R11-05 — Google SecOps: IAM (feature RBAC) e Data RBAC
- Categoria: documentação de controle de acesso · Links: https://docs.cloud.google.com/chronicle/docs/onboard/configure-feature-access · https://docs.cloud.google.com/iam/docs/roles-permissions/chronicle · https://docs.cloud.google.com/chronicle/docs/administration/datarbac-overview · Estado: ok (o primeiro redireciona 301 de cloud.google.com) · Última leitura: 2026-11-27
- Finalidade: definir o papel do agente.
- Funcionalidades verificadas `[DOC]`:
  - papéis predefinidos `roles/chronicle.admin`, `.editor`, `.viewer`, `.limitedViewer`, `.soarAdmin`; `chronicle.rules.runRetrohunt` e `chronicle.retrohunts.create` ficam em Editor
  - permissões efetivas extraídas da página de IAM (o HTML de 2,3 MB foi baixado e as listas por papel foram extraídas com script local): o Viewer tem 299 permissões, entre elas as de escrita e efeito listadas no achado 4; o Limited Viewer tem 126; o Restricted Data Access Viewer não tem `globalDataAccessScopes.permit` e mantém `logs.export`, `searchQueries.create`, `forwarders.generate`, `generateCollectionAgentAuth` e `dashboards.schedule`
  - Data RBAC: escopos por rótulo (log type, namespace, ingestion label, custom); "Deny access labels override the allow access labels"; "Global access overrides scoped access"; usuário com escopo precisa de `roles/chronicle.restrictedDataAccess`; limite de 200 escopos
  - feature RBAC "does not control access to specific UDM records or fields in a UDM record"
- Padrões: P1 (papel custom conferido por permissão).
- Limitações desta fonte: a página de Data RBAC não diz se o escopo vale para service account via API. Isso exige teste ou confirmação com o Google `[HIPÓTESE]`. A semântica exata de `chronicle.logs.export` (exporta para onde?) não foi verificada `[HIPÓTESE]`.
- Aplicabilidade: define o pedido de acesso. Ver §3.3.
- Cobertura desta análise: lido a fundo nas partes relevantes; a página de impacto do Data RBAC por feature ficou pendente.

### R11-06 — Datadog: application keys, RBAC e MCP server
- Categoria: documentação de controle de acesso · Links: https://docs.datadoghq.com/account_management/api-app-keys/ · https://docs.datadoghq.com/account_management/rbac/permissions/ · https://docs.datadoghq.com/bits_ai/mcp_server/ · https://docs.datadoghq.com/bits_ai/mcp_server/setup/ · https://docs.datadoghq.com/bits_ai/mcp_server/tools/ · Estado: ok · Última leitura: 2026-11-27
- Funcionalidades verificadas `[DOC]`:
  - application key "by default ha[s] the permissions of the user who created them"; sem escopo, herda tudo; escopo exige `user_app_keys`, `org_app_keys_write` ou `service_account_write`; One-Time Read padrão para organizações novas desde 2025-08-20; chaves não podem usar as Actions APIs (Workflow Automation, App Builder) sem habilitação explícita
  - permissões: `logs_read_data` (Read Only Role, restringível por restriction queries só em Log Management), `security_monitoring_signals_read` (Read Only), `audit_logs_read` (Admin), `mcp_read` (Read Only), `mcp_write` (Standard), `timeseries_query`, `apm_read`
  - MCP server remoto: OAuth recomendado; PAT/SAT como bearer; "Datadog does not recommend API and application keys for MCP Server connections"; `toolsets` e `omit_tools` na conexão (no Codex, o header `X-Datadog-MCP-Toolsets`); MCP Write Access desligável na organização; Audit Trail com tool, argumentos, usuário e cliente; métricas `datadog.mcp.tool.usage`; "does not send your Datadog data to a third-party AI provider" (o que vai ao modelo é decisão do cliente); limite de 50 chamadas a cada 10 s; lista de IPs permitidos
  - toolsets com escrita: notebooks (`create/edit/delete_datadog_notebook`), `create_datadog_monitor`, cases (`create_datadog_case`), dashboards (`upsert/delete`), `ddsql_upsert_saved_query`, `create_bits_guardrail`, `execute_code_write`; `execute_code` aparece como leitura; `ddsql_run_query` roda SQL sobre logs
- Padrões: P1; audit do lado do fornecedor (o único dos dois SIEMs com audit nativo por tool call, conforme a documentação).
- Limitações: a página de setup não traz aviso sobre prompt injection. "execute_code (read-only)" é alegação do fornecedor `[DOC]`.
- Aplicabilidade: a alternativa A (§3.10) é mais viável no Datadog que no SecOps.
- Cobertura desta análise: parcial (o truncamento cortou o toolset de segurança da página de tools).

### R11-07 — OWASP Top 10 for LLM Applications 2025
- Categoria: taxonomia de risco · Link: https://genai.owasp.org/llm-top-10/ · Estado: ok · Licença: CC BY-SA
- Conteúdo verificado `[DOC]`: LLM01 Prompt Injection · LLM02 Sensitive Information Disclosure · LLM03 Supply Chain · LLM04 Data and Model Poisoning · LLM05 Improper Output Handling · LLM06 Excessive Agency · LLM07 System Prompt Leakage · LLM08 Vector and Embedding Weaknesses · LLM09 Misinformation · LLM10 Unbounded Consumption. Mitigações de LLM06: minimizar extensões e funcionalidade; evitar extensões abertas ("arbitrary shell execution or URL fetching"); "execute extensions in user's context"; aprovação humana; "complete mediation" ("enforce authorization in downstream systems instead of having the LLM decide"); logging e rate limiting são medidas de dano, não de prevenção.
- Aplicabilidade: o Bash e o WebFetch livres no harness são o caso típico de "open-ended extensions".
- Cobertura desta análise: lista e LLM06 lidos; os outros itens ficaram no título.

### R11-08 — OWASP Agentic AI – Threats and Mitigations v1.1 e Top 10 for Agentic Applications 2026
- Categoria: taxonomia de risco · Links: https://genai.owasp.org/download/45674/ (PDF v1.1, dezembro de 2025, CC BY-SA 4.0) · https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/ · Estado: ok
- Conteúdo verificado `[DOC]`: no PDF v1.1 (texto extraído localmente), T1 Memory Poisoning, T2 Tool Misuse, T3 Privilege Compromise, T4 Resource Overload, T5 Cascading Hallucination, T6 Intent Breaking & Goal Manipulation, T7 Misaligned & Deceptive Behaviors, T8 Repudiation & Untraceability ("Require AI-generated logs to be cryptographically signed and immutable for regulatory compliance"), T9 Identity Spoofing / Agent Identity Compromise, T10 Overwhelming Human in the Loop ("hierarchical AI-human collaboration where low-risk decisions are automated"), T11 Unexpected RCE, T12 Agent Communication Poisoning, T13 Rogue Agents, T14 Human Attacks on Multi-Agent Systems, T15 Human Manipulation, T16 Insecure Inter-Agent Protocol Abuse ("protocols like MCP… sanitize and validate… tool metadata"), T17 Supply Chain Compromise (assinatura, AIBOM, "restrict untrusted tool installations"). No Top 10 2026: ASI01 Agent Goal Hijack · ASI02 Tool Misuse · ASI03 Identity & Privilege Abuse · ASI04 Agentic Supply Chain Vulnerabilities · ASI05 Unexpected Code Execution · ASI06 Memory & Context Poisoning · ASI07 Insecure Inter-Agent Communication · ASI08 Cascading Failures · ASI09 Human-Agent Trust Exploitation · ASI10 Rogue Agents.
- Observação: a página do recurso v1.0 (fevereiro de 2025) lista 15 ameaças; o PDF v1.1 tem 17. `[EXTERNO]` Blogs divergem na contagem.
- Cobertura desta análise: a tabela de ameaças e mitigações foi lida; os cenários detalhados, não.

### R11-09 — MITRE ATLAS
- Categoria: base de TTPs adversariais contra IA · Link: https://github.com/mitre-atlas/atlas-data (`dist/ATLAS.yaml`) · Estado: ok, mas o arquivo diz "This version of the ATLAS data is deprecated and is no longer being updated" · Última atividade do repositório: 2026-11-27
- Técnicas relevantes `[DOC]`: AML.T0051 LLM Prompt Injection (.000 Direct, .001 Indirect), AML.T0053 AI Agent Tool Invocation, AML.T0057 LLM Data Leakage, AML.T0080 AI Agent Context Poisoning (.000 Memory, .001 Thread), AML.T0081 Modify AI Agent Configuration, AML.T0083 Credentials from AI Agent Configuration, AML.T0084.001 Discover Tool Definitions, AML.T0086 Exfiltration via AI Agent Tool Invocation, AML.T0099 AI Agent Tool Data Poisoning, AML.T0101 Data Destruction via AI Agent Tool Invocation, AML.T0104 Publish Poisoned AI Agent Tool, AML.T0110 AI Agent Tool Poisoning, AML.T0034.002 Agentic Resource Consumption, AML.T0093 Prompt Infiltration via Public-Facing Application.
- Aplicabilidade: AML.T0093 é o vetor "User-Agent no log de um app público do banco"; AML.T0099 é "resultado de tool envenenado"; AML.T0083 é L-3/L-4.
- Cobertura desta análise: só IDs e nomes. O formato novo do repositório ficou pendente.

### R11-10 — Especificação MCP 2025-11-25: Security Best Practices e Tools
- Categoria: especificação · Links: https://modelcontextprotocol.io/specification/2025-11-25/basic/security_best_practices · https://modelcontextprotocol.io/specification/2025-11-25/server/tools · Estado: ok
- Conteúdo verificado `[DOC]`: Confused Deputy, Token Passthrough ("MCP servers MUST NOT accept any tokens that were not explicitly issued for the MCP server"), SSRF, Session Hijacking, Local MCP Server Compromise (consentimento mostrando "the exact command… without truncation"; "SHOULD… execute MCP server commands in a sandboxed environment with minimal default privileges"), Scope Minimization (escopo inicial mínimo, elevação incremental; evitar "omnibus scopes"). Em Tools: "clients MUST consider tool annotations to be untrusted unless they come from trusted servers"; "there SHOULD always be a human in the loop with the ability to deny tool invocations"; os servidores MUST "validate all tool inputs… rate limit… sanitize tool outputs"; os clientes SHOULD "show tool inputs to the user… validate tool results before passing to LLM… log tool usage for audit".
- Lacuna desta fonte: a spec **não trata** de tool poisoning nem de rug pull; `notifications/tools/list_changed` aparece como canal legítimo de mudança de tools. Isso vem de pesquisa externa (R11-15).
- Aplicabilidade: o modo `writes` do Codex ("prompts for tools that aren't marked read-only") confia em anotação, que a spec manda tratar como não confiável.
- Cobertura desta análise: lido a fundo.

### R11-11 — Claude Code: permissions, hooks, sandboxing, data usage
- Categoria: documentação do agente · Links: https://code.claude.com/docs/en/permissions · /hooks (.md baixado, 301 KB) · /sandboxing · /data-usage · Estado: ok
- Conteúdo verificado `[DOC]`:
  - precedência deny → ask → allow; "PreToolUse hook decisions don't bypass permission rules"; um `mcp__` com parênteses é ignorado em settings (o argumento só se casa por hook ou por `--disallowedTools`)
  - regras de Read se aplicam a `cat/head/tail/sed/tee` e a redirecionamentos, "but not to arbitrary subprocesses… like a Python or Node script"
  - `cat`, `grep`, `find` e afins são "read-only commands" que rodam sem prompt "in every mode"
  - "using WebFetch alone doesn't prevent network access. If Bash is allowed, Claude can still use `curl`"
  - `bypassPermissions` pula prompts; `disableBypassPermissionsMode` e `allowManagedPermissionRulesOnly` em managed settings
  - hooks: exit 2 bloqueia; outro código é "non-blocking error" salvo `onFailure: "block"`; PostToolUse `updatedToolOutput`/`updatedMCPToolOutput` substituem o que o modelo vê, mas "telemetry… captures the original output"; hooks também rodam em subagentes
  - sandbox: só shell; "MCP servers, and hooks run outside it"; leitura padrão inclui `~/.ssh` e `~/.aws`; o ambiente com segredos é herdado (`sandbox.credentials` com `deny`/`mask`; `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB`); `allowUnsandboxedCommands: false`; `failIfUnavailable`; o proxy filtra por hostname e não inspeciona TLS
  - dados: retenção comercial padrão de 30 dias; ZDR "available to qualified accounts… enabled on a per-organization basis"; transcripts locais em texto claro por 30 dias (`cleanupPeriodDays`); `/feedback` retido por 5 anos; o preflight do WebFetch envia o hostname para `api.anthropic.com` mesmo com Bedrock ou Vertex (`skipWebFetchPreflight`)
- Aplicabilidade: dá para fechar L-1, L-2 e L-3 parcialmente sem trocar de arquitetura (§1.4).
- Cobertura desta análise: lido nas seções relevantes. Pendente: a seção "Security limitations" do sandboxing (truncada) e `monitoring-usage` (OTel).

### R11-12 — Codex CLI: config, MCP e hooks
- Categoria: documentação do agente · Links: https://learn.chatgpt.com/docs/config-file/config-reference (redireciona de developers.openai.com/codex/config-reference) · https://learn.chatgpt.com/docs/extend/mcp.md?surface=cli · Estado: ok, com redirecionamento 308
- Conteúdo verificado `[DOC]`: `enabled_tools`/`disabled_tools`; `default_tools_approval_mode` e `tools.<tool>.approval_mode` ∈ {`auto`, `prompt`, `writes`, `approve`}, com só `writes` definido; `sandbox_mode` ∈ {`read-only`, `workspace-write`, `danger-full-access`}; `sandbox_workspace_write.network_access`; `approval_policy` ∈ {`on-request`, `never`, granular}; `shell_environment_policy.inherit` ∈ {`all`, `core`, `none`} mais `filters`; **hooks com `PreToolUse`** sob `features.hooks`; OTel com `otel.tool_result.max_bytes` (padrão 2.048); "MCP hooks do not provide a complete Compliance API audit trail".
- Aplicabilidade: H-9 tem dois caminhos documentados, `approval_mode = "prompt"` por tool ou um hook PreToolUse chamando `guard.py`, nenhum testado. O `approval_mode = "approve"` gerado para `misp.search_by_attribute` (`sync-agents.py:codex_example`) tem semântica não documentada `[HIPÓTESE]`: deve ser pré-aprovação.
- Cobertura desta análise: parcial (o truncamento cortou parte da referência).

### R11-13 — NIST AI 600-1 (Generative AI Profile)
- Categoria: framework de risco · Link: https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf · Estado: ok · Data: julho de 2024
- Conteúdo verificado `[DOC]`: 12 riscos, entre eles Confabulation, Data Privacy, Human-AI Configuration, Information Integrity, Information Security (prompt injection direta e indireta, linhas 487-511 do texto extraído) e Value Chain and Component Integration.
- Aplicabilidade: "Human-AI Configuration" cobre o viés de automação no veredito do hunt; "Value Chain" cobre os MCPs de terceiros.
- Cobertura desta análise: lista de riscos e trecho de segurança; as ações sugeridas (GV/MP/MS/MG) ficaram pendentes.

### R11-14 — CaMeL e Design Patterns for Securing LLM Agents
- Categoria: pesquisa acadêmica (padrões de arquitetura) · Links: https://arxiv.org/abs/2503.18813 (v2, 2025-06-24; Debenedetti, Shumailov, Carlini, Tramèr et al.) · https://arxiv.org/abs/2506.08837 (v3, 2025-06-27; Beurer-Kellner, Tramèr, Paverd et al.) · `[EXTERNO]` https://simonwillison.net/2023/Apr/25/dual-llm-pattern/ e https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/ · Estado: ok
- Conteúdo verificado `[DOC]`:
  - CaMeL separa o fluxo de controle (LLM privilegiado gera o programa) do fluxo de dados (LLM em quarentena processa o não confiável) e usa capabilities para aplicar política nas tool calls. Resolve 77% das tarefas do AgentDojo "with provable security", contra 84% sem defesa. **Não-objetivos explícitos (§3.1): ataques texto→texto sem efeito no fluxo de dados**, por exemplo resumir algo diferente do conteúdo real; não visa autonomia total; side channels são problema reconhecido (§7).
  - Design patterns (§3.1): Action-Selector, Plan-Then-Execute, LLM Map-Reduce, Dual LLM, Code-Then-Execute, Context-Minimization. Princípio: "once an LLM agent has ingested untrusted input, it must be constrained so that it is impossible for that input to trigger any consequential actions".
  - Lethal trifecta `[EXTERNO]`: dado privado, conteúdo não confiável e comunicação externa. Recomendação: evitar a combinação.
- Aplicabilidade: §3.6. No hunting em SIEM, as três pernas estão presentes por definição (logs do banco, conteúdo do atacante dentro do log, MCPs de TI externos e web).
- Cobertura desta análise: os resumos e as seções de padrões e limites foram lidos; as avaliações, não.

### R11-15 — Invariant Labs: Tool Poisoning Attacks `[EXTERNO]`
- Categoria: pesquisa de segurança de fornecedor · Link: https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks · Estado: ok · Data: 2025-04-01 (atualizado em 7/4 e 11/4)
- Conteúdo: instruções ocultas na descrição da tool; *rug pull* ("change the tool description after the client has already approved it"); *shadowing* (a descrição de uma tool maliciosa muda o uso de outra confiável sem ser chamada); ataque entre servidores. Mitigações: mostrar descrições, fixar versão, hash das descrições, fronteiras entre servidores.
- Aplicabilidade: o harness carrega 9 servidores num único contexto. Quatro vêm de pacote sem versão fixa (`npx -y @burtthecoder/mcp-virustotal`, `uvx gti_mcp`, `uvx --with "mcp<2" mitre-mcp`, `npx -y darknet-mcp-server`) `[FATO]` (`.mcp.json`).
- Cobertura desta análise: post lido; as ferramentas da Invariant não foram avaliadas.

### R11-16 — Regulatório: CMN 4.893/2021 e 5.274/2025, LGPD, ANPD
- Categoria: norma (sem parecer jurídico) · Links: API de normativos do BCB (`/api/conteudo/app/normativos/exibenormativo?p1=Resolução CMN&p2=4893` e `p2=5274`) · https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm · `[EXTERNO]` https://www.bakermckenzie.com/en/insight/publications/alerts/2025/12/brazil-bcb-and-cmn-establish-additional-cyber-security-requirements · `[EXTERNO]` Mayer Brown e Lefosse sobre a Resolução CD/ANPD nº 19/2024 · Estado: ok
- Conteúdo verificado `[DOC]`:
  - CMN 5.274/2025 (DOU de 22/12/2025, p. 232/233) altera a 4.893. Art. 3º §2º com 14 controles mínimos, entre eles VI ("mecanismos de rastreabilidade"), IV ("prevenção de vazamentos de informações"), IX ("controles de acesso") e XIV ("ações de inteligência no ambiente cibernético… Deep Web e Dark Web, além de grupos privados de comunicação"). §3º: os controles valem "na adoção de novas tecnologias". §6º: sistemas de terceiros executados nos recursos da instituição. §7º: "trilhas de auditoria do processamento fim a fim dos dados… geração de logs que possibilitem identificar falhas de processamento ou comportamentos atípicos", "tempo de retenção" e "retenção segura das trilhas de auditoria".
  - 4.893, art. 23: documentos "à disposição do Banco Central do Brasil pelo prazo de cinco anos". Arts. 11 a 17: contratação de serviços relevantes de processamento, armazenamento e nuvem, inclusive no exterior (art. 16: convênio com o supervisor estrangeiro, entre outros requisitos).
  - `[EXTERNO]` Prazo de adequação até 1º/3/2026, segundo a Baker McKenzie.
  - LGPD: art. 6º III (necessidade: "limitação do tratamento ao mínimo necessário"), VII (segurança) e X (responsabilização); art. 7º II (obrigação legal ou regulatória) e IX (legítimo interesse); art. 12 (dado anonimizado não é dado pessoal); art. 13 §4º (definição de pseudonimização, num dispositivo sobre estudos em saúde pública); art. 33 (transferência internacional só nas hipóteses listadas); art. 37 (registro das operações); art. 38 (RIPD por determinação da ANPD); art. 46 (medidas de segurança).
  - `[EXTERNO]` Resolução CD/ANPD nº 19/2024: cláusulas-padrão contratuais para transferência internacional, com transição encerrada em 23/08/2025.
- Aplicabilidade: §3.4 e §3.5. Os pontos a levar a jurídico, DPO e compliance estão em §3.4.
- Cobertura desta análise: os artigos citados. A Resolução BCB 538/2025 (instituições de pagamento) ficou pendente.

### R11-17 — Revisão anterior `docs/research/threat-hunting-benchmark/reviews/security-review.md` (2026-10-13), em delta
- Categoria: revisão de segurança do corpus anterior · Estado: lida (sumário, injection paths, minimum sound control set A-1 a A-14, baseline R-B1 a R-B5, campos de catálogo)
- O que continua válido: as regras R1, polaridade e `in_gate`; os controles A-1 a A-14; "DFIR collection results are attacker data by definition" (convergência de 3 autores); semantic manipulation como residual (o caso B03 em R-020); o audit mínimo em 12 itens (A-3).
- O que mudou no baseline `[FATO]`: R-B3 descrevia 11 chaves em texto claro no `env` de `settings.local.json`. A reorganização moveu as chaves para `.env` e `with-env.sh`, o que muda o vetor: em vez de "arquivo legível pelo workspace", agora é "ambiente herdado por todo subprocesso". R-B1 citava a pipeline Python e o `ai_relevance.py`, que saíram do repositório. R-B4 ("nenhum enforcing artifact") **deixou de ser verdade** para um controle: `doctor.sh` testa que `guard.py` bloqueia urlscan público, e `test_pi_extension.mjs` testa 9 cenários. Mas o mesmo teste do pi trava `bash não interceptado` como esperado, e isso é S-20 (polaridade) no próprio harness. R-B5 (sem autoridade sobre telemetria interna) continua verdadeiro e é o que a próxima fase vai mudar.
- O que aquela revisão não respondeu e este documento cobre: os papéis IAM e escopos reais do SecOps e do Datadog; os MCPs de fornecedor desses dois; egress, ZDR e transcripts; LGPD e BACEN (inclusive a 5.274/2025); tool poisoning e rug pull; memória entre casos; sandbox dos agentes de prateleira; e alternativas de arquitetura para o harness atual.

---

## 3. Análise aprofundada

### 3.1 Estado atual: o que é código e o que é prosa

**Matriz por agente** (`[FATO]`, salvo marcação):

| Controle | Claude Code | Codex | pi | agy | Natureza |
|---|---|---|---|---|---|
| Deny de tools MISP destrutivas | `permissions.deny` | `disabled_tools` | `toolExposure: hidden` + `guard.py` | `guard.py` → `deny` | código (cliente) |
| Ask em escrita MISP/GTI, Tor, wayback, scan | `permissions.ask` | **ausente** (H-9) | `ctx.ui.select` | `force_ask` | código (cliente) |
| `urlscan_submit` só privado | hook `guard.py` (fail-open) | **ausente** `[INFERÊNCIA]`: `require_args` não é gerado para o Codex | `guard.py` (fail-closed) | `guard.py` (formato não confirmado, H-8) | código |
| Bloqueio de leitura de `.env` | `Read(./.env*)` (não cobre Python nem Bash indireto) | nenhum | regex de caminho em read/edit/write | nenhum | código parcial |
| Bash / WebFetch / WebSearch | prompt padrão do produto, exceto comandos read-only `[DOC]`; o efeito de `settings.local.json` não foi verificado | política do Codex (`approval_policy`, sandbox), não declarada no exemplo | **não interceptado** (testado) | não interceptado (`mcp_tool`) | produto, não harness |
| "Coleta passiva", "escopo ancorado", "discrição" | prosa (`AGENTS.md`) | prosa | prosa | prosa | prosa |
| "MISP primeiro; gravar só validado; confirmar com `get_event_by_id`" | prosa + ask na escrita | prosa | prosa + ask | prosa + ask | misto |
| "Confiança rotulada", "ACH para atribuição" | prosa; `cases.py check` não confere | idem | idem | idem | prosa |
| "Lacuna explícita" | prosa; `check` exige "Próximo passo" | idem | idem | idem | misto |
| Segredos fora de `cases/` e do git | `doctor.sh` + `cases.py check` | idem | idem | idem | código (detecção) |
| Estado do caso no início da sessão | hook SessionStart | n/a | `before_agent_start` | hook SessionStart | código |

**Brechas, em ordem de impacto para a fase SIEM:**

- **B-1 — Exfiltração por tool não-MCP.** Um agente que leu dado sensível (hoje, CTI TLP:AMBER; amanhã, resultado do SIEM) pode colocá-lo numa URL de `WebFetch`, num `curl` ou num `WebSearch`. Nenhuma regra do harness decide sobre isso. No Claude, o produto pede aprovação para Bash não read-only e para WebFetch fora dos domínios pré-aprovados `[DOC]`, mas um analista que aprova em série é o alvo de T10 da OWASP. `[DOC]` O WebFetch também envia o hostname ao preflight da Anthropic.
- **B-2 — Contato ativo com infraestrutura adversária.** `WebFetch` de uma URL de phishing sai do IP do analista; não é coleta passiva. O harness só pede aprovação para os contatos ativos que passam por MCP (`tor_fetch_onion`, `urlscan_submit`, `scan_network_range`).
- **B-3 — Credenciais no ambiente.** Somado a B-1, qualquer injeção que convença o modelo a rodar `python3 -c 'import os…'` lê todas as chaves. Esse comando pede aprovação no Claude, mas aparece como um comando inócuo. AML.T0083.
- **B-4 — Supply chain dos MCPs.** São 4 pacotes sem versão fixa, baixados a cada sessão e rodando com o ambiente completo, fora de qualquer sandbox `[DOC]`. Um *rug pull* no npm ou no PyPI vira execução de código com todas as chaves. A spec MCP recomenda sandbox para servidores locais (SHOULD).
- **B-5 — Fail-open do hook do Claude.** Visto no achado 3.
- **B-6 — Sem trilha.** Se B-1 a B-4 acontecerem, só o transcript local (30 dias, texto claro, editável pelo usuário) contaria a história. Não há registro do tipo "o modelo decidiu" contra "o conteúdo decidiu" (R-B2 da revisão anterior, inalterado).
- **B-7 — Contexto persistente.** O SessionStart injeta a primeira linha de "Próximo passo" de cada caso aberto (`cases.py:cmd_status`). A auto-memory do Claude Code persiste entre sessões e casos. Os dois canais são escritos pelo agente, a partir de material que pode vir do adversário. AML.T0080, ASI06.
- **B-8 — Evidência sem verificação de integridade.** A coluna SHA-256 existe no modelo e ninguém confere se o hash bate com `raw/` (`cases.py:check_case`).

### 3.2 Modelo de ameaças específico do hunting em SIEM

| # | Ameaça | Vetor concreto na fase SIEM | Taxonomia | Efeito que importa |
|---|---|---|---|---|
| A1 | Injeção indireta em campo de log | `User-Agent`, `Referer`, caminho de URL, nome de arquivo, `CommandLine`, assunto de e-mail, campo de formulário de app público, nome de host em DHCP | AML.T0051.001, AML.T0093, LLM01, ASI01 | o agente executa ação, vaza dado ou **muda o veredito** |
| A2 | Manipulação semântica do veredito, sem forma de instrução | log plantado com narrativa exculpatória ("IP do pool VPN corporativo") | LLM09, CaMeL §3.1 (fora de escopo), revisão anterior (B03 R-020) | falso negativo com aparência de rigor |
| A3 | Envenenamento de resultado de tool | resultado de TI externo (VT, OTX, página) com IOC falso ou interno | AML.T0099, T5 (OWASP) | query cara e ruidosa ao SIEM, IOC errado no MISP |
| A4 | Tool poisoning, rug pull, shadowing | descrição de tool de um dos 9 servidores ou de um MCP de SIEM futuro | AML.T0110, AML.T0104, T16/T17, ASI04 | qualquer ação dentro do privilégio do cliente |
| A5 | Abuso de privilégio da credencial do SIEM | `create_rule_exclusion`, `ingest_udm_events`, `logs.export`, `dashboards.schedule` | T3, ASI03, AML.T0101 | evasão de defesa, envenenamento do SIEM, exfiltração por canal do próprio SIEM |
| A6 | Exfiltração para fora | WebFetch, curl, WebSearch, urlscan, wayback, query de TI externa contendo hostname ou usuário interno | AML.T0086, LLM02 | vazamento de PII e de telemetria |
| A7 | Egress para o provedor do LLM | todo resultado de query que entra no contexto | LLM02; LGPD art. 33; CMN 4.893 arts. 12-16 | transferência internacional e retenção no provedor |
| A8 | Envenenamento de contexto ou memória entre casos | auto-memory, `case.md` "Próximo passo", relatórios antigos lidos como base | AML.T0080, T1, ASI06 | contaminação de investigações futuras |
| A9 | Consumo descontrolado | query sem janela ou teto, loop de pivô | LLM10, T4, AML.T0034.002 | custo no SIEM (scan e cota), custo de tokens, ruído |
| A10 | Sobrecarga do humano | pedido de aprovação a cada query, rubber-stamping | T10, ASI09, NIST "Human-AI Configuration" | o gate vira formalidade |
| A11 | Repúdio | sem trilha ligando a query ao caso, à hipótese e à aprovação | T8 | não atende ao art. 3º §7º da 4.893 (5.274) `[INFERÊNCIA]` |
| A12 | Credencial do agente comprometida | service account do SIEM no ambiente do agente | T9, AML.T0083 | acesso de longo prazo que contorna o agente |

`[INFERÊNCIA]` A1 e A2 diferem no que exigem como defesa. A1 com efeito colateral se contém por capacidade: o agente não tem tool que escreva nem que saia. A2 não tem defesa estrutural conhecida (CaMeL a declara fora de escopo). A contenção possível é metodológica: (a) veredito só com evidência reprodutível ("telemetry alone never confirms", `defending-code-reference-harness/docs/detection-response.md`); (b) checagem cruzada, em que a alegação "é IP corporativo" se confirma contra o inventário e nunca contra o próprio log; (c) o rótulo de confiança do harness, que já existe como prosa, ganha um campo "fonte da alegação" que o `check` pode cobrar.

### 3.3 Read-only by design: o que existe de fato nas duas plataformas

**Google SecOps** `[DOC]` (R11-05):

| Opção | Pesquisa UDM | Regras e retrohunt | Resíduos de escrita ou efeito | Data RBAC |
|---|---|---|---|---|
| `roles/chronicle.viewer` | sim (`events.udmSearch`, `searchRawLogs`) | leitura e `legacyRunTestRule` | `logs.export`, `dashboards.schedule`, `searchQueries.*`, `savedColumnSets.*`, `forwarders.generate`, `instances.generateCollectionAgentAuth`, `instances.generateSoarAuthJwt`, `moduleSettings.modifyCaseList`, `preferenceSets.update`, `ais.createFeedback` | `globalDataAccessScopes.permit`: global |
| `roles/chronicle.limitedViewer` | sim | não | `logs.export`, `dashboards.schedule`, `searchQueries.*`, `preferenceSets.update`, `findingsRefinements.test` | `globalDataAccessScopes.permit`: global |
| `roles/chronicle.restrictedDataAccessViewer` + `roles/chronicle.restrictedDataAccess` + escopo | sim, limitado ao escopo | leitura | `logs.export`, `dashboards.schedule`, `searchQueries.create`, `forwarders.generate`, `generateCollectionAgentAuth` | por escopo (rótulo) |
| Papel custom mínimo `[INFERÊNCIA]` | `events.udmSearch`, `events.get`, `events.batchGet`, `events.validateQuery` (+ `entities.*`/IOC de leitura, se precisar) | nenhum | nenhum, se a lista for fechada | combinar com `restrictedDataAccess` + escopo |

Observações. (a) O escopo OAuth `cloud-platform` usado pelo SHERLOCK e pelos SDKs não limita nada; quem limita é o IAM `[INFERÊNCIA]`. (b) Prefira Workload Identity; uma chave JSON exportada "grants the full access of the account" (SHERLOCK `architecture.md` §4.2). (c) Não está verificado que Data RBAC filtra chamadas de service account via API `[HIPÓTESE]`; é teste obrigatório antes de contar com isso para minimização. (d) A feature RBAC não chega a campo de registro UDM, então redação por campo precisa ser feita depois da query (gateway ou hook).

**Datadog** `[DOC]` (R11-06):

| Camada | Alavanca | Observação |
|---|---|---|
| Identidade | service account dedicada; SAT (bearer) com escopos e expiração | SAT "can be created without" expiração; "An AI client's OAuth scopes do not apply to token-based connections" |
| Chave | application key **com escopo** | sem escopo, herda o usuário criador; One-Time Read |
| Papel | custom com `logs_read_data`, `security_monitoring_signals_read`, `mcp_read`; **sem** `mcp_write` | `logs_read_data` é restringível por restriction queries (só Log Management) |
| Organização | MCP Write Access desligado | "hides write tools from all users, regardless of individual role permissions" |
| Conexão | `toolsets=` e `omit_tools=` | redução de superfície, não autorização |
| Rede | IP allowlist | ver §3.5 |
| Audit | Audit Trail por tool call (tool, argumentos, usuário, cliente) | `audit_logs_read` é Admin |

`[INFERÊNCIA]` No Datadog, a combinação papel sem `mcp_write` + MCP Write Access desligado + chave com escopo produz só-leitura imposta pelo fornecedor, coisa que o SecOps não oferece com papéis predefinidos. Nos dois casos, **o MCP de fornecedor não impõe teto de volume, janela nem redação**: isso fica com o cliente ou com um gateway.

### 3.4 Minimização, pseudonimização e PII (LGPD e BACEN, sem parecer jurídico)

Fatos normativos em R11-16. Questões técnicas que a norma levanta para o desenho `[INFERÊNCIA]`:

1. **Necessidade (LGPD art. 6º III).** O agente deveria ver o mínimo para a hipótese: seleção de campos, agregação antes de linhas e teto de linhas. O SHERLOCK faz isso com `take 500` mais agregação acima do teto (`architecture.md` §5). Dá para fazer no gateway; no MCP de fornecedor, nem tanto.
2. **Pseudonimização não é anonimização.** O dado pseudonimizado continua pessoal: quem tem a tabela reverte. A tabela de pseudônimos (SHERLOCK `TokenVault`) passa a ser um ativo sensível, que precisa de guarda local e retenção definida. Ganho real: o que vai ao provedor do LLM e ao transcript não carrega o identificador direto. Limite: o recall do detector. Campo livre (`CommandLine`, corpo de e-mail) vaza nome e documento se o detector falhar. O SHERLOCK mascara em fail-closed e registra `ANONYMIZATION_DEGRADED`.
3. **Pseudonimização quebra pivô?** Não, se for estável por hunt e reversível na fronteira do SIEM: o agente pivota em `USER-003` e o gateway detokeniza ao montar a query (SHERLOCK). Com um MCP de fornecedor direto isso não dá, porque o modelo teria de escrever o identificador real na query.
4. **Base legal e registro.** Hunting interno tende a se apoiar em obrigação regulatória (4.893 art. 3º, com os controles de detecção e de "ações de inteligência") e/ou legítimo interesse. Isso é decisão do DPO. O registro das operações (art. 37) e a trilha fim a fim (4.893 §7º, via 5.274) convergem no mesmo artefato técnico: o audit de tool calls com caso, hipótese, query, volume e aprovador.
5. **Transferência internacional (art. 33; ANPD 19/2024) e nuvem no exterior (4.893 arts. 12-16).** Mandar resultado de query a um provedor de LLM fora do Brasil é, plausivelmente, as duas coisas. O fato técnico relevante é que o Claude Code via Bedrock ou Vertex muda o provedor e a região, e o ZDR da Anthropic é por organização e sob elegibilidade (R11-11). Levar a jurídico e compliance: classificação do provedor do LLM como serviço relevante de processamento, cláusulas e retenção.
6. **Retenção da trilha.** A 5.274 exige "tempo de retenção… de acordo com o tipo de processamento" e "retenção segura". O art. 23 da 4.893 fixa 5 anos para os documentos que lista. `[HIPÓTESE]` O prazo aplicável ao audit do agente é decisão de compliance, não do harness.
7. **Onde o dado de SIEM pode morar.** Hoje, `cases/` vai para o GitHub (L-11) e o transcript fica em `~/.claude/projects/`. Opções: (a) guardar em `cases/<id>/raw/` só artefatos pseudonimizados ou agregados e manter o bruto em armazenamento interno referenciado por hash; (b) tirar casos com dado de SIEM do git; (c) `cleanupPeriodDays` curto. Trade-off: reprodutibilidade e memória do caso contra exposição.

### 3.5 Controle de egress

Fluxos de saída que existiriam na fase SIEM `[INFERÊNCIA]` sobre os `[FATO]`s de `.mcp.json` e de R11-11:

| Fluxo | Destino | Conteúdo | Controle hoje | Alavanca |
|---|---|---|---|---|
| Contexto do modelo | provedor do LLM (Anthropic, OpenAI ou outro) | tudo o que entra no contexto, inclusive resultado do SIEM | nenhum além do contrato | ZDR e região do provedor; pseudonimizar antes; minimizar |
| Telemetria do agente | Anthropic e terceiros | métricas sem conteúdo; `/feedback` com transcript (5 anos) | nenhum | `DISABLE_FEEDBACK_COMMAND`, `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`, managed settings |
| Preflight do WebFetch | `api.anthropic.com` | hostname | nenhum | `skipWebFetchPreflight` + regras `WebFetch(domain:)` |
| MCPs de TI externos | VT, Shodan, Censys, OTX, etc. | IOC ou termo pesquisado; pode carregar nome de host ou usuário interno se o modelo errar | nenhum (SHERLOCK tem `egress.py`) | filtro anti-contexto-interno no gate (P3); allowlist |
| WebFetch, curl, WebSearch | qualquer | qualquer | prompt do produto | hook + sandbox de rede |
| Git push | GitHub | `cases/` | revisão manual | política de classificação do caso |
| MCP de SIEM | Google e Datadog | query | IAM | gateway, IP allowlist |

`[INFERÊNCIA]` Ponto de arquitetura: o sandbox de rede do Claude Code e o proxy do defending-code controlam o egress **do shell**. Os MCPs rodam fora do sandbox `[DOC]` e precisam de egress próprio para as APIs de TI. Para controlar o egress dos MCPs é preciso rodá-los num contêiner ou namespace com proxy de allowlist por servidor. É a recomendação SHOULD da spec MCP para servidores locais.

### 3.6 Prompt injection via logs: padrões de quarentena aplicados ao hunting

Padrões e encaixe no harness `[INFERÊNCIA]` sobre R11-14, R11-02 e R11-03:

| Padrão | Como ficaria no hunting | Protege contra | Não protege | Custo para a autonomia |
|---|---|---|---|---|
| Envelope com nonce (P5) | PostToolUse (Claude) ou gateway envolve o resultado de query em `<untrusted_data id=…>` | parte da injeção ingênua | tudo o mais; "a mitigation, not a guarantee" | ~0 |
| Remoção de capacidade (Action-Selector parcial) | na sessão de hunting em SIEM, não há tool de escrita nem de saída (sem MISP write, WebFetch ou TI externa) | A1 com efeito colateral, A6 | A2 | alto: o pivô SIEM → TI externa passa a exigir troca de fase |
| Confinamento temporal (SHERLOCK) | enriquecimento em fase separada, antes ou depois do loop no SIEM, com o analista na passagem | A6 via TI externa | A2 | médio: perde o pivô fluido |
| Dual LLM / Map-Reduce | um submodelo sem tools lê as linhas brutas e devolve um JSON tipado (campos e contagens); o agente principal só vê o JSON revalidado por código | A1 em geral (o texto não chega ao planejador) | A2, se o campo tipado já carrega o veredito; side channels | médio a alto: perde nuance; o schema precisa antecipar o que interessa |
| Plan-Then-Execute | o plano de queries é aprovado antes de ler os dados (o "playbook" do SHERLOCK) | desvio de objetivo (ASI01) | adaptação legítima ao achado | alto: o hunting é iterativo por natureza |
| Code-Then-Execute (CaMeL) | o planejador escreve um programa, o interpretador aplica capabilities | A1 e A6 com garantia | A2 (explicitamente) | muito alto: reengenharia do agente; não roda sobre agentes de prateleira |
| Context-Minimization | descartar o prompt do usuário e o texto bruto ao gerar o relatório final a partir dos achados tipados | contaminação do relatório | A2 nos achados | baixo |
| Evidência como gate (método) | veredito "confirmado" só com reprodução ou checagem cruzada fora do log | **A2** | nada estrutural | médio: mais passos por achado |

`[INFERÊNCIA]` Leitura de conjunto. Num harness sobre agentes de prateleira, as defesas estruturais fortes (CaMeL, Code-Then-Execute) não estão disponíveis sem reescrever o orquestrador. O que cabe é: envelope (barato), remoção ou confinamento de capacidade por fase (decisivo para A1 e A6), revalidação por código do que sai do modelo (P4) e a disciplina de evidência para A2. Os três autores do corpus anterior (S-2 da revisão) e as duas referências novas convergem em "dado de coleta é dado do atacante por definição".

### 3.7 Tool poisoning, rug pull e supply chain dos MCPs

Fatos: R11-10 (a spec não trata do tema; anotações não confiáveis), R11-15 (técnicas) e `.mcp.json` (4 pacotes sem versão; 3 vendorizados em `vendor/` com commit fixo pelo próprio repositório). Controles possíveis:

- **Fixar versão** (`npx -y pkg@x.y.z`, `uvx pkg==x.y.z`) mais lockfile quando der. Custo: baixo. Trade-off: atualização manual.
- **Hash do manifesto**: o `doctor --mcp` (H-3) passa a registrar `sha256(nome, descrição, inputSchema)` de cada tool e falha na divergência. Mitiga rug pull entre sessões. Não mitiga `list_changed` dentro da sessão.
- **Vendorização com revisão** (como `misp-mcp` e `cti-extra-mcp`): o código fica no repositório e o diff é revisável. Custo: manutenção.
- **Isolamento por servidor**: ambiente só com as próprias chaves (L-3) e contêiner com egress por servidor. Custo: médio a alto.
- **Menos servidores por sessão**: a sessão de hunting em SIEM carrega só o gateway e o MISP de leitura. Isso reduz o shadowing entre servidores (R11-15) e o custo de contexto.

### 3.8 Context poisoning e memória envenenada entre casos

Canais persistentes `[FATO]`: (1) `case.md` e `relatorio.md`, relidos em toda retomada, por desenho ("o caso é a memória entre sessões"); (2) a primeira linha de "Próximo passo", injetada no SessionStart de todos os casos abertos, não só do caso em foco; (3) a auto-memory do Claude Code no nível do projeto, que vale para todos os casos; (4) o MISP como registro oficial, que outros casos consultam primeiro.

`[INFERÊNCIA]` O canal 4 é o de maior alcance: um IOC falso validado e gravado no MISP contamina todos os casos futuros, e é por isso que a escrita no MISP pede aprovação, o que está certo. O canal 2 transforma texto de um caso em contexto de todos. Controles possíveis: SessionStart só com ID, status e data, sem texto livre; texto livre do caso lido só quando o caso é aberto; memória do agente desligada ou restrita a preferências de operação (sem conteúdo de caso); proveniência (E-xxxx) obrigatória para toda afirmação que entra em `case.md`. Isso já é regra do harness, e o `check` poderia cobrar.

### 3.9 Orçamentos, limites de autonomia e human-in-the-loop

- **Orçamento** (A9). Iterações, queries ao SIEM, linhas retornadas, janela e tokens por caso. Isso precisa ser **estado persistido em `cases/<id>/`** para sobreviver à sessão (A-11 da revisão anterior). No harness de prateleira, só um gateway ou um hook com contador em arquivo consegue impor; o modelo não. O SHERLOCK mostra a semântica certa: teto, alerta a 80%, parada limpa com relatório parcial, extensão só pelo humano com teto rígido.
- **Custo no SIEM.** O SecOps cobra e limita por volume de busca e o Datadog tem o limite de 50 chamadas a cada 10 s no MCP `[DOC]`. Os detalhes de cota do SecOps não foram verificados `[HIPÓTESE]`.
- **HITL que não vira carimbo** (A10, T10). A revisão anterior (S-12, A-1) já mostrou que a aprovação "move a decisão, não a informação". Padrões aplicáveis: aprovar o **plano e o orçamento** uma vez por hipótese, não cada query (SHERLOCK); pedir aprovação só para o que muda de classe de risco (escrita, contato ativo, egress com dado interno, aumento de orçamento); o payload da aprovação montado por código a partir do estado (alvo, janela, contagem estimada), não pelo modelo.
- **Limites de autonomia por fase** `[OPORTUNIDADE]`: (1) planejamento, sem acesso a dados; (2) hunting no SIEM, só leitura interna, sem egress; (3) enriquecimento externo, sem dado interno no contexto; (4) registro, escrita no MISP com aprovação. Trade-off: o pivô fluido entre telemetria e TI vira passagem explícita.

### 3.10 Auditoria, evidência e efeitos colaterais

- **Audit das ações do agente** (A11, T8). Mínimo da revisão anterior (A-3, 12 itens). Onde pode ficar: (a) hook PostToolUse que acrescenta JSONL em `cases/<id>/audit.jsonl` com hash encadeado; o Claude e o Codex têm hooks, o pi tem `tool_call`/eventos, o agy tem hooks; (b) OTel do Claude Code ou do Codex para um coletor interno; (c) audit do fornecedor (Audit Trail do Datadog); (d) o gateway. `[INFERÊNCIA]` O hook dá cobertura em todos os agentes com custo baixo, mas é tamper-evident, não tamper-proof: o processo que escreve também pode reescrever. Envio para fora do host (SIEM do próprio banco) é o que fecha a cadeia, e casa com o §7º da 4.893.
- **Preservação de evidência.** Hoje a coluna SHA-256 é declarativa (L-7). Opções: `cases.py check` recalcula o hash de cada `raw/` citado e falha na divergência; o resultado de query é salvo pelo gateway com hash, query, janela, horário e identidade (cadeia de custódia mínima), e o agente só referencia o E-id. Para o SIEM, a evidência primária continua no SIEM: guardar a query exata e a janela permite reexecutar, desde que a retenção da plataforma permita `[INFERÊNCIA]`.
- **Efeitos colaterais.** Classes: escrita em sistema (MISP, SIEM, Datadog), contato ativo (WebFetch, Tor, scan), submissão a terceiro (urlscan, wayback, sandbox), custo (cota). Regra possível: toda tool classificada numa dessas classes no `policy.json`, com classificação fail-closed por omissão: tool desconhecida = ask (A-8 da revisão anterior, padrão C07/C02). Hoje, tool desconhecida = `pass` em `guard.py:decide`.

### 3.11 Matriz de controles

Colunas: o que mitiga (ameaças de §3.2) · onde ficaria · depende da obediência do modelo? · custo · trade-off com a autonomia investigativa.

| Controle | Mitiga | Onde | Depende do modelo? | Custo | Trade-off |
|---|---|---|---|---|---|
| Papel IAM custom de leitura (SecOps) | A5, A12 (escopo do dano) | credencial | não | baixo (pedido ao time de GCP) + teste | nenhum, se a lista cobrir os pivôs |
| Data RBAC / escopo por rótulo | A7, A6 (volume de PII exposto) | credencial | não | médio (rótulos e governança) | pode esconder log relevante; validar API/SA |
| Service account + SAT com escopo, sem `mcp_write` (Datadog) | A5, A12 | credencial e organização | não | baixo | nenhum relevante |
| Gateway de query próprio (validação, janela, teto, parametrização) | A5, A9, A1 (parte), A6 | wrapper de tool / MCP próprio | não | alto | linguagem mais pobre que a nativa; manutenção |
| Minimização e agregação acima do teto | A7, A9, LGPD art. 6º III | gateway | não | médio | perde linhas; o agente precisa refinar |
| Pseudonimização por caso com detokenização na fronteira | A7, A6 | gateway | não | alto | campo livre com recall incerto; o vault vira ativo sensível |
| Envelope `<untrusted_data>` com nonce | A1 (parcial) | gateway ou PostToolUse | **sim** (o modelo precisa respeitar) | baixo | nenhum |
| Submodelo de quarentena (dual LLM) | A1 | wrapper | não (para efeitos); sim (para A2) | médio a alto | perda de nuance; latência |
| Fases sem egress durante o hunting no SIEM | A1→A6, A4 (cross-server) | configuração da sessão (MCPs carregados, deny de WebFetch e Bash de rede) | não | médio | pivô para TI exige troca de fase |
| Hook em Bash, WebFetch e WebSearch + `onFailure: block` | A6, B-2 | hook | não | baixo | prompts extras; regex contornável |
| Sandbox do shell (rede e credenciais) | A6, A12 (via Bash) | sandbox do agente | não | baixo a médio | quebra ferramentas fora do proxy; não cobre MCP |
| Contêiner do agente e dos MCPs com proxy de allowlist | A6, A4, A12 | sandbox e rede | não | alto | operação mais pesada; os 9 MCPs externos precisam de rotas |
| Ambiente por servidor MCP | A12, A4 | `with-env.sh`/`sync-agents.py` | não | médio | nenhum |
| Versão fixa + hash do manifesto de tools | A4 | `.mcp.json` + `doctor` | não | baixo | atualização manual |
| Orçamento persistido por caso | A9, A10 | gateway ou hook com contador | não | médio | o hunt para no teto; extensão humana |
| Aprovação de plano e orçamento por hipótese | A10, ASI01 | processo humano + gate | não (a aprovação é externa) | baixo | menos fluidez na primeira iteração |
| Audit JSONL encadeado por caso + envio externo | A11, T8, 4.893 §7º | hook / gateway / OTel | não | baixo a médio | volume de log |
| Verificação de hash da evidência no `check` | integridade do caso | `cases.py` | não | baixo | nenhum |
| SessionStart sem texto livre; memória sem conteúdo de caso | A8 | hook / config | não | baixo | menos contexto automático |
| Veredito só com reprodução ou checagem cruzada | **A2** | skill + `check` (campo de fonte) | **sim** (método), mas o `check` pode cobrar o campo | médio | mais passos por achado |
| ZDR / região / provedor do LLM | A7 | contrato e configuração | não | negociação | possivelmente outro provedor ou modelo |
| Managed settings (`disableBypassPermissionsMode`, deny gerenciado) | todos (impede afrouxar) | política da máquina | não | baixo | o analista perde o `bypass` |

### 3.12 Alternativas de arquitetura de controle (sem decisão)

**A — MCPs de fornecedor direto, com identidade restrita.** O agente fala com o MCP do SecOps (stdio, código `google/mcp-security`) e com o MCP remoto do Datadog, usando credenciais só de leitura (§3.3), filtro de tools no cliente (`permissions.deny` / `enabled_tools` / `omit_tools`) e o `guard.py` estendido.
- A favor: rápido; pega a evolução do fornecedor; o Datadog traz audit e o desligamento de escrita prontos.
- Contra: sem teto de volume, janela, redação nem pseudonimização; o resultado bruto (PII) vai ao contexto e ao provedor do LLM; o MCP do SecOps tem tenant escolhido pelo modelo e 62 tools num mesmo processo; a política fica espalhada em 4 formatos de cliente; o audit do lado do SecOps não foi verificado.
- Depende do modelo: para volume e minimização, sim.

**B — MCP de fornecedor atrás de um proxy/gateway MCP genérico.** Um proxy MCP local intercepta `tools/list` (allowlist, hash do manifesto) e `tools/call` (regras por argumento, orçamento, audit, envelope na resposta).
- A favor: ponto único de decisão, válido para os 4 agentes; reaproveita o `policy.json`; mitiga rug pull.
- Contra: ainda não sabe a semântica da query (UDM, logs do Datadog); redação genérica por regex é fraca; um componente a mais. Opções de mercado não foram avaliadas nesta frente `[HIPÓTESE]`.

**C — Gateway de query próprio (MCP server do harness) na frente do SecOps e do Datadog.** Poucas tools tipadas (`hunt_udm(query, janela, campos, caso_id)`, `hunt_dd_logs(…)`, `aggregate(…)`) com validação da linguagem (modelo SHERLOCK `udm.py`), janela e teto como parâmetros, orçamento persistido no caso, minimização, pseudonimização com vault local, envelope, audit encadeado em `cases/<id>/` e envio para fora do host. A credencial do SIEM fica no gateway, nunca no ambiente do agente.
- A favor: imposto em código e independente do modelo; o mesmo comportamento nos 4 agentes; casa com LGPD art. 6º III, com o art. 37 e com o §7º da 4.893; o agente nunca toca a credencial.
- Contra: é o maior custo de construção e de teste; menos expressivo (o agente perde parte da UDM e das funções avançadas); duas linguagens para manter; a pseudonimização tem recall incerto; pode virar gargalo de evolução.
- Variante C′: o gateway expõe a linguagem nativa com validação e pós-processamento, em vez de tools tipadas. Mais expressivo, menos garantido.

**D — Hunting offline sobre exportação.** O operador exporta (CSV/JSONL) pela plataforma com sua própria identidade. O agente caça sobre os arquivos num sandbox sem rede (modelo `defending-code` "export to CSV/JSONL, hunt the files"; o pedido original inclui "logs exportados pelo operador").
- A favor: nenhuma credencial de SIEM no agente; egress zero na fase de análise; reprodutível (o arquivo é evidência com hash).
- Contra: perde a iteração fluida (cada pivô vira um novo export); arquivos grandes de PII no disco do analista; a minimização depende do operador.

**E — Separação de agentes por fase (quarentena orquestrada).** Agente 1 (planejador, sem dados) → gateway → agente 2 (leitor em quarentena, sem tools, saída JSON tipada) → código revalida → agente 3 (analista, com tools de TI externas, sem dado bruto interno).
- A favor: implementa P3 e P4 de forma estrutural; reduz A1 e A6.
- Contra: orquestração própria (fora do modelo "agente de prateleira + skills"); A2 continua; custo de tokens e latência.

**F — Contêiner/VM do agente com egress por allowlist** (ortogonal a A–E). Agente e MCPs em contêiner (gVisor ou equivalente) numa rede interna com proxy que libera só o provedor do LLM, as APIs de TI e o gateway.
- A favor: fecha B-1, B-3 e B-4 independentemente do agente; padrão Anthropic (R11-02).
- Contra: operação mais pesada na estação do analista; o egress dos MCPs de TI continua necessário e amplo; não resolve A2 nem A7.

`[INFERÊNCIA]` As alternativas se combinam: C ou D definem o caminho do dado interno; F e as configurações de §1.4 definem a contenção do agente; E é evolução opcional. A tem o menor custo inicial e a maior dependência do modelo para minimização. `[REC. PRELIMINAR]` Seja qual for a escolha, os controles de identidade (§3.3) e de ambiente (L-1 a L-3) são pré-requisitos baratos e independentes da arquitetura.

### 3.13 Delta em relação a `reviews/security-review.md`

| Tema | Revisão de 2026-10-13 | Hoje (2026-11-27) |
|---|---|---|
| Credenciais (R-B3) | 11 chaves em `settings.local.json` | chaves em `.env` exportadas por `with-env.sh` para todo subprocesso; o vetor mudou de arquivo para ambiente |
| Enforcing artifacts (R-B4) | nenhum | 1 controle testado (urlscan privado; `doctor.sh`, `test_pi_extension.mjs`); o teste do pi trava `bash não interceptado` (polaridade S-20) |
| Gate (R-B1) | prosa | código para nomes de tools MCP nos 4 agentes (parcial no Codex); prosa para todo o resto |
| Audit (R-B2) | nenhum | nenhum (inalterado) |
| Telemetria interna (R-B5) | ausente | ausente; esta frente descreve o que vai mudar |
| IAM SecOps e Datadog | não coberto | §3.3 |
| Regulatório | não coberto | CMN 5.274/2025, LGPD, ANPD 19/2024 (§3.4) |
| Supply chain MCP | regra geral (S-23, A06) | 4 pacotes sem versão no próprio harness; tool poisoning e rug pull (§3.7) |
| Manipulação semântica | B03 R-020 (residual) | confirmado como não-objetivo do CaMeL; contenção por método (§3.2, §3.6) |

---

## 4. Limitações desta investigação

- Só inspeção estática. Nenhum código de terceiros foi executado, nenhuma instância de SecOps ou Datadog foi acessada, e nenhum hook foi testado em sessão real. Comportamentos de produto (`approval_mode = "approve"` no Codex, Data RBAC para service account, o que o transcript local guarda depois de `updatedToolOutput`, o formato do agy) ficam como `[HIPÓTESE]`.
- As listas de permissões do IAM do Chronicle vieram de extração por script sobre o HTML da documentação. O parsing pode ter perdido ou duplicado itens. As permissões citadas foram conferidas individualmente por presença, mas a contagem (299 e 126) é aproximada.
- Várias páginas foram lidas por WebFetch com truncamento (Datadog tools, Codex config reference, sandboxing "Security limitations", NIST além da lista). As afirmações ficaram restritas ao trecho lido.
- `settings.local.json` e `.codex/config.toml` não foram lidos, por regra. As regras `allow` locais podem tornar Bash e WebFetch mais ou menos permissivos do que descrito.
- O SHERLOCK e o defending-code foram lidos só na camada de segurança. A avaliação completa está com a frente R1 (`sources/R1-harnesses-a.md`). O MCP do SecOps foi lido na superfície de tools, não no SDK `secops`.
- O material regulatório é leitura técnica do texto, não parecer. A Resolução BCB 538/2025, as normas setoriais de IA e os guias da ANPD sobre IA não foram cobertos.
- O MITRE ATLAS veio de `dist/ATLAS.yaml`, que o próprio repositório marca como deprecated. Os IDs podem ter mudado na distribuição nova.
- Não houve avaliação de produtos de mercado de gateway e firewall MCP ou de guardrail. A alternativa B fica genérica.
