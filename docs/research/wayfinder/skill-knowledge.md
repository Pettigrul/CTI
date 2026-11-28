# Engenharia de conhecimento especializado para skills de hunting

> Ticket de pesquisa `wayfinder` #12 (slug `skill-knowledge`), parte do mapa #1. Data: 2026-11-27.
> Método: leitura de docs oficiais e papers; inspeção estática de repositórios via `gh api`, tarballs e clones rasos no scratchpad da sessão. Nenhum código de terceiros foi executado, nenhum ambiente real foi consultado e nenhum dado de caso saiu da máquina.
> Rótulos: `[FATO]` (lido no arquivo ou na API), `[DOC]` (documentação oficial do dono), `[EXTERNO]` (resultado publicado por terceiro: paper, blog com dados), `[INFERÊNCIA]`, `[HIPÓTESE]`.
> Tickets dependentes: "Mapa de skills especializadas e sua profundidade" e "Conhecimento especializado e como chega ao agente".

## 1. Pergunta

Como transformar documentação técnica, playbooks, TTPs, técnicas investigativas, consultas, corpora de detecção, schemas e particularidades de SIEM (UDM, YARA-L, sintaxe Datadog) em conhecimento que o agente **usa de fato**? Que evidência existe sobre a profundidade de uma skill (references, exemplos trabalhados, cookbooks de consulta, cartões de schema, catálogos compilados) e sobre o que faz uma skill ser consultada e seguida? O mantenedor quer **aumentar substancialmente a profundidade** das skills, e não só reorganizá-las ou multiplicá-las.

## 2. Já coberto pela pesquisa anterior

Tudo isto está em `docs/research/th-harness-evolution/` e não é repetido aqui:

- **Anatomia de skill de hunting** com 16 elementos (roteamento negativo, árvore de procedimento, mapa de capacidade, prontidão de dados, query com a armadilha ao lado, script determinístico, limiares iguais no texto e no script, vocabulário de ausência × cegueira, portão humano, ponteiro condicional, prova de funcionamento). Fonte: `08-agents-skills.md` §3.2 e `sources/R3-skills-playbooks.md` §3.5.
- **A lacuna do harness é de conteúdo e de teste, não de formato.** Nenhuma skill cobre log, SIEM, linguagem de query, Sigma ou YARA-L, e não há eval de ativação. Fonte: R3 §1.3 e §1.10.
- **O panorama das skills de fornecedor.** `google/skills` secops-* é a melhor referência (árvore de 4 métodos, queries UDM, limiares, validador YARA-L sem teste, afirmações datadas, atribuição `CLOUDSDK_METRICS_REQUEST_ATTRIBUTION`); `google/mcp-security` está defasado; `datadog-labs/agent-skills` não cobre Cloud SIEM; `trilwu/secskills` tem eval de roteamento com `trap_for`. Fonte: R3 §1.1.
- **A camada de detecção do ATT&CK v20.1.** Detection strategies, analytics em prosa, `x_mitre_log_source_references` e `x_mitre_mutable_elements`; o `mitre-mcp` não a expõe; a deriva T1562 → T1685; Summiting the Pyramid; os agregados LOL\*; os backends pySigma e `sigma.matching`. Fonte: `topics/T5-detection-knowledge-engineering.md` §1.1.
- **As alternativas de transformação** (catálogo + CLI, SQLite FTS5, DuckDB, references, MCP, tradução sob demanda), com o padrão `dorkctl` como o mais alinhado ao harness, e a cadeia TTP → DET → AN → DC → logsource → UDM/Datadog com os pontos de quebra. Fonte: T5 §3.1–3.2.
- **O eixo E5** (prosa × catálogo + CLI × MCP de conhecimento × RAG vetorial), com a recomendação preliminar de catálogo para conhecimento estruturado e prosa para método. Fonte: `04-architecture-opportunity-map.md` E5; OP-C3, OP-D1 e OP-D2 em `03-opportunity-catalog.md`.
- **Particularidades das plataformas.** As 21 causas de zero que não são ausência, o unnesting no YARA-L, o `group_by` do Datadog que exige facet, a descoberta de schema por `log_type` e `ddsql_schema_search_unstructured_fields`, e a "reference por fonte de log, não por plataforma" (P5). Fonte: `topics/T3-google-secops-datadog.md` §1.
- **Dois precedentes locais.** O `google-dorking` (SKILL.md de 34 linhas → 3 references → `catalog.jsonl` de 2,6 MB → `dorkctl` com 40 testes) e o `osint-investigation`, que faz progressive disclosure sobre a base vendorizada `vendor/osint-agent-skills/knowledge/` (97 `.md`, 520 KB) com a tabela "abra só o que o caso pede". Fonte: T5-27; `00-current-state.md`.

**O delta pesquisado aqui:**
- (a) a evidência *medida* sobre o que faz conhecimento empacotado ser consultado e seguido;
- (b) *como* as bases de segurança com profundidade real empacotam schema, sintaxe, exemplos e armadilhas, inclusive fontes que a pesquisa anterior não leu (Elastic agent-skills, Sentinel, security-investigator, Splunk ESCU como dado, Sublime, Panther);
- (c) os artefatos públicos que já materializam elos da cadeia TTP → consulta (OSSEM, DeTT&CT, `elastic/hunting`, Sentinel Hunting Queries, MCPs de detecção).

## 3. Achados

### 3.1 Evidência sobre efetividade: o que faz o agente consultar e seguir o conhecimento

1. **Uma skill que não é invocada vale zero, e isso é comum.** A Vercel mediu, em evals de APIs do Next.js 16 que estão fora do treino dos modelos:

   | Configuração | Taxa de acerto |
   |---|---|
   | Baseline | 53% |
   | Skill no comportamento padrão | 53% |
   | Skill com instrução explícita para usá-la | 79% |
   | Índice de docs comprimido (~8 KB) no `AGENTS.md` | 100% |

   "In 56% of eval cases, the skill was never invoked." Os autores atribuem o ganho a três fatores: não haver ponto de decisão, o conteúdo estar sempre disponível e não haver problema de ordem. `[EXTERNO]` Vercel, Jude Gao, 2026-01-27, https://vercel.com/blog/agents-md-outperforms-skills-in-our-agent-evals
   `[INFERÊNCIA]` O índice que funcionou é **um mapa curto, sempre carregado, que aponta para arquivos recuperáveis**, e não o conteúdo inteiro. É o mesmo desenho do `AGENTS.md` do harness, que roteia por tipo de alvo para a skill.

2. **Skills curadas ajudam, e segurança é um dos domínios que mais ganham. Skills autogeradas não ajudam.**
   - SkillsBench v1: "Curated Skills raise average pass rate by 16.2 percentage points" e "Self-generated Skills provide no benefit on average".
   - Cibersegurança passou de 20,8% para 44,0% (+23,2 pp), o terceiro maior ganho entre os domínios.
   - 16 de 84 tarefas pioraram. A hipótese dos autores é guia conflitante onde o modelo já tem prior forte.
   - Na v4 (2026-06), o ganho médio é de +16,6 pp (33,9% → 50,5%) em 18 combinações de modelo e harness.

   `[EXTERNO]` Li et al., arXiv 2602.12670, https://arxiv.org/abs/2602.12670 (tabelas da v1 em https://arxiv.org/html/2602.12670v1)

3. **Profundidade não é volume: a skill focada vence a exaustiva.** Na v1 do SkillsBench:

   | Variável | Faixa | Ganho |
   |---|---|---|
   | Tamanho da skill (Tabela 6) | "Detailed" | +18,8 pp |
   | | "Compact" | +17,1 pp |
   | | "Comprehensive" | −2,9 pp (N = 140, grupo pequeno) |
   | Skills por tarefa (Tabela 5) | 1 | +17,8 pp |
   | | 2–3 | +18,6 pp |
   | | 4 ou mais | +5,9 pp |

   A v4 diz: "Focused Skills with at most three modules outperform larger or exhaustive bundles." A discussão recomenda "concise, stepwise guidance with at least one working example". Não há comparação controlada entre exemplo trabalhado e prosa. `[EXTERNO]` mesma fonte.

4. **A utilização varia por harness.** O SkillsBench relata que o Codex CLI "frequently neglects provided Skills" e que o Claude Code tem a maior taxa de utilização, sem dar o número. Alguns harnesses "acknowledge Skills content but proceed without invoking them". `[EXTERNO]` mesma fonte, Discussão.
   `[INFERÊNCIA]` O harness roda em 4 runtimes. A mesma skill pode ter ativação muito diferente no Codex, no pi e no agy, e a eval de ativação precisa rodar por runtime.

5. **O guia condensado bate a documentação crua servida por MCP. O melhor resultado é a combinação dos dois.** A LangChain comparou quatro configurações do Claude Code (Sonnet 4) em tarefas de LangGraph: vanilla, MCPDoc (`list_doc_sources`/`fetch_docs` sobre `llms.txt`), `Claude.md` e `Claude.md` + MCPDoc.
   - O MCP sozinho deu cerca de +10 pp. O agente "typically called MCP once and stopped at the main page" e encheu o contexto.
   - O `Claude.md` foi melhor que o MCP e custou cerca de 2,5× menos numa das tarefas. Ele continha amostras de código, armadilhas comuns (uso errado de `interrupt()`), padrões e URLs de referência no fim de cada seção.
   - O melhor resultado foi `Claude.md` + MCP.

   `[EXTERNO]` Aliyan Ishfaq, LangChain, 2025-09-11, https://www.langchain.com/blog/how-to-turn-claude-code-into-a-domain-specific-coding-agent
   `[INFERÊNCIA]` As armadilhas e os exemplos curados são a parte de maior retorno. A documentação completa é o complemento "para ir fundo", não o núcleo.

6. **O fornecedor do runtime documenta a mecânica de progressive disclosure e seus limites.** `[DOC]`
   - Só `name` e `description` ficam pré-carregados. O corpo e os arquivos são lidos sob demanda, e um script roda sem entrar no contexto.
   - O corpo do SKILL.md deve ficar abaixo de 500 linhas, e as references a um nível de profundidade. Com referências aninhadas o Claude pode ler só `head -100`.
   - Arquivos de referência com mais de 100 linhas devem ter sumário no topo.
   - Para um domínio com vários schemas, a organização recomendada é por domínio (`reference/finance.md`, `reference/sales.md`) mais um "Quick search" com `grep`.
   - Prefira script a código gerado para operações determinísticas ("plan-validate-execute", validador verboso).
   - Evite informação datada, ou coloque-a numa seção "Old patterns".
   - Comece pelas evals: três cenários, medidos contra um baseline sem a skill.

   Fonte: https://platform.claude.com/docs/en/agents-and-tools/agent-skills/best-practices

7. **O que faz uma skill parar de ser seguida, segundo a doc do Claude Code.** `[DOC]` https://code.claude.com/docs/en/skills
   - `description` + `when_to_use` são truncados em 1.536 caracteres. A listagem de skills tem orçamento de 1% da janela de contexto e, quando estoura, descarta primeiro as descrições das skills menos usadas.
   - Depois da compactação, cada skill invocada volta só com os primeiros 5.000 tokens, num orçamento conjunto de 25.000. Por isso "put the most important instructions near the top".
   - Uma regra que precisa valer sempre deve virar hook, não prosa de skill.
   - O conteúdo da skill não é relido em turnos seguintes, então uma instrução deve ser escrita para valer "na tarefa inteira".
   - `/skill-doctor` mostra custo e frequência de uso. `claude plugin eval` com grader `tool_used: Skill` mede ativação, mas não carrega `CLAUDE.md`, hooks nem `.mcp.json`, como T7-21 já havia notado.

   `[INFERÊNCIA]` Para skills de SIEM, os cartões de armadilha e o roteamento precisam ficar no topo. Cartões longos (schema UDM, tabela de limites) devem ficar em references curtas e consultáveis, não no corpo.

8. **Eval de skill tem formato publicado, com e sem a skill.** `[DOC]` https://agentskills.io/skill-creation/evaluating-skills
   - Formato: `evals/evals.json` com `prompt`, `expected_output`, `files` e `assertions`.
   - Cada caso roda `with_skill/` × `without_skill/` (ou contra a versão anterior). O resultado vai para `grading.json`, com PASS/FAIL e evidência, e para `benchmark.json`, com o `delta` de acerto, tempo e tokens.
   - Assertions que sempre passam nas duas configurações devem ser removidas.
   - O plugin `skill-creator` acrescenta ajuste de descrição com prompts "should-trigger / should-not-trigger". A Anthropic relata que o ajuste melhorou o disparo em 5 de 6 skills públicas. `[DOC]` https://claude.com/blog/improving-skill-creator-test-measure-and-refine-agent-skills (2026-03-03)
   - O mesmo post separa skills de **capability uplift** (que ficam obsoletas quando o modelo base passa nas evals sem elas) das de **encoded preference** (processo da equipe, mais duráveis).

   `[INFERÊNCIA]` O conhecimento de SIEM do banco (parsers, facets, fontes) é *encoded preference* e dado da organização. A sintaxe genérica de UDM e YARA-L é *capability uplift* e pode envelhecer.

9. **Para geração de consulta de SIEM, o que mais pesa é a seleção de schema; o validador vem depois.**
   - NL2KQL (Microsoft), ablação offline: tirar o Schema Refiner derruba o semantic score de 0,9603 para 0,9213 e o avg-exec de 0,6350 para 0,5842. Tirar o Query Refiner piora 7 de 8 métricas. Trocar a seleção de few-shots por "todos os exemplos" quase não muda o resultado. `[EXTERNO]` Tang et al., arXiv 2404.02933 v4 (2025-01-17), https://arxiv.org/html/2404.02933v4
   - SQM para AQL e YARA-L 2.0 combina três peças: allow-lists de sintaxe (palavras reservadas, funções, campos, ordem de cláusulas), um repositório de queries executáveis com metadados (nome, categoria, caso de uso, tags) recuperadas por similaridade, e trechos da doc oficial. Com isso, 88% das queries rodaram sem edição, contra "nearly all" precisando de ajuste sem SQM. Não há ablação por componente. `[EXTERNO]` Saju e Azim, arXiv 2604.27321 (2026-04-30), https://arxiv.org/html/2604.27321

   `[INFERÊNCIA]` As duas evidências apontam para o mesmo trio: cartão de schema, cookbook de queries indexado por metadado e validador de sintaxe.

10. **Agentic search × RAG vetorial.**
    - A Anthropic descreve o Claude Code como híbrido: `CLAUDE.md` vai inteiro para o contexto, e o resto é recuperado "just in time" com `glob` e `grep` a partir de "lightweight identifiers". Recomenda "diverse, canonical examples" em vez de "a laundry list of edge cases". `[DOC]` https://www.anthropic.com/engineering/effective-context-engineering-for-ai-agents (2025-09-29)
    - Onde se usa RAG, a recuperação híbrida reduz a falha top-20 de 5,7% para 2,9% (BM25 + embeddings contextuais), e para 1,9% com reranking. Abaixo de 200 mil tokens de base, a recomendação é pôr tudo no prompt. `[DOC]` https://www.anthropic.com/news/contextual-retrieval (2024-09-19)

    `[INFERÊNCIA]` Isso confirma a leitura de E5 de que RAG vetorial não é o primeiro passo. Se um dia for preciso busca textual sobre um corpus grande, FTS/BM25 local (SQLite FTS5) cobre a maior parte do ganho sem embeddings.

### 3.2 Como as bases de segurança empacotam conhecimento de SIEM e de técnica

11. **`google/skills` secops-\*: conhecimento denso, em formato hostil a máquina.** `[FATO]` HEAD `10c799e`, 25 arquivos, 4.019 linhas, 364 KB. https://github.com/google/skills/tree/10c799ee69bcdb10b82836403d1531bfcc3d9d24/skills/cloud
    - **Ponteiro condicional obrigatório.** O ponteiro é disparado por ator, aviso ou superfície ("**Mandatory Reference Module Lookup** … always read the matching module … first for exact UDM field selectors, correlation windows…", `secops-hunt/SKILL.md:81-88`). Na triagem, ele é disparado pelo `metadata.log_type` do alerta (`secops-triage/SKILL.md:274`). A tabela de roteamento lista malware e CVEs como palavras-gatilho.
    - **O cartão de schema UDM está fragmentado.** Há 7 event types com campos-chave em `secops-investigate/SKILL.md:99-109`. As armadilhas estão em `secops-detection-engineering/references/yaral_compiler_and_udm_guardrails.md` (278 linhas): "`network.ip` does not exist (query `principal.ip`, `target.ip`…)", "`NETWORK_DNS` (not `DNS_QUERY`)". O §5 traz uma tabela de peculiaridades **por `log_type`**; por exemplo, em 4624/4625 NTLM tipo 3, `target.hostname` vem NULL.
    - **Exemplos.** Há 27 blocos UDM e 4 regras YARA-L completas ("Verified Reference Rule Blueprints"), no formato pergunta → query **sem interpretação do resultado**. Os 13 módulos de referência não têm nenhum bloco de código: as queries ficam em células de tabela com `\|` escapado, e o SKILL.md manda desescapar.
    - `[INFERÊNCIA]` Serve para o LLM ler, mas não dá para extrair, validar nem testar as queries de forma determinística.

12. **Datadog: a sintaxe de busca está rasa nas skills oficiais.**
    - `dd-logs/SKILL.md` tem 224 linhas e reduz a sintaxe a uma tabela de 6 linhas (texto livre, tag, `@atributo`, intervalo, booleano, wildcard). Não cobre escape, facet × atributo não indexado, nem aspas. Termina com um link para a doc. `[FATO]` `datadog-labs/agent-skills@08f6988`, https://github.com/datadog-labs/agent-skills/blob/08f6988/dd-logs/SKILL.md
    - O padrão mais útil está em `dd-audit/security-investigation/SKILL.md`: 8 receitas "pergunta → `pup audit-logs search --query` → projeção `jq`", um cartão de categorias `@evt.name` e uma armadilha de campo ("When a Datadog AI agent acts for that user, `@usr.*` is the agent and the user is `@delegator.id`"). Os testes do repo só conferem frontmatter. `[FATO]` mesmo commit.
    - A `datadog-api` de `anthropics/claude-tag-plugins@b6ee25f` põe o conhecimento de armadilha de API (o `.attributes.attributes` duplo, a tabela 400–429 com `X-RateLimit-*`) numa reference com gatilho explícito: "Read it when you need an endpoint not covered above". `[FATO]` https://github.com/anthropics/claude-tag-plugins/tree/b6ee25f/datadog/skills/datadog-api
    - O MCP oficial do Datadog tem um toolset `documentation` (`search_datadog_documentation`, que devolve até 10 trechos com link, e `read_datadog_documentation`) e o `ddsql_schema_search_unstructured_fields` para descobrir campos de log. `[DOC]` https://docs.datadoghq.com/mcp_server/tools/
    - `[INFERÊNCIA]` Para Datadog, a profundidade terá de ser escrita pelo banco: facets reais, pipelines, índices e armadilhas de sintaxe. Não há fonte pública que a forneça.

13. **Elastic `agent-skills`: o melhor exemplo público de cookbook com interpretação.** `[FATO]` `elastic/agent-skills@c0a85e3f7d`, Apache-2.0, https://github.com/elastic/agent-skills/blob/c0a85e3f7d/plugins/security/skills/threat-hunting/SKILL.md
    - **`threat-hunting`.** O SKILL.md tem 222 linhas e duas references: `hunting-guide.md` (297 linhas, 16 blocos ES|QL por tática e técnica, "Investigation pivot patterns") e `query-templates.md` (8 templates).
    - **Cada etapa interpreta o resultado.** "**Zero rows**: the hypothesis is not confirmed in this window. Expand the lookback or adjust filters before you…" (L125). Os princípios dizem "Zero rows does not mean clean" (L43). Cada etapa fecha com "Data needed: …".
    - **Descoberta de schema antes de consultar.** "`FROM <pattern> | LIMIT 0` to list the available fields" (L78), mais uma tabela "Common indices for hunting" (índice → campos ECS).
    - **`elasticsearch-esql`.** O SKILL.md tem 497 linhas e 10 references que somam cerca de 8.500 linhas, com uma tabela de compatibilidade por versão (`esql-version-history.md`). O SKILL.md obriga a detectar `build_flavor` e `version` antes de usar um recurso, e os ponteiros são imperativos ("read before any TS query").
    - Não há eval de conteúdo, só testes do tooling.

14. **`SCStelz/security-investigator` (Sentinel/Defender, comunidade, MIT): o cartão de armadilhas por tabela mais rico encontrado.** `[FATO]` `@492385a7a3`, https://github.com/SCStelz/security-investigator
    - **Armadilhas por tabela.** O `.github/copilot-instructions.md` tem 900 linhas, e a seção "Known Table Pitfalls" é uma tabela tabela → armadilha → ação obrigatória com cerca de 30 linhas. Exemplo: "**IP column is `IpAddress`** (lowercase 'p'), NOT `IPAddress`. Using `IPAddress` returns `Failed to resolve scalar expression`. LLMs default to `IPAddress` … and consistently get this wrong. **Timestamp column is `ActivityDateTime`** … using `TimeGenerated` silently returns 0 results" (L169).
    - **Antipadrões e zero.** Há uma tabela "Common KQL Anti-Patterns" com a mensagem de erro exata e a correção. A etapa "Sanity-Check Zero Results" diz: "DO NOT report 'no results found' until you have verified the query itself is correct".
    - **Autoria de query.** `kql-query-authoring/SKILL.md` (471 linhas) exige `get_table_schema` antes de escrever, teste com `| take 5` e uma tabela de diferenças Sentinel × XDR.
    - **Biblioteca indexada.** São 67 queries `.md` com cabeçalho padronizado (`Tables:`, `Keywords:`, `MITRE:`, `Domains:`), localizadas por um "discovery manifest" gerado (`build_manifest.py`). Algumas skills trazem `test-data/` sintético.
    - `[INFERÊNCIA]` É o formato mais próximo do que o harness precisaria por fonte de log do banco: a armadilha escrita a partir de falhas reais do LLM, com o sintoma (erro ou zero silencioso) e a correção.

15. **O MCP de schema é a variante "viva" do cartão de schema.**
    - O MCP de Sentinel data exploration expõe `search_tables` (busca semântica no catálogo de tabelas, que devolve schema), `query_lake` e tools de entidade e de grafo. `[DOC]` https://learn.microsoft.com/en-us/azure/sentinel/datalake/sentinel-mcp-data-exploration-tool (preview, 2026-07-01)
    - O `mcp-panther` expõe `get_table_schema`, `get_log_type_schema_details` e `get_data_model`. A skill `scaffold-detection` do `panther-analysis` exige testes positivo e negativo com dados reais redigidos. `[FATO]` `panther-labs/panther-analysis@e9c67b0820`, `panther-labs/mcp-panther@7ad9de7e9e`
    - Os fornecedores também publicam **MCPs de documentação**: Microsoft Learn (`microsoft_docs_search`, `microsoft_docs_fetch`, `microsoft_code_sample_search`, GA em 2025-11-07); Google Developer Knowledge (`search_documents` devolve chunks e `get_documents` o documento inteiro, com a orientação "Answers should cite the authoritative source document resource names or URIs"). `[DOC]` https://learn.microsoft.com/training/support/mcp-developer-reference ; https://developers.google.com/knowledge/reference/mcp/tools_list/search_documents
    - A Microsoft relata que ajustar a descrição das tools para "search first, then fetch" melhorou "groundedness and citation quality", sem dar números. `[EXTERNO]` https://devblogs.microsoft.com/engineering-at-microsoft/how-we-built-the-microsoft-learn-mcp-server/ (2026-02-11)
    - `[HIPÓTESE]` O índice do Google Developer Knowledge inclui `docs.cloud.google.com`, onde fica a doc do SecOps, mas a cobertura de UDM e YARA-L não foi verificada.

16. **Quem tem corpus de consulta com validador em CI é quem tem profundidade verificável.**
    - **Splunk ESCU** (`b7a859c`, Apache-2.0): 2.229 detecções, 219 delas `type: Hunting` com SPL completo. Cada detecção traz `data_source[]`, `how_to_implement`, `known_false_positives`, `mitre_attack_id`, `atomic_guid` e `tests[].attack_data`.
      - O cartão de fonte é um arquivo de dado. `data_sources/sysmon_eventid_10.yml` (120 linhas) traz `mitre_components`, `sourcetype`, `supported_TA` com versão, cerca de 85 `fields[]` e `example_log`.
      - O `contentctl` gera localmente `dist/api/{detections,stories,macros,…}_v2.json` com a relação story → detecção já invertida. O agregado não é publicado.
      - O SPL depende de macros (`` `sysmon` ``), que amarram a consulta ao índice local.

      `[FATO]` https://github.com/splunk/security_content/blob/b7a859c6db/detections/endpoint/access_lsass_memory_for_dump_creation.yml
    - **Azure-Sentinel Hunting Queries** (`6b8de9d`, MIT): 2.853 YAML (1.448 na raiz, indexados por tabela; 1.405 em 121 soluções).
      - Cada YAML traz `requiredDataConnectors[{connectorId, dataTypes}]`, `tactics`, `relevantTechniques`, `query` (KQL com `{{StartTimeISO}}`) e `entityMappings`. São 124 conectores, 181 tabelas e 232 pares.
      - Lacunas: 323 queries sem conector e 823 sem técnica.
      - O validador usa o `Kusto.Language` sobre 1.644 cartões de schema de tabela (`.script/tests/KqlvalidationsTests/CustomTables/*.json`, `{Name, Properties:[{Name, Type}]}`).
      - Os conectores de terceiros trazem `lastDataReceivedQuery`, uma KQL que responde "esta fonte está chegando?".

      `[FATO]`
    - **Sublime** (`sublime-rules@3a79450906`, MIT): 1.418 regras MQL de e-mail, com comentários `//` por predicado e `attack_types` como "Impersonation: Brand". A validação é remota. É o corpus mais aderente a abuso de marca. `[FATO]`

### 3.3 Da TTP à consulta: artefatos que já materializam elos da cadeia

17. **`elastic/detection-rules` `hunting/` já é um "detctl" pronto, em formato e em CLI.** `[FATO]` `@519d983`, conteúdo sob Elastic License v2 (campo `license` de cada TOML).
    - **Conteúdo.** São 143 hunts TOML (linux 43, windows 32, aws 25, macos 15, okta 11, azure 9…). O dataclass `Hunt` tem `integration[]`, `language[]`, `query[]` (várias queries por hunt), `notes[]` (falso positivo e ajuste) e `mitre[]` (ATT&CK e ATLAS).
    - **Validação.** Cada ES|QL passa por validação de sintaxe e precisa ter `stats … by` ou `keep` (`hunting/definitions.py:45-54`). `tests/test_hunt_data.py` tem 9 testes, entre eles `test_invalid_esql_query_is_rejected` e `test_all_files_in_index`.
    - **Catálogo e CLI.** O `index.yml` é gerado (uuid → name, path, mitre), e o CLI tem `python -m hunting search --tactic/--technique/--data-source/--keyword`, `view-hunt --query-only` e `run-query`.
    - **Armadilha do gerador.** O `markdown.py:143` fixa o rótulo "(ES|QL)" e marca as 141 entradas do `index.md` como ES|QL, mesmo as EQL e SQL. Artefato gerado também precisa de teste.
    - **Cartões de schema por integração.** Ficam em `detection_rules/etc/`: `integration-schemas.json.gz` (65 integrações, integração → versão → dataset → campo: tipo), `ecs_schemas/` e `attack-technique-redirects.json`.

    https://github.com/elastic/detection-rules/tree/519d9836ea/hunting

18. **OSSEM é o grafo técnica → evento → campo que falta, mas está congelado.** `[FATO]`
    - **OSSEM-DM** (último commit em 2022-10-11) tem 183 relações (`relationships/*.yml`), cada uma com `attack{data_source, data_component}`, `behavior{source, relationship, target}` (por exemplo "Process accessed Process") e `security_events[{event_id, channel, log_source, filter_in}]`, que cobre Sysmon 10, Security 4663 com ObjectType=Process e MDE `DeviceEvents` com ActionType=OpenProcessApiCall. Inclui `techniques_to_events_mapping.json` (10 MB).
    - **OSSEM-DD** (último commit em 2025-01-22) tem 34.012 YAML de cartão por evento (`event_fields[{standard_name, name, type, description, sample_value}]`), sobretudo ETW, Sysmon, osquery, Zeek e MDE.
    - Os dois usam o modelo de data components anterior às detection strategies do ATT&CK v18+.

    https://github.com/OTRF/OSSEM-DM ; https://github.com/OTRF/OSSEM-DD

19. **O ThreatHunter-Playbook (branch `main`) virou um fluxo de agente em cinco skills, ancorado em data source antes da query.** `[FATO]`
    - **Hunts.** São 27 hunts Windows, cada um com `metadata.yaml` (`hypothesis`, `attack_mappings`, `datasets` apontando para o Security-Datasets) e `notebook.md`. Em cada analytic há uma tabela "Data source | Event Provider | Relationship | Event" (a relação do OSSEM-DM) e a lógica em SQL e Pandas.
    - **Fluxo de agente.** `.github/skills/` encadeia `hunt-focus-definition` → `hunt-research-system-and-tradecraft` → `hunt-data-source-identification` → `hunt-analytics-generation` → `hunt-blueprint-generation`, cada skill com template em `references/`.
    - **Data source antes da query.** A skill de data source manda usar o `search_tables` do MCP do Sentinel e **proíbe escrever query** nessa etapa.
    - **Branch.** O default ainda é `master` (R3 §1.1.8): um clone padrão não traz isso.

    https://github.com/OTRF/ThreatHunter-Playbook/tree/main

20. **DeTT&CT é o formato ativo para registrar o que a organização coleta.** `[FATO]` GPL-3.0, v2.2.0 (2026-01-21), commits de 2026-10/11 com suporte ao ATT&CK v20.
    - O `data-source-administration` YAML registra, por data component ("Process Creation", "Command Execution"), `products[]`, `date_connected`, `available_for_data_analytics` e `data_quality{device_completeness, data_field_completeness, timeliness, consistency, retention}`.
    - `techniques-administration` registra visibilidade e detecção por técnica.

    https://github.com/rabobank-cdc/DeTTECT
    `[INFERÊNCIA]` É um formato existente para o `telemetry/registry.yaml` de OP-C1/T4, e já fala a língua de data component do ATT&CK.

21. **MCPs públicos já expõem parte da cadeia.** Nenhum cobre hunting queries e cartões de schema juntos. `[FATO]`
    - **MHaggis/Security-Detections-MCP** (npm 3.3.0, 2026-11-04, Apache-2.0 no `package.json`, sem arquivo LICENSE). Usa SQLite + FTS5 sobre Sigma, Splunk ESCU com stories, Elastic `rules/`, KQL de comunidade, Sublime e CQL. Tools: `list_by_mitre`, `list_by_data_source`, `list_by_logsource`, `analyze_coverage`, `identify_gaps`, `generate_navigator_layer`… Não indexa `elastic/hunting/` nem as Hunting Queries do Sentinel. O README diz que são 81 tools; cerca de 25 foram confirmadas no código.
    - **SigmaHQ/sigma-mcp-server** (oficial, MIT, push em 2026-11-25). Tools: `search_rules`, `get_logsource_info` (logsource com campos e event IDs), `validate_rule`, `apply_pipeline` e `analyze_pipeline_coverage`, que diz quais logsources e campos um pipeline mapeia, ou seja, o elo regra → fonte local.
    - **timescale/rsigma** `rsigma-mcp` (v0.28.0, MIT). Tools: `evaluate_events` sobre JSON local, `list_fields`, `reverse_convert` e `test_exemplars`. As tools de escrita ficam atrás de `--allow-operate-writes`.
    - **MHaggis/mitre-attack-mcp** (2026-06). Percorre strategy → analytic → log source só para atribuir data components. Não expõe o texto nem os `mutable_elements` do analytic.

    https://github.com/MHaggis/Security-Detections-MCP ; https://github.com/SigmaHQ/sigma-mcp-server ; https://github.com/timescale/rsigma

22. **As chaves de junção entre corpora já existem.** `[FATO]`
    - ID de técnica, normalizado pelo `attack-technique-redirects.json` da Elastic (desatualizado para o v20, ver T5 P2).
    - `atomic_guid` (Splunk) ↔ `auto_generated_guid` (Atomic Red Team, cujo `index.csv` tem 1.950 GUIDs e 353 técnicas e já usa as táticas `stealth` e `defense-impairment`).
    - Relação OSSEM-DM ↔ coluna "Relationship" do THP.
    - `connectorId`/`dataTypes` (Sentinel) ↔ CustomTables.
    - `mitre_components` (Splunk `data_sources/`) ↔ data component do ATT&CK.

    `[INFERÊNCIA]` Um catálogo compilado consegue juntar a cadeia sem LLM até a lista de queries candidatas por plataforma. O elo plataforma do banco → campo real continua sendo dado interno.

## 4. Padrões de empacotamento de conhecimento

Padrões observados, do mais barato ao mais estruturado. Cada um aponta onde aparece e o que a evidência de §3.1 diz dele. Nenhum é recomendação.

| # | Padrão | Forma | Exemplo real | Evidência de efeito |
|---|---|---|---|---|
| K1 | **Índice sempre carregado** | mapa curto (≤ 8 KB) em `AGENTS.md` que aponta para arquivos | Vercel (docs Next.js); `AGENTS.md` do harness roteando por alvo | 100% contra 53–79% das skills (achado 1) |
| K2 | **SKILL.md enxuto com ponteiro condicional** | gatilho explícito ("read X when Y"), um nível de profundidade, o mais importante no topo | `secops-hunt` "Mandatory Reference Module Lookup"; `datadog-api` "Read it when…"; `google-dorking` | o foco vence o exaustivo (achado 3); truncamento e compactação (achado 7) |
| K3 | **Reference por domínio ou por fonte** | um arquivo por plataforma, `log_type` ou tabela, com sumário e "quick search" por `grep` | BigQuery `reference/finance.md` (doc Anthropic); `secops-triage` por `log_type`; `osint-investigation` | `[DOC]` achado 6; T3 P5 |
| K4 | **Cartão de armadilhas** | tabela campo/tabela → sintoma (erro ou zero silencioso) → correção | security-investigator "Known Table Pitfalls"; guardrails UDM (`network.ip`); `@delegator.id` no Datadog | as armadilhas são a parte de maior retorno do guia LangChain (achado 5) |
| K5 | **Cartão de schema como dado** | YAML/JSON por fonte: campos, tipos, exemplo de log, versão do parser | Splunk `data_sources/*.yml`; Sentinel `CustomTables/*.json`; OSSEM-DD; Elastic `integration-schemas.json.gz` | a seleção de schema é o componente de maior peso no NL2KQL (achado 9) |
| K6 | **Cookbook com interpretação** | pergunta → query → como ler o resultado (zero, contagem baixa, ruído) → "data needed" | Elastic `threat-hunting` ("Zero rows does not mean clean"); `dd-audit` (pergunta → query → `jq`) | "at least one working example" (achado 3); exemplos canônicos (achado 10) |
| K7 | **Corpus de queries como dado validado** | TOML/YAML com `mitre`, `integration`/`data_source`, `query[]`, `notes`, validados por parser em CI | `elastic/hunting` (9 testes, parse ES\|QL); Sentinel (Kusto.Language); Splunk (`attack_data`) | queries de referência recuperadas por metadado: 88% executáveis (SQM, achado 9) |
| K8 | **Catálogo compilado + CLI estreita** | build determinístico → JSONL/SQLite com `source_commit` → subcomandos (`search --technique`, `view --query-only`) | `dorkctl`; `python -m hunting`; `contentctl` `dist/api` | determinístico, citável e testável (T5 P1); precedente local com 40 testes |
| K9 | **Grafo de junção** | arestas técnica → data component → evento → campo → regra, cada uma com fonte e versão | OSSEM-DM `relationships/`; ATT&CK v20 detection strategies; Summiting the Pyramid | nenhuma medição de efeito encontrada |
| K10 | **Registro de visibilidade da organização** | data component → produto, data de conexão, qualidade em 5 eixos | DeTT&CT `data-source-administration`; Sentinel `lastDataReceivedQuery` | nenhuma medição; responde "zero por cegueira" (T3, T4) |
| K11 | **Validador determinístico** | script que recusa query ou regra inválida, com mensagem verbosa | validador YARA-L do Google (sem teste); Kusto.Language; `validate_esql_query`; `dorkctl lint` | Query Refiner melhora 7 de 8 métricas (NL2KQL); "plan-validate-execute" (achado 6) |
| K12 | **MCP de schema ou de docs** | tools `search` → `fetch`, ou `get_table_schema`, sobre a fonte viva | Sentinel `search_tables`; `mcp-panther`; Datadog `documentation`; MS Learn; Google Developer Knowledge | doc crua por MCP sozinha: +10 pp, e o agente para na primeira página (achado 5); melhor como complemento |
| K13 | **Eval com e sem a skill** | `evals.json` (prompt, assertions) + `benchmark.json` (delta) + prompts de gatilho e de não-gatilho | agentskills.io; `skill-creator`; `trilwu/secskills` `trap_for` | ajuste de descrição melhorou 5 de 6 skills (achado 8) |

**Três exemplos de como os padrões se combinam nas melhores bases:**
- **Elastic:** K2 + K3 + K6 + K11. SKILL.md com ponteiros imperativos, references por versão, cookbook interpretado, descoberta de campos por `LIMIT 0`. O corpus de hunting à parte é K7 + K8.
- **security-investigator:** K1 (instruções sempre carregadas, 900 linhas) + K4 + K6 + K12. É o maior, e por isso viola o "focado vence exaustivo". Não há medição do efeito.
- **Splunk ESCU:** K5 + K7 + K8 + fixtures. Não tem SKILL.md nenhum: é conhecimento como dado, consumido por build e por MCP de terceiro (Security-Detections-MCP).

## 5. Implicações para os tickets dependentes

Os pontos abaixo são insumo. Nenhum deles decide pelo ticket.

### "Mapa de skills especializadas e sua profundidade"

- `[INFERÊNCIA]` A evidência pesa contra multiplicar skills: com 4 ou mais skills por tarefa o ganho cai para +5,9 pp, e a listagem de descrições tem orçamento de 1% da janela. Ela também pesa contra uma skill exaustiva ("Comprehensive": −2,9 pp). O ganho medido está em skills focadas, com 2–3 módulos e pelo menos um exemplo que funciona. O ticket precisa escolher onde fica a profundidade: no SKILL.md, nas references ou em dados com CLI.
- `[INFERÊNCIA]` "Profundidade" tem pelo menos três camadas separáveis, e as fontes públicas cobrem cada uma de um jeito:
  - **método** (árvore, hipótese, interpretação): fontes públicas boas (Google, Elastic, THP);
  - **sintaxe e particularidades da plataforma** (UDM, YARA-L, Lucene do Datadog): boa no Google, rasa no Datadog;
  - **conhecimento do ambiente do banco** (parsers, facets, fontes, retenção): não existe em fonte pública e é *encoded preference*.

  O mapa pode tratar as três como profundidades distintas, com donos e ritmos de atualização distintos.
- `[FATO]` Há lacunas de profundidade públicas que o banco teria de preencher: a sintaxe Datadog além de 6 linhas, Cloud SIEM do Datadog sem skill oficial, e Sublime/MQL como o único corpus de abuso de marca por e-mail.
- `[INFERÊNCIA]` A ativação varia por runtime (achado 4). Um mapa de skills para 4 runtimes precisa prever eval de ativação por runtime, ou um índice sempre carregado (K1) que reduza a dependência de ativação.
- `[INFERÊNCIA]` Os candidatos de fonte para vendorizar ou adaptar mudaram em relação a R3. Além de `google/skills`, entram `elastic/agent-skills` (Apache-2.0, cookbook interpretado) e o desenho em cinco etapas do THP `main` (data source antes da query). O `security-investigator` (MIT) é um bom molde de cartão de armadilhas, mas é específico de Sentinel.

### "Conhecimento especializado e como chega ao agente"

- `[INFERÊNCIA]` A evidência medida favorece **um índice curto sempre presente mais recuperação sob demanda** (K1 + K2/K3) sobre "deixar o modelo decidir invocar a skill" (achado 1). Favorece também **guia curado com armadilhas mais doc detalhada como complemento** sobre doc crua por MCP (achado 5). Isso refina o E5: a alternativa A (prosa) tem duas variantes com efeitos muito diferentes, sempre carregada ou sob decisão do modelo.
- `[INFERÊNCIA]` Para geração de consulta de SIEM, o trio cartão de schema (K5) + cookbook indexado por metadado (K6/K7) + validador (K11) tem respaldo em dois papers. Com isso, "catálogo + CLI" (E5-B) e "MCP de schema" (E5-C) não se excluem: o primeiro serve conhecimento estático versionado, o segundo o schema vivo do tenant.
- `[FATO]` Existe formato e CLI públicos prontos para o corpus de hunting (`elastic/hunting`) e para registrar visibilidade (DeTT&CT). Há também MCPs de detecção ativos (Security-Detections-MCP, sigma-mcp-server, rsigma). O ticket pode comparar construir o `detctl` × adotar ou estender um desses × um híbrido. A licença ELv2 das queries Elastic entra na pendência de licenças (W-14).
- `[INFERÊNCIA]` RAG vetorial continua sem evidência de ganho para este caso. Se for preciso busca textual, FTS/BM25 local cobre a maior parte do ganho medido em recuperação (achado 10).
- `[INFERÊNCIA]` Os limites do runtime (1.536 caracteres por descrição, 5.000 tokens por skill depois da compactação, nenhuma releitura automática) são restrições de projeto para o conhecimento que *precisa* ser seguido. O que é regra vai para hook, `check` ou CLI. O que é juízo vai para o topo do SKILL.md.

## 6. Limitações e pendências

- **A evidência de efetividade vem de fora da segurança e de poucos estudos.**
  - Vercel e LangChain são blogs com dados próprios e um domínio de código cada.
  - O SkillsBench é um benchmark único. Os números mudam entre a v1 (84/86 tarefas, +16,2 pp) e a v4 (87 tarefas, +16,6 pp), e as tabelas citadas são da v1.
  - NL2KQL e SQM medem geração de consulta, não um agente investigando. O SQM não tem ablação por componente e compara números entre papers.
  - Não encontrei medição de efeito de exemplo trabalhado × prosa, nem de cartão de schema × MCP de schema, em hunting.
- **Leitura parcial das bases.**
  - Não li a íntegra dos módulos `secops-hunt` 01, 03, 04 e 05 nem dos `secops-triage` além do 05.
  - Não li a doc oficial da sintaxe de busca do Datadog: escape e facet ficam sem confirmação `[DOC]`.
  - Não contei as hunting queries dentro de `Solutions/` do Sentinel por tabela.
  - A contagem de tools do Security-Detections-MCP vem do README.
  - O `dist/api` do `contentctl` não foi gerado, só lido no código.
  - SigmaHQ (taxonomia de logsource) e ASIM do Sentinel (sucessor do OSSEM-CDM) ficaram fora.
- **Verificação.** Os achados 11–22 vieram de dois sub-pesquisadores com o mesmo método. Conferi por amostragem a linha "Zero rows" e o `LIMIT 0` da Elastic, o `IpAddress` do security-investigator, o `validate_esql_query` da Elastic e a licença e a data do sigma-mcp-server. O resto não foi reconferido linha a linha.
- **Nenhuma medição no próprio harness.** Não há eval de ativação das 5 skills atuais nem baseline com e sem skill nos 4 runtimes. Toda afirmação sobre como *este* harness se comportaria é `[INFERÊNCIA]`.
- **Pendências para outra rodada:**
  - medir a ativação das skills atuais por runtime;
  - verificar se o Google Developer Knowledge MCP indexa a doc de UDM e YARA-L;
  - auditar a licença e a qualidade linha a linha de `elastic/hunting` e do Sentinel Hunting antes de qualquer compilação (liga com W-14);
  - mapear OSSEM-DM (modelo antigo de data components) para as detection strategies do ATT&CK v20.1.
