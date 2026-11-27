# T3 — Google Security Operations (Chronicle) e Datadog como fontes de hunting (frente R6)

Data: 2026-11-27. Etapa de Discovery. **Sem acesso a nenhuma instância**: nenhuma query foi executada, nenhum MCP foi conectado. Tudo o que está aqui veio de documentação oficial (lida em 2026-11-27), do código clonado em `scratchpad/clones/` (só inspeção estática) e do repositório CTI. Quando a fonte é a documentação, o rótulo é `[DOC]`, mesmo quando a documentação é do dono da plataforma.

Pesquisa anterior: `docs/research/threat-hunting-benchmark/` não analisou Google SecOps, `google/mcp-security` nem Datadog (busca por `chronicle|secops|datadog|mcp-security` em `07-research-coverage.md` sem resultado). As menções são laterais: `projects/D08.md` §5.9 avaliou um pack YARA-L de terceiros (6 de 10 regras com escape de regex quebrado) e `projects/D03.md` lista `datadog` e `secops` como backends do sigma-cli. Este relatório é **trabalho novo**, não delta. O delta em relação a `reviews/telemetry-review.md` está no uso do "contrato mínimo de execução de query" daquela revisão (§7, nove elementos) como régua para os servidores daqui (§3.2.3 e §3.3.8).

---

## 1. Síntese para consolidação

### 1.1 Achados que mais importam

1. **As duas plataformas já oferecem MCP remoto oficial com read-only imposto no servidor, e isso muda a pergunta de "construir ou adotar".** O Google publica 70 tools em `chronicle.<região>.rep.googleapis.com/mcp`, cada uma com *Tool Annotations* (`Read Only Hint`, `Destructive Hint`) e autorização por IAM `[DOC]`. O Datadog publica 478 tools em `mcp.<site>/v1/mcp`, com a configuração de organização "MCP Write Access" **desligada por padrão**, a permissão `mcp_read` separada de `mcp_write` e scopes OAuth por cliente `[DOC]`. Nas duas, o read-only pode ser garantido por quem é dono da API, e não só pelo `scripts/guard.py`. `[INFERÊNCIA]` Ressalva: a página do Google exige `roles/chronicle.admin` e `roles/chronicle.soarAdmin` para o MCP remoto, e um custom role só de leitura ainda precisa ser provado. `[DOC]` `[HIPÓTESE]`

2. **O MCP local do Google (`google/mcp-security`, servidor `secops`) não serve como está para um banco.** Ele tem 70 tools sem nenhuma anotação nem modo read-only, mistura `search_udm` com `delete_feed`, `generate_feed_secret` e `ingest_raw_log`, e **aponta por padrão para um tenant que não é do operador** (`DEFAULT_PROJECT_ID='725716774503'`, `DEFAULT_CUSTOMER_ID='c3c6260c…'` em `server/secops/secops_mcp/server.py`). Além disso, o modelo escolhe `project_id`/`customer_id`/`region` a cada chamada. `[FATO]`

3. **"Zero resultados" tem 21 causas de plataforma documentadas que não são ausência de atividade** (§3.6, Z1–Z21). As mais traiçoeiras: no SecOps, o *Run Test* usa dados reconciliados e pode mostrar "No Results" para alertas que dispararam ao vivo; o enriquecimento (GeoIP, WHOIS) pode faltar na primeira passada; o IOC matching só olha campos específicos, que variam por pacote (10 no Enterprise, 17 no Enterprise Plus), e não faz match automático de URL; o Data RBAC limita o que o usuário vê. No Datadog, log excluído por filtro de índice ou além da cota diária não é indexado; log Flex fica fora da busca se o toggle não for ligado; e a API devolve `meta.status: timeout` ou o warning *"One or several indexes are missing or invalid, results hold data from the other indexes"* com HTTP 200. `[DOC]`

4. **Nenhum MCP examinado tipa o zero.** No G1, o resultado vazio e o erro têm o mesmo envelope (`{'error':…, 'events': []}`, `total_rows: 0`). O `export_udm_search_csv` devolve a string `"No results found"`. O MCP comunitário do Datadog (`winor30/mcp-server-datadog`) descarta `meta` inteiro, então `status: timeout` e os warnings de índice nunca chegam ao modelo. O elemento 5 do contrato da revisão de telemetria ("zero confirmado × não varrido") fica **não atendido** nos dois ecossistemas. `[FATO]`

5. **Validação antes de executar existe nas duas APIs, mas não chega inteira ao modelo.** O SecOps tem `:validateQuery` (dialeto `DIALECT_UDM_SEARCH`, devolve `isValid`, `queryType`, `validationMessage`), implementado no SDK (`google/secops-wrapper`, `chronicle/validate.py`), mas **nem o MCP local nem o remoto expõem** essa validação para queries de busca. Os dois só validam *regras* (`validate_rule`). O Datadog tem `validate_datadog_monitor`, `get_datadog_security_detection_rules_schema` e unit test de regra, mas nenhum validador da *query de busca de logs*. `[FATO]` + `[DOC]`

6. **Agregação é onde as contas mentem em silêncio.** No SecOps, a desaninhação (*unnesting*) de campos repetidos infla `count`, `sum` e `array`, e campos repetidos aninhados produzem produto cartesiano. A documentação manda usar `count_distinct`/`array_distinct` (*YARA-L known issues*). As variáveis de `match:` vêm em minúsculas em busca case-insensitive. O `get_stats` do MCP local tem `max_values=60` e o SDK não devolve sinal de truncamento para stats. No Datadog, `group_by` **exige facet**, o limite é de 10.000 buckets (produto entre facets) e o DDSQL usa por padrão a janela global de **1 hora** quando não se passa tempo. `[DOC]` + `[FATO]`

7. **O schema efetivo é descoberto de formas diferentes nas duas plataformas.** No SecOps, o schema é fixo (UDM) e a dúvida é *quais campos o parser preencheu* para cada `log_type`. A descoberta passa por stats sobre `metadata.log_type`/`metadata.event_type`, `find_udm_field_values` (valores, não campos) e Raw Log Search com `parsed = false`. No Datadog, cada aplicação tem atributos próprios, e o MCP oficial tem a única ferramenta de descoberta por frequência do corpus inteiro: `ddsql_schema_search_unstructured_fields`, que *"searches and ranks fields for unstructured DDSQL sources, such as logs… sorted by frequency"*. `[DOC]` `[INFERÊNCIA]`

8. **Retro-hunt existe nas duas, com custo operacional que um agente não deve disparar sozinho.** O retrohunt do SecOps exige regra **criada** (escrita), roda no máximo 3 por tenant a 1 QPS e, se a regra tiver alerta ligado, *"creates a SOAR alert for every detection found"*. O equivalente do Datadog é o *historical job* de Cloud SIEM, que gera *lightweight signals*. A alternativa ad hoc sem escrita no SecOps é `test_rule`/`legacyRunTestRule` (máx. 10.000 resultados, 3 QPM), que está no MCP local e **não** está no remoto. `[DOC]` + `[FATO]`

9. **O conteúdo de referência mais útil para queries reais é o `chronicle/detection-rules`** (Apache-2.0, 953 `.yaral`, push em 2026-11-19), com regras de password spray, certutil, DNS para domínio recém-criado via WHOIS, prevalência e first-seen. Ele também tem defeitos: `network_connection_first_seen_in_past_day.yaral` exclui `10.0.0.0/24` e `172.16.0.0/20` em vez de `/8` e `/12`, e `rw_windows_password_spray_T1110_003.yaral` declara `$user_login_threshold = 10` sem usá-lo. Copiar regra oficial sem revisar transfere o bug junto. `[FATO]`

10. **O harness atual tem lacunas estruturais para receber qualquer uma dessas fontes.** O `scripts/policy.json` é uma lista de negação e de pedido de aprovação por nome de tool, com `pass` como padrão (`scripts/guard.py::decide`). Um servidor de 70 ou 478 tools que ganha tools novas a cada release passaria tudo que não estivesse listado. O `require_args` só testa pertencimento a um conjunto de valores (`args.get(arg) not in allowed`) e não sabe limitar janela de tempo, `max_events` ou número de chamadas. `[FATO]`

### 1.2 Padrões reutilizáveis (independentes de produto)

- **P1. Validar → estimar → executar → tipar.** O SecOps oferece `:validateQuery` e devolve `queryType`; o Datadog devolve `meta.status`/`warnings`. Um wrapper próprio pode fazer, nesta ordem: validação server-side, checagem de janela contra os limites por tipo de query (tabela em §3.1.9), execução e classificação do resultado em `achado | zero_confirmado | zero_inconclusivo(motivo) | parcial(motivo) | erro`. `[OPORTUNIDADE]`
- **P2. Probe de cobertura antes da hipótese.** Antes de afirmar que algo está ausente, uma query barata confirma que a fonte existe na janela, por exemplo stats por `metadata.log_type` e `metadata.event_type` no SecOps ou `list_datadog_log_indexes` + aggregate por `source` no Datadog. Sem fonte, o resultado é *inconclusivo*, como o harness já trata dorks. `[OPORTUNIDADE]`
- **P3. Anotação MCP como entrada do guard.** O Google publica `Read Only Hint`/`Destructive Hint` por tool. Um guard pode gerar uma *allowlist* das tools read-only a partir dessas anotações em vez de manter uma denylist à mão. `[OPORTUNIDADE]` Trade-off: a anotação é declarada pelo servidor e não prova comportamento.
- **P4. Eco da query efetiva.** NL→UDM só é auditável se a query traduzida for gravada na evidência (`search_security_events` já devolve `udm_query`). O mesmo vale para as queries do Datadog geradas pelo Bits. `[FATO]` + `[OPORTUNIDADE]`
- **P5. Conhecimento de schema por fonte de log, não por plataforma.** Hunting em SecOps falha mais por "o parser deste `log_type` não preenche `target.user.userid`" do que por erro de sintaxe. Uma reference por fonte (campos preenchidos, `event_type` gerados, quirks), versionada e mantida pela organização, é o equivalente portátil dos `data_sources/*.yml` do Splunk analisados em `projects/D05.md`. `[INFERÊNCIA]`
- **P6. Orçamento explícito por caso.** As duas plataformas têm cota por hora ou por burst (SecOps: 2.000 queries/h por API e 120 stats/h; Datadog MCP: 50 chamadas por 10 s) `[DOC]`. Um contador por caso no wrapper ou no hook evita que um agente em loop "broaden query" esgote a cota do SOC. `[OPORTUNIDADE]`

### 1.3 Lacunas comprovadas do harness atual

- Nenhum MCP, skill ou script referencia SIEM, UDM, YARA-L, Datadog ou query language (`grep -ril "chronicle|secops|datadog|yara-l|udm"` em `.agents/skills`, `scripts`, `.mcp.json`, `AGENTS.md`, `docs/ROADMAP.md` vazio; `.mcp.json` tem 9 servidores de enriquecimento externo). `[FATO]`
- O guard não sabe expressar allowlist, limite numérico nem orçamento (`scripts/guard.py` linhas 30–47). `[FATO]`
- O caso (`evidence-log.md`) não tem campo para a query executada, a janela, o tenant/índice e o status de completude, que são exatamente o que distingue "zero" de "não varrido". `[INFERÊNCIA]` (o template não foi alterado nem lido a fundo nesta frente)
- O harness já trata zero resultados de dork como *inconclusivo* (`AGENTS.md`, Regras de engajamento). A regra existe e **pode ser estendida** a SIEM sem conceito novo. `[FATO]`

### 1.4 Oportunidades (com trade-off)

| # | Oportunidade | Ganho | Custo / risco |
|---|---|---|---|
| O1 | Usar os MCPs **remotos** oficiais (SecOps e Datadog), com read-only imposto por IAM/RBAC e allowlist no guard | Sem processo local nem segredo; autorização no dono da API; audit log nativo (Cloud Audit Logs / Datadog Audit Trail) | Os dois são serviços em evolução, sem limites estáveis publicados. No SecOps faltam stats, retrohunt e `test_rule`. No Datadog, `execute_code` (JS em sandbox com API read-only) fica no toolset `core` padrão e precisa de decisão explícita. Exige conta GCP com ADC no posto do analista |
| O2 | Escrever um **wrapper read-only próprio e pequeno** sobre o SDK `secops` e a API v2 de logs do Datadog, com P1+P2+P6 | Contrato de 9 elementos atendido de propósito; zero tipado; query e janela gravadas no caso | Código a manter e acompanhar a v1alpha do Chronicle; credencial de SA no posto; duplica parte do MCP oficial |
| O3 | Híbrido: MCP remoto para leitura exploratória mais o wrapper só para a execução que vira **evidência** | Ergonomia do oficial; rigor onde a afirmação entra no relatório | Duas superfícies e duas trilhas de auditoria |
| O4 | Skill `siem-hunt` com references por plataforma (UDM nouns, YARA-L stats, Datadog atributo/facet/tag, tabela de limites, taxonomia do zero) e references por `log_type`/`source` mantidas pela organização | Barato; portável entre os 4 agentes; ataca a principal causa de falso negativo (campo errado) | Envelhece; references por fonte exigem quem conheça os parsers do banco |
| O5 | Allowlist gerada das anotações MCP (`Read Only Hint`) em `scripts/policy.json` + `sync-agents.py` | Fail-closed para tools novas | Muda a semântica do guard (hoje `pass` por padrão); depende da veracidade da anotação |

---

## 2. Entradas de catálogo

IDs desta frente: G1 a G6 (Google), D1 a D6 (Datadog).

### G1 — google/mcp-security · servidor `secops` local (google-secops-mcp)
- Categoria: MCP server (integração) · https://github.com/google/mcp-security (subdir `server/secops/`) · ok · Apache-2.0 · último commit 2026-11-20 (`7dceed2`), não arquivado, ~548 stars, commits semanais (ex.: `feat(secops): add get_stats aggregation tool` em 2026-11-10).
- Finalidade: expor a API do Chronicle (via SDK `secops`, `server/secops/pyproject.toml` exige `secops>=0.35.1`) como tools MCP stdio para Gemini CLI, Claude Code e afins.
- Maturidade: média. Mantido pelo Google e ativo, mas é um *wrapper fino* do SDK: nenhuma tool tem anotação MCP, nada separa leitura de escrita, e a maior parte da lógica é formatação de resposta. `[FATO]` `grep annotations|readOnlyHint` em `secops_mcp/tools/` não retorna nada.
- Funcionalidades verificadas:
  - 70 tools registradas com `@server.tool()` em 18 módulos de `secops_mcp/tools/` (contagem por `grep -c`). Incluem leitura (`search_udm`, `get_stats`, `search_security_events`, `lookup_entity`, `get_ioc_matches`, `find_udm_field_values`, `export_udm_search_csv`, `get_rule_detections`, `test_rule`, `validate_rule`, `get_retrohunt`, `list_curated_rules`…) e escrita/admin (`create_feed`, `delete_feed`, `generate_feed_secret`, `ingest_raw_log`, `ingest_udm_events`, `create_parser`, `activate_parser`, `create_rule`, `update_rule`, `create_retrohunt`, `delete_watchlist`, `delete_data_table_rows`, `update_curated_rule_set_deployment`, `create_rule_exclusion`, `do_update_security_alert`…). `[FATO]` IMPLEMENTED.
  - **Sem modo read-only.** Nenhuma variável de ambiente ou flag filtra tools; `grep os.environ|getenv|READ_ONLY` em `tools/` não acha nada. O único filtro existe no *cliente*: `extensions/google-secops/skills/setup-antigravity/mcp_config.template.json` usa `disabledTools` para montar dois perfis (`remote-secops-investigate` e `remote-secops-admin`). `[FATO]` Filtro do cliente não é autorização (regra N1 de `docs/research/threat-hunting-benchmark/reviews/telemetry-review.md` §7). `[INFERÊNCIA]`
  - **Tenant padrão embutido.** `secops_mcp/server.py` define `DEFAULT_PROJECT_ID = os.environ.get('CHRONICLE_PROJECT_ID', '725716774503')` e `DEFAULT_CUSTOMER_ID = ... 'c3c6260c1c9340dcbbb802603bbf9636'`. Sem as variáveis, o servidor aponta para um tenant que não é do operador, e cada tool ainda aceita `project_id`/`customer_id`/`region` como argumento do modelo. `[FATO]` O modelo escolhe o tenant por chamada. `[INFERÊNCIA]`
  - `search_udm` (`tools/search.py`): janela por `hours_back=24` ou ISO 8601; `max_events: int | None = None` repassado ao SDK; devolve o dict do SDK. `[FATO]` IMPLEMENTED.
  - `get_stats` (`tools/stats.py`, novo em 2026-11-10): executa query YARA-L com `match:`/`outcome:` no mesmo endpoint `:udmSearch`; `max_values=60`, `timeout=120`; docstring traz 11 funções de agregação e a nota *"Statistical query results are available two hours after ingestion."* `[FATO]` IMPLEMENTED.
  - `search_security_events` (`tools/security_events.py`): NL → UDM via `chronicle.translate_nl_to_udm(text)` e devolve `udm_query` junto com os eventos, o que ecoa a query efetivamente executada (elemento 6 do contrato da revisão de telemetria, parcial). A docstring ensina a iterar em zero resultados ("broaden"), com exemplo em que `USER_LOGIN user=` dá 0 e `email=` dá 6. `[FATO]` IMPLEMENTED.
  - `export_udm_search_csv` (`tools/udm_search.py`): repassa `queryValidationErrors`, `runtimeErrors` e `failureCsvFieldValidations` do backend; em resultado vazio devolve a string `"No results found"`. `[FATO]`
  - `find_udm_field_values`: autocomplete de valores ingeridos (descoberta de valores, não de schema). `[FATO]` IMPLEMENTED.
  - `test_rule` (`tools/security_rules.py`): roda YARA-L ad hoc sobre histórico (`hours_back=168`, `max_results=100`), sem criar a regra; janela arredondada para o início da hora; avisa `"Results limited to N detections (may have more)"` quando atinge o teto. `[FATO]` IMPLEMENTED.
  - `validate_rule`: compila YARA-L e devolve linha/coluna do erro. `[FATO]` IMPLEMENTED. Não há tool para validar **query de busca UDM**, embora o SDK tenha `validate_query` (`:validateQuery`, ver G3). `[FATO]` lacuna.
  - `create_retrohunt`/`get_retrohunt`: exigem `rule_id` de regra **já criada** (escrita); devolvem `operation_id` e nota *"may take minutes to hours"*. `[FATO]` IMPLEMENTED.
  - `lookup_entity`: formata `summarize_entity` em texto; trunca entidades relacionadas a 5 dizendo quantas omitiu, e de prevalência só informa `"Prevalence Information Available"`, sem os números. `[FATO]` PARTIAL.
  - `get_threat_intel` (`tools/threat_intel.py`): chama `chronicle.gemini(query)`, ou seja, devolve **resposta de LLM**, não dado. `[FATO]`
  - Busca em **raw logs** não é exposta, embora o SDK tenha `search_raw_logs` (G3). `[FATO]` lacuna.
- Arquivos relevantes: `server/secops/secops_mcp/server.py`, `utils.py`, `tools/search.py`, `tools/stats.py`, `tools/security_events.py`, `tools/udm_search.py`, `tools/entity_lookup.py`, `tools/ioc_matches.py`, `tools/security_rules.py` (1.426 linhas), `tools/threat_intel.py`, `tests/test_secops_output_schemas_unit.py`, `tests/test_secops_mcp.py` (integração; precisa de `tests/config.json` com tenant real).
- Padrões identificados: docstring como manual operacional ("Workflow Integration", "Next Steps", "Troubleshooting"); eco da query traduzida; tools de agregação separadas de tools de evento; teste de regra sem deploy.
- Pontos fortes: cobertura ampla da API; docstrings com sintaxe real de YARA-L stats; `test_rule` permite validar semântica sem escrita.
- Limitações: sem read-only nem anotações; tenant default de terceiro; envelope de erro com mesmo formato do resultado vazio (`{'error':…, 'events': []}`, `total_rows: 0`); nenhum orçamento de chamadas; sem validação de query de busca; sem raw log search.
- Aplicabilidade ao harness: alta como **referência** do que a API permite, baixa como servidor a adotar sem filtro. Adotar exigiria negar ~30 tools em `scripts/policy.json` e fixar tenant por ambiente. `[OPORTUNIDADE]`
- Cobertura desta análise: lido a fundo (`server.py`, `utils.py`, 8 módulos de tools de leitura e as partes relevantes de `security_rules.py`); módulos de admin (feed, parser, data table, watchlist) só enumerados. Não executado.

### G2 — Google SecOps remote MCP server (gerenciado, `chronicle.<região>.rep.googleapis.com/mcp`)
- Categoria: MCP server remoto (integração, serviço gerenciado) · https://docs.cloud.google.com/chronicle/docs/secops/use-google-secops-mcp e referência https://docs.cloud.google.com/chronicle/docs/reference/mcp · ok · proprietário (Google Cloud) · referência consultada em 2026-11-27.
- Finalidade: o mesmo papel do G1, como serviço do Google Cloud com IAM, Model Armor e audit log, sem processo local. `[DOC]`
- Maturidade: GA ou preview **não declarado** na página de uso `[DOC]`; habilitado com `gcloud beta services mcp enable chronicle.googleapis.com/mcp` (`docs/remote_server.md` do repo G1). `[FATO]`
- Funcionalidades verificadas (todas `[DOC]`, extraídas das páginas `tools_list/<tool>.md.txt` em 2026-11-27):
  - **70 tools.** A página de cada tool publica *Tool Annotations*. Read-only: `udm_search`, `translate_udm_query`, `summarize_entity`, `get_ioc_match`, `validate_rule`, `list_rule_detections`, `list_rules`, `get_rule`, `list_rule_errors`, `list_security_alerts`, `get_security_alert`, `list_log_types`, `list_parsers`, `get_parser`, `list_data_tables`, `list_data_table_rows`, `get_reference_list`, `list_feeds`, `get_feed`, `get_operation`, `search_entity`, `list_cases`, `get_case`, `list_case_alerts`, `get_case_alert`, `list_case_comments`, `list_involved_entities`, `get_involved_entity`, `list_connector_events`, `get_connector_event`, `fetch_alert_data`, `fetch_enrichment_actions`, `get_alert_latest_investigation`, `get_investigation_by_id`, `get_agent_settings`, `list_integrations`, `list_integration_instances`, `list_integration_actions`, `list_playbooks`, `list_playbook_instances`, e os geradores `generate_rules`, `generate_threat_detection_opportunity`, `generate_synthetic_events`, `evaluate_rule_coverage`, `evaluate_rule_coverage_long_running`. Destrutivas: `execute_actions`, `execute_manual_action`, `execute_bulk_close_case`, `delete_feed`, `disable_feed`, `delete_data_table_row`, `generate_feed_secret`. Escrita não destrutiva: `create_rule`, `create_feed`, `update_feed`, `enable_feed`, `create_parser`, `activate_parser`, `deactivate_parser`, `run_parser`, `import_logs`, `create_reference_list`, `update_reference_list`, `create_data_table`, `add_rows_to_data_table`, `update_case`, `update_case_alert`, `update_security_alert`, `create_case_comment`, `trigger_investigation`.
  - `udm_search`: `maxEvents` *"Defaults to 100. Max 10000."*; saída com `moreDataAvailable` (*"Too many events matched the search criterion, some results have been omitted"*); limitação declarada: *"non-streaming API… Queries spanning more than approximately one month may not complete successfully."* Exige tempos absolutos ISO 8601.
  - NL search em **duas etapas** (`translate_udm_query` → `udm_search`), com `message` de aviso da tradução e `time_range` sugerido.
  - **Ausentes** no remoto em relação ao G1: stats/agregação, retrohunt, `test_rule`, raw log search, export CSV, `find_udm_field_values` (lista de nomes de 2026-11-27). Para agregar via remoto não há tool dedicada. `[DOC]` + `[INFERÊNCIA]`
  - Pipeline de engenharia de detecção com LLM: `generate_threat_detection_opportunity` → `generate_synthetic_events` → `evaluate_rule_coverage` → `generate_rules`. A própria doc do TDO diz: *"generated from user-supplied input via an LLM. It should be treated as untrusted… ensure there is a strict validation process or a human-in-the-loop review"*.
  - IAM: papéis exigidos na página de uso: `roles/mcp.toolUser` **e** `roles/chronicle.admin` **e** `roles/chronicle.soarAdmin`, com "custom roles" opcionais; o escopo OAuth é `.../auth/chronicle`; `tools/list` dispensa autenticação; Workforce Identity Federation do SecOps **não** autentica no MCP. `[DOC]`
  - Model Armor opcional (`INSPECT_AND_BLOCK`), com o aviso de que o logging dele grava o payload inteiro; Org Policy `gcp.managed.allowedMCPServices`; Cloud Audit Logs. `[DOC]`
- Arquivos relevantes: `docs/remote_server.md`, `extensions/google-secops/TOOL_MAPPING.md` e `gemini-extension.json` no repo G1 (URL default `https://chronicle.us.rep.googleapis.com/mcp`).
- Padrões identificados: **anotações MCP por tool** (read-only/destructive/idempotent) publicadas por quem é dono da API; separação por IAM no servidor; tool de geração marcada como não confiável na própria descrição.
- Pontos fortes: autorização no servidor (IAM), anotações utilizáveis por um hook, sem segredo local (ADC).
- Limitações: papéis de admin documentados como requisito, o que contraria menor privilégio até que se prove um custom role só com leitura; não há stats nem retrohunt; transporte não streaming limita a ~1 mês; cotas não documentadas na página.
- Aplicabilidade ao harness: alta. É o único caminho em que *read-only* pode ser imposto por IAM e não só pelo `guard.py`. `[OPORTUNIDADE]` Trade-off: exige conta GCP com ADC no posto do analista e depende de um serviço sem SLA publicado. `[INFERÊNCIA]`
- Cobertura desta análise: lista e anotações das 70 tools (`.md.txt` oficiais) e descrições de `udm_search`, `translate_udm_query`, `summarize_entity`, `get_ioc_match`, `validate_rule`, `list_rule_detections` e as quatro tools de geração e cobertura. Não invocado.

### G3 — google/secops-wrapper (SDK Python `secops` + CLI `secops`)
- Categoria: biblioteca + CLI · https://github.com/google/secops-wrapper · ok · Apache-2.0 · último push 2026-09-30, versão `0.44.1` (`pyproject.toml`), ~95 stars, não arquivado.
- Finalidade: cliente Python oficial da Chronicle API (v1alpha + legados), usado pelo G1. `[FATO]`
- Maturidade: alta para leitura (cobertura ampla, CHANGELOG versionado); a semântica de alguns campos de retorno engana (ver abaixo).
- Funcionalidades verificadas:
  - `chronicle/search.py::search_udm`: `GET :udmSearch` (v1alpha) com `limit=max_events` (default 10000), `timeout=30`; `case_insensitive` e `max_attempts` **ignorados** (`_ = (case_insensitive, max_attempts)`). Devolve `{"events", "total_events": len(events), "more_data_available"}`. `[FATO]` Então **`total_events` é a contagem devolvida, não o total que casou**. A docstring de `search_security_events` no G1 diz o contrário (*"total number of events matching the query (may exceed max_events)"*). `[FATO]` Divergência entre G1 e G3.
  - `chronicle/stats.py::get_stats`: mesmo endpoint, `limit=max_values` (default 60). `process_stats_results` devolve `total_rows=0` quando falta `results`, e lança `APIError("No stats found in response")` quando falta `stats`. Nenhum sinal de truncamento: não há `moreDataAvailable` em stats. `[FATO]`
  - `chronicle/validate.py::validate_query`: `GET :validateQuery` com `dialect=DIALECT_UDM_SEARCH`; devolve `isValid`, `queryType` (`QUERY_TYPE_UDM_QUERY` / `QUERY_TYPE_STATS_QUERY`), `validationMessage`; troca `!` por `!`. `[FATO]` É o **validador de query antes de executar** que a pergunta do prompt pede. IMPLEMENTED no SDK, não exposto no G1.
  - `chronicle/log_search.py::search_raw_logs`: `POST :searchRawLogs` com `baselineQuery`, `snapshotQuery`, `logTypes`, `caseSensitive`, `pageSize`. `[FATO]` IMPLEMENTED.
  - `chronicle/rule.py::run_rule_test`: endpoint streaming `legacy:legacyRunTestRule`, `max_results` default 100, máx. 10000, `timeout=300`. `[FATO]`
  - `chronicle/udm_search.py`: `fetch_udm_search_csv`, `find_udm_field_values`, `fetch_udm_search_view`. `chronicle/nl_search.py::translate_nl_to_udm`. `chronicle/dashboard.py` e `cli/commands/dashboard_query.py` (consultas de dashboard nativo). `[FATO]`
  - `auth.py::RetryConfig`: retry em 429 e 5xx com `backoff_factor=0.3`. `[FATO]` Não há orçamento por sessão.
  - CLI (`CLI.md`): `secops search --query … --time-window 24 [--csv]`, `secops search raw-logs`, `secops stats`, `secops udm-search-view`, `secops search udm-field-values`. `[FATO]` (documentado no repo, não executado).
- Arquivos relevantes: `src/secops/chronicle/{search,stats,validate,log_search,udm_search,nl_search,rule,ioc,entity}.py`, `src/secops/auth.py`, `src/secops/chronicle/utils/request_utils.py`, `CLI.md`, `api_module_mapping.md`.
- Padrões identificados: um único endpoint (`:udmSearch`) para busca e agregação, distinguidos pelo tipo de query; validação server-side barata (`:validateQuery`) separada da execução.
- Pontos fortes: dá a base para um wrapper próprio pequeno, com só as funções de leitura.
- Limitações: nomes de campo enganosos (`total_events`); parâmetros legados ignorados em silêncio; sem orçamento.
- Aplicabilidade ao harness: alta como **base de um wrapper read-only próprio** (validar → executar → tipar o zero). `[OPORTUNIDADE]` Custo: manter um servidor, acompanhar a v1alpha e autenticar com SA ou ADC.
- Cobertura desta análise: lidos `search.py`, `stats.py`, `validate.py`, `log_search.py`, os trechos de `client.py`, `rule.py::run_rule_test`, `auth.py` (retry) e o índice do `CLI.md`. Módulos de SOAR e ingestão não lidos.

### G4 — google/mcp-security · extensão `google-secops` (skills hunt/triage/investigate)
- Categoria: skills (conteúdo de procedimento) · `extensions/google-secops/` no repo G1 · ok · Apache-2.0 · `gemini-extension.json` versão `1.0.0`.
- Finalidade: skills no formato agentskills.io para Gemini CLI/Antigravity, que dizem preferir o MCP remoto e cair para o local. `[FATO]`
- Maturidade: baixa a média. São procedimentos curtos (`skills/hunt/SKILL.md` com 87 linhas) que citam runbooks `rules_bank/run_books/` **inexistentes** no repo (`find -name rules_bank` vazio; citados em `GEMINI.md`). `[FATO]`
- Funcionalidades verificadas:
  - `skills/hunt/SKILL.md`: dois procedimentos ("Proactive Threat Hunting based on GTI Campaign/Actor", "Guided TTP Hunt"), com queries de IOC por tipo, por exemplo IP: `principal.ip = "IOC" OR target.ip = "IOC" OR network.ip = "IOC"` e domínio: `principal.hostname = "IOC" OR target.hostname = "IOC" OR network.dns.questions.name = "IOC"`. Laço: *"If too noisy, add filters. If no results, broaden query."* `[FATO]` DOCUMENTED ONLY (procedimento).
  - `TOOL_MAPPING.md`: tabela local × remoto por capacidade (por exemplo NL search: remoto em 2 passos, local em 1). `[FATO]`
  - `skills/investigate/SKILL.md`: matriz de severidade e queries por hash (`principal.process.file.sha256 = "FILE_HASH"`). `[FATO]`
- Padrões identificados: skill "adaptativa" que descobre as tools disponíveis e escolhe entre remoto e local por tabela; regra de iteração em zero resultados.
- Limitações: "If no results, broaden query" trata zero como erro de query, sem registrar cobertura, janela, latência nem inconclusivo; nenhum critério de parada nem orçamento.
- Aplicabilidade ao harness: baixa como conteúdo (o `dork-threat-hunt` do harness já é mais rigoroso em evidência e lacunas); a tabela local × remoto é um padrão útil. `[INFERÊNCIA]`
- Cobertura desta análise: lidos `GEMINI.md`, `TOOL_MAPPING.md`, `skills/hunt/SKILL.md`, metade de `skills/investigate/SKILL.md` e `mcp_config.template.json`; `triage` e os setups não lidos.

### G5 — chronicle/detection-rules (corpus de regras YARA-L)
- Categoria: corpus de detecção (conteúdo) · https://github.com/chronicle/detection-rules · ok · Apache-2.0 · push 2026-11-19, não arquivado.
- Finalidade: regras YARA-L 2.0 da comunidade e do "Google Cloud Security" para Google SecOps, dashboards de exemplo e um `tools/content_manager` para gerir regras, data tables e reference lists por API. `[FATO]`
- Maturidade: média. Volume alto (953 arquivos `.yaral`, `find -name '*.yaral' | wc -l`), metadados ricos (`rule_id`, `tactic`, `technique`, `data_source`) e um diretório `_deprecated/` separado. Não há teste de regra no repositório (nenhum dataset de eventos acompanha as regras). `[FATO]`
- Funcionalidades verificadas:
  - `rules/community/microsoft/windows/rw_windows_password_spray_T1110_003.yaral`: `USER_LOGIN` + `vendor_name = "Microsoft"` + `security_result.action = "BLOCK"`, `match: $hostname over 30m`, `condition: #user > 10`. Declara `$user_login_threshold = 10` no `outcome:` sem usá-lo na condição. `[FATO]`
  - `rules/community/threat_intel/dns_query_to_recently_created_domain.yaral`: junta `NETWORK_DNS` com o entity graph WHOIS (`$whois.graph.metadata.vendor_name = "WHOIS"`, `2592000 > timestamp.current_seconds() - $whois.graph.entity.domain.creation_time.seconds`). `[FATO]`
  - `rules/community/microsoft/windows/suspicious_download_via_certutil_exe.yaral`: port de Sigma (`sigma_uuid` no `meta`), com `re.regex(... \\certutil\.exe$) nocase` e `strings.contains(strings.to_lower(command_line), "urlcache ")`. O `$risk_score` usa os literais `"user"`/`"hostname"`, um resíduo de template que nunca casa. `[FATO]`
  - `rules/community/threat_intel/network_connection_first_seen_in_past_day.yaral`: `DERIVED_CONTEXT` com `first_seen_time`. A exclusão de RFC1918 está **errada**: `not net.ip_in_range_cidr(..., "10.0.0.0/24")` e `"172.16.0.0/20"`, onde deveria ser `/8` e `/12`. `[FATO]` O efeito é que IPs internos fora desses prefixos estreitos viram "first seen externos". `[INFERÊNCIA]`
  - `rules/community/threat_intel/network_http_low_prevalence_domain_access.yaral`: prevalência (`graph.entity.domain.prevalence.rolling_max <= 3`, `day_count = 10`). `[FATO]`
  - `rules/community/gcp/gcp_service_account_key_used_from_multiple_countries.yaral` e `rules/community/authentication/geoip_user_login_from_multiple_states_or_countries.yaral`: GeoIP enriquecido (`principal.ip_geo_artifact.location.country_or_region`) com `count_distinct` no `outcome`. `[FATO]`
- Padrões identificados: o `outcome:` como contexto de triagem (`array_distinct` de 10 a 20 campos); o join com entity graph como enriquecimento no momento da detecção; o `meta` com `data_source` em texto livre.
- Pontos fortes: queries reais, escritas por quem conhece o UDM; dão bons modelos de hipótese.
- Limitações: bugs semânticos que compilam (CIDR, limiar não usado, resíduo de template); `data_source` é texto livre (`"zscalar"`, sic), não referência verificável; sem fixtures.
- Aplicabilidade ao harness: alta como **catálogo de hipóteses e exemplos** para uma skill; baixa como conteúdo executável sem revisão. É o mesmo veredito que `reviews/telemetry-review.md` T-08 deu aos corpora Sentinel e Elastic. `[INFERÊNCIA]`
- Cobertura desta análise: 7 regras lidas inteiras; o restante só enumerado por `grep`. `tools/content_manager` não lido.

### G6 — Documentação oficial do Google Security Operations (UDM, Search, YARA-L, limites)
- Categoria: documentação de plataforma · https://docs.cloud.google.com/chronicle/docs (o domínio `cloud.google.com/chronicle/docs/*` responde com **301 para `docs.cloud.google.com`**, achado de link) · ok · proprietária · lida em 2026-11-27.
- Finalidade: fonte primária de semântica e limites. Páginas lidas: `unified-data-model/udm-usage`, `investigation/udm-search` (inteira, em duas leituras), `investigation/multi-stage-yaral`, `investigation/search-raw-logs`, `investigation/statistics-aggregations-in-udm-search`, `investigation/expected-data-availability-for-search`, `investigation/alerts-iocs`, `detection/yara-l-2-0-syntax`, `detection/yara-l-issues`, `yara-l/expressions`, `detection/context-aware-analytics`, `detection/run-rule-historical-data`, `event-processing/data-enrichment`, `event-processing/parsing-overview`, `reference/search-api`, `reference/service-limits`, `about/data-retention`, `secops/use-google-secops-mcp`, `reference/mcp` e `reference/mcp/tools_list/*`.
- Maturidade: alta em cobertura, com **inconsistências internas** que afetam o agente (registradas em §3.1.9): janela máxima de UDM Search de 365 dias (`udm-search`), de 90 dias (`udmSearch` na Backstory Search API) e de "aproximadamente um mês" (tool `udm_search` do MCP remoto); limite de detecções de 100.000 e de 1.000 alertas na mesma página; prazo de true-up de 4h/30h nas páginas novas e de 5h/24h nas antigas (via busca, `[EXTERNO]` ao conteúdo lido). `[DOC]`
- Funcionalidades verificadas: ver §3.1. Todas `[DOC]`.
- Padrões identificados: limites por *tipo* de query (UDM, RAW, JOIN, STATS, ECG); campos enriquecidos marcados **E** e não enriquecidos **U** na UI; disponibilidade por tipo de busca (UDM: 2 a 15 min após ingestão).
- Aplicabilidade ao harness: é o material bruto de uma reference de skill. As páginas trazem números que mudam, e o caminho mais barato é citar a URL e a data na reference, em vez de copiar o número sem data. `[INFERÊNCIA]`
- Cobertura desta análise: as páginas acima, lidas com WebFetch (resumo por modelo pequeno, com trechos verbatim pedidos) ou baixadas como `.md.txt`. Não lidas: a lista completa de campos UDM (`reference/udm-field-list`, só citada), as funções YARA-L campo a campo, curated detections e dashboards nativos.

### D1 — Datadog MCP Server (oficial, remoto)
- Categoria: MCP server remoto (integração, serviço gerenciado) · https://docs.datadoghq.com/bits_ai/mcp_server/ e https://docs.datadoghq.com/mcp_server/tools/ · ok · proprietário · **sem repositório público do servidor** (busca `gh search repos mcp --owner DataDog` só retorna `DataDog/gemini-plugin`, ver D6). Lido em 2026-11-27.
- Finalidade: dar a agentes acesso a quase todo o Datadog (logs, métricas, traces, Cloud SIEM, Audit Trail, DDSQL) por Streamable HTTP. `[DOC]`
- Maturidade: média-alta em governança, mas marcado *"under significant development"*. Não suporta GovCloud. É HIPAA-eligible. `[DOC]`
- Funcionalidades verificadas (todas `[DOC]`, de `mcp_server/tools.md`, `mcp_server/setup.md`, `account_management/rbac/mcp_access.md`, `mcp_server/code_execution.md`):
  - **478 tools** (`grep -c '^### \`'` na página de tools) em ~45 toolsets; só `core` vem por padrão. Seleção via `?toolsets=` ou header `X-Datadog-MCP-Toolsets`, e exclusão via `omit_tools`.
  - Logs: `search_datadog_logs` (filtros de tempo, query, service, host e **storage tier**) e `analyze_datadog_logs` (*"using SQL queries for counting, aggregations, and numerical analysis"*), que exige `Logs Read Data` + `Logs Read Index Data` (+ `Timeseries` para analyze).
  - Descoberta de schema: `ddsql_schema_search_unstructured_fields` (*"sorted by frequency"*), `ddsql_schema_search_tables`, `ddsql_schema_get_table_columns`, `ddsql_get_spec`, `get_datadog_security_signals_schema`, `get_datadog_security_ioc_schema`, `get_datadog_security_detection_rules_schema`.
  - Configuração de logs (toolset `logs-configuration`): `list_datadog_log_indexes`/`get_datadog_log_index` (filtro, retenção, **daily limit**, exclusion filters), `list_datadog_log_pipelines`, `list_datadog_log_archives`, mais as `upsert_*`/`delete_*` correspondentes.
  - Cloud SIEM (toolset `security`): `search_datadog_security_signals`, `analyze_datadog_security_signals`, `search_datadog_security_ioc_indicators`, `get_datadog_security_ioc_indicator`, `get_datadog_security_detection_rules`, `create_/update_/delete_datadog_security_detection_rule(s)`, `propose_datadog_security_detection_rule` (Preview; NL ou **SPL → regra**), suppressions, findings.
  - Code execution: `execute_code` (JavaScript em sandbox gerenciado, *"read-only API access"*), `execute_code_write` e `search_datadog_sdk`, **todos no toolset `core` padrão**. Os scripts *"are not transactions"*, e a própria doc diz que *"The MCP Server does not add a separate confirmation step."*
  - Controle de acesso: "MCP Access" (ligado por padrão) e **"MCP Write Access" (desligado por padrão; quando desligado, *"the MCP Server hides write tools from all users"*)**; permissões `mcp_read`/`mcp_write`; o papel *Datadog Read Only* tem só `mcp_read`; Application Scope Management por cliente OAuth; PAT/SAT com scopes e expiração. Conexões com PAT, SAT ou API+app key **contornam** os scopes da aplicação OAuth.
  - Limites: *"fair-use burst limit of 50 tool calls per 10 seconds"*; respostas truncadas por tamanho estimado, com instrução de como pedir mais, e parâmetro `max_tokens` na maioria das tools.
  - Auditoria: toda chamada vai para o Audit Trail (*"tool name, arguments, user identity, and the MCP client"*), com as métricas `datadog.mcp.tool.usage` e `datadog.mcp.session.starts`.
  - Aviso de injeção: *"Some tools return content that users or monitored systems can set… This content can include text that your AI agent might interpret as instructions."*
- Padrões identificados: write desligado por padrão **no servidor**; toolsets como recorte de superfície; truncamento que ensina a paginar; ferramentas de schema separadas das de dados; code-exec para juntar sinais sem inflar o contexto.
- Pontos fortes: é a melhor governança de MCP vista nesta frente; cumpre a regra N1 da revisão de telemetria (as write tools somem do `tools/list` em vez de só ficarem escondidas).
- Limitações: código fechado, então comportamento de truncamento, paginação e erro não é verificável `[INFERÊNCIA]`; não há lista pública de anotações MCP por tool (ao contrário do Google) `[DOC]`; o `execute_code` no `core` permite composição arbitrária de chamadas de leitura dentro de uma única tool call, que um hook por nome de tool não enxerga `[INFERÊNCIA]`; a página do MCP traz uma seção *"Instructions for AI agents"* dirigida a modelos, que foi tratada como dado `[FATO]`.
- Aplicabilidade ao harness: alta para leitura com `toolsets=core,security,logs-configuration,ddsql` + `omit_tools` para `execute_code_write` e as write tools, e MCP Write Access desligado na org. `[OPORTUNIDADE]` Trade-off: o `analyze_datadog_logs` e o DDSQL respondem com SQL gerado pelo agente, e a validade da query passa a ser problema do agente.
- Cobertura desta análise: as quatro páginas de documentação citadas, lidas por inteiro ou por seção (ferramentas de logs, DDSQL, logs-configuration e security). Nenhuma chamada feita.

### D2 — Documentação oficial do Datadog (Log Management e Cloud SIEM)
- Categoria: documentação de plataforma · https://docs.datadoghq.com/logs/ e https://docs.datadoghq.com/security/ · ok · proprietária · lida em 2026-11-27 (muitas páginas têm versão `.md` servida pelo próprio site, por exemplo `…/search_syntax.md`).
- Páginas lidas: `logs/explorer/search_syntax`, `logs/explorer/facets`, `logs/log_configuration/attributes_naming_convention`, `standard-attributes`, `logs/log_configuration/indexes`, `logs/log_configuration/flex_logs`, `logs/log_configuration/rehydrating`, `logs/workspaces`, `ddsql_reference`, `ddsql_editor`, `api/latest/logs/search-logs-post`, `api/latest/logs/aggregate-events`, `logs/guide/collect-multiple-logs-with-pagination`, `api/latest/rate-limits`, `security/cloud_siem`, `security/cloud_siem/guide/customize-which-logs-cloud-siem-analyzes`, `security/cloud_siem/detect_and_monitor/custom_detection_rules/create_rule`, `security/cloud_siem/ingest_and_enrich/open_cybersecurity_schema_framework`, `security/default_rules/def-000-47i` e `def-000-rtx`.
- Maturidade: alta em cobertura, com inconsistências: a pesquisa numérica (`<`, `>`, ranges) *"require the attribute to be added as a facet"* (`search_syntax`), enquanto `facets` diz *"You do not need facets to support log explorer search"*; o guia de paginação limita `page.limit` a **1000**, enquanto a referência da API traz o exemplo *"Search logs with a page limit above 1000 returns OK"* com `limit: 5000`; a página de rate limits não traz os números dos endpoints de logs (*"included in the headers"*). A URL antiga `security/cloud_siem/detection_rules/create_rule/` dá **404**; a atual é `…/detect_and_monitor/custom_detection_rules/create_rule/`. `[DOC]` + `[FATO]` (404 observado)
- Funcionalidades verificadas: ver §3.3. Todas `[DOC]`.
- Aplicabilidade ao harness: mesma do G6, como material para references, citando URL e data.
- Cobertura desta análise: as páginas acima; `create_rule` lida em duas partes (164 mil caracteres); Archive Search, Live Tail, Investigator e content packs só por menção.

### D3 — winor30/mcp-server-datadog (comunitário)
- Categoria: MCP server (integração) · https://github.com/winor30/mcp-server-datadog · ok · Apache-2.0 · push 2026-11-11, último commit local 2026-10-25, ~142 stars, não arquivado.
- Finalidade: MCP stdio em TypeScript sobre `@datadog/datadog-api-client`. `[FATO]`
- Maturidade: baixa para hunting. São 1.775 linhas em `src/`, 21 tools (nomes por `grep` em `src/tools/*/tool.ts`), das quais 4 escrevem (`mute_host`, `unmute_host`, `schedule_downtime`, `cancel_downtime`) sem nenhum gate. `[FATO]`
- Funcionalidades verificadas:
  - `src/tools/logs/tool.ts::get_logs`: `listLogs` com `page.limit` (default 100), `sort: '-timestamp'` e storage tier global por env `DATADOG_STORAGE_TIER` (`indexes|online-archives|flex`). **Não pagina e não devolve `meta`**: só serializa `response.data` (`text: \`Logs data: ${JSON.stringify(response.data)}\``), e lança `'No logs data returned'` quando `data == null`. `[FATO]` Resultado: `status: timeout` e warnings de índice inválido são descartados em silêncio. `[INFERÊNCIA]`
  - `get_all_services`: deriva a lista de serviços de uma **amostra** de até 1.000 logs (`limit` default 1000), ou seja, enumeração por amostragem. `[FATO]` Um serviço raro some da lista. `[INFERÊNCIA]`
- Pontos fortes: código pequeno e legível; mostra como é curto um wrapper sobre o SDK oficial.
- Limitações: o contrato de execução não é atendido em nenhum dos 9 elementos (§3.3.8).
- Aplicabilidade ao harness: só como contraexemplo. `[INFERÊNCIA]`
- Cobertura desta análise: `src/tools/logs/{schema,tool}.ts` lidos inteiros; nomes das demais tools por `grep`.

### D4 — GeLi2001/datadog-mcp-server (comunitário)
- Categoria: MCP server · https://github.com/GeLi2001/datadog-mcp-server · ok · MIT · último push 2025-12-28 (sem atividade há 11 meses), ~70 stars.
- Maturidade: UNVERIFIED. Sem atividade recente, e o oficial (D1) cobre o mesmo espaço.
- Cobertura desta análise: só metadados (`gh api repos/...`). Não clonado.

### D5 — shelfio/datadog-mcp (comunitário)
- Categoria: MCP server · https://github.com/shelfio/datadog-mcp · **arquivado** (`archived: true`), último push 2026-08-22, sem licença declarada na API.
- Cobertura desta análise: só metadados. Registrado como achado de link (arquivado).

### D6 — DataDog/gemini-plugin
- Categoria: plugin de cliente (configuração) · https://github.com/DataDog/gemini-plugin · ok · último commit 2026-11-12.
- Funcionalidades verificadas: `.mcp.json` aponta para `https://mcp.datadoghq.com/v1/mcp` com `X-Datadog-MCP-Toolsets: core` e headers de *referrer*. Não há skills nem prompts no repo (árvore com 12 arquivos, nenhum `SKILL.md`). `[FATO]`
- Aplicabilidade ao harness: confirma que o Datadog distribui só a configuração do cliente; não há conteúdo de procedimento para reaproveitar. `[INFERÊNCIA]`
- Cobertura desta análise: árvore inteira listada; `.mcp.json` lido.

---

## 3. Análise aprofundada

### 3.1 Google Security Operations

#### 3.1.1 Semântica dos campos UDM

O UDM é um schema fixo. O evento é descrito por **substantivos** (papéis de entidade) mais blocos de contexto. A documentação define os papéis (`unified-data-model/udm-usage`) `[DOC]`:

| Papel | Definição na doc (trecho) | Leitura para hunting |
|---|---|---|
| `principal` | *"the client initiating the web request"*. Em login remoto: *"populate principal with information about the machine originating the user activity"* | Quem **origina** a ação (máquina ou processo pai). Em `PROCESS_LAUNCH`, `principal.process` é o **pai** |
| `target` | *"the web server"*. Em `USER_LOGIN`: *"Populate target.user with information about the user that has logged on"* | O **objeto** da ação: o usuário que logou, o processo lançado (`target.process`), o host destino |
| `src` | não definido na página; aparece como `src.file` em `FILE_COPY` | A **origem** de um objeto copiado ou movido; uso raro e dependente do parser `[INFERÊNCIA]` |
| `intermediary` | *"a proxy server (if different from the principal or target)"* | Proxy, NAT, gateway |
| `observer` | *"a passive sniffer (if present)"*; em scan, *"information about the scanner itself"* | O sensor que **viu** o evento. Não é ator |
| `about` | *"other entities found in the HTTP transaction (for example, an uploaded or downloaded file)"* | Entidade citada que não é ator nem alvo |

Três consequências práticas. `[INFERÊNCIA]`
1. **Login não usa `principal.user` para o usuário que logou.** A regra oficial de password spray agrupa por `$login.target.user.userid` (G5). Uma query `principal.user.userid = "x" AND metadata.event_type = "USER_LOGIN"` tende a zerar sem que isso signifique ausência. O próprio MCP local documenta esse caso: `USER_LOGIN user=` dá 0 e `email=` dá 6 (`tools/security_events.py`). `[FATO]`
2. **`metadata.event_type` é o que o evento *é*, não o produto que o gerou**: *"Choose event type not based on the product that generated the event but the one that logged the event itself… an antivirus (AV) scanning email… would generate an SMTP_PROXY event"* (descrição de enum na referência da tool `udm_search`). `[DOC]` E *"The metadata.event_type in a UDM Event record is not the same as the log_type"* (`parsing-overview`). `[DOC]`
3. **`security_result` carrega o desfecho e o veredito**: `security_result.action` (`ALLOW`/`BLOCK`) é o filtro de sucesso/falha usado em login (G5); `security_result.category = AUTH_VIOLATION` para falha de autenticação é recomendação *ao parser* (*"Specify security_result.category with the AUTH_VIOLATION value if authentication fails"*), não garantia. `[DOC]` Se o parser não preencher, as duas formas dão resultados diferentes. `[INFERÊNCIA]`

Os **campos agrupados** (`ip`, `hostname`, `user`, `hash`, `domain`, `email`, `file_path`, `namespace`, `process_id`) cobrem vários papéis; `ip` inclui `principal.ip`, `target.ip`, `src.ip`, `observer.ip` e `intermediary.ip` (`udm-search`). `[DOC]` Eles são a forma barata de fazer um primeiro pivô sem saber o papel. O custo é que `observer.ip` (o sensor) entra no resultado. `[INFERÊNCIA]`

#### 3.1.2 Como saber que tipos de evento interessam a uma hipótese

A documentação lista, por `event_type`, os campos obrigatórios e os opcionais (*"This section describes the required and optional fields that should be populated for each UDM event type"*), e manda usar `GENERIC_EVENT` *"only when an event doesn't fit any other UDM event type category"*. `[DOC]` O caminho para um agente é, portanto, em duas etapas. `[INFERÊNCIA]`

1. **Hipótese → `event_type` candidatos**, por conhecimento estático: login e password spray em `USER_LOGIN`; LOLBin em `PROCESS_LAUNCH`; C2 e beacon em `NETWORK_CONNECTION`, `NETWORK_HTTP` e `NETWORK_DNS`; persistência em `REGISTRY_*`, `SCHEDULED_TASK_*` e `SERVICE_*`. Isso cabe numa reference de skill.
2. **`event_type` candidatos → existência real no tenant**, com uma query de inventário. Exemplo **construído** a partir da sintaxe de stats documentada (não executado; validar com `:validateQuery` antes):
   ```
   metadata.event_type = "USER_LOGIN"
   match:
       metadata.log_type, metadata.product_name
   outcome:
       $n = count(metadata.id)
   order:
       $n desc
   ```
   `[HIPÓTESE]` Resposta vazia aqui significa que **não há fonte de login normalizada na janela**, e a hipótese de spray fica *inconclusiva*, não negativa. Uma fonte que aparece com contagem baixa sugere parser parcial ou ingestão quebrada.

Logs que falharam no parse só aparecem no Raw Log Search: `parsed = false` *"shows logs that produced no UDM event"* (`search-raw-logs`). `[DOC]` Um probe `parsed = false` restrito ao `log_source` da hipótese é o teste de que a ausência no UDM não é falha de parser. `[INFERÊNCIA]`

#### 3.1.3 Construir e validar uma query antes de executar

| Etapa | Mecanismo | Onde está | Rótulo |
|---|---|---|---|
| Sintaxe de busca | `GET :validateQuery` com `dialect=DIALECT_UDM_SEARCH` e `allowUnreplacedPlaceholders=false`; devolve `isValid`, `queryType` (`QUERY_TYPE_UDM_QUERY` / `QUERY_TYPE_STATS_QUERY`), `validationMessage`; o SDK troca `!` por `!` antes de enviar | `secops-wrapper/src/secops/chronicle/validate.py` | `[FATO]` (SDK); não exposto no G1 nem no G2 |
| Sintaxe de regra | `validate_rule`: compila YARA-L e devolve posição do erro (`startLine`/`startColumn`) ou `compilationDiagnostics` (remoto) | G1 `tools/security_rules.py`; G2 `validate_rule` | `[FATO]` / `[DOC]` |
| Valores existentes | `find_udm_field_values` (autocomplete de valores ingeridos); UDM Lookup **não** busca campos numéricos, booleanos, timestamp, bytes, `*.pid`, `*.asset_id`, `metadata.base_labels.*`, nem `graph.*` nem logs ingeridos antes de 10/08/2023 | G1 `tools/udm_search.py`; `udm-search` | `[FATO]` / `[DOC]` |
| Semântica sobre dado real | `test_rule` → `legacy:legacyRunTestRule` (streaming, máx. 10.000 resultados, `StreamTestRule` 3 QPM) | G1, SDK `rule.py::run_rule_test`; `service-limits` | `[FATO]` / `[DOC]` |
| Limite estrutural | *"A UDM search is limited to 100 UDM fields per single query"* | `udm-search` | `[DOC]` |
| Performance | *"Leading wildcards in regular expressions prevent index lookups and force full table scans"* | `udm-search` | `[DOC]` |

Também importam as armadilhas de compilação que passam no save e falham em runtime: mistura de `UINT64` com literal `INT64` em `network.received_bytes`, expressão iniciada por `(`, dois `/` na mesma linha lidos como regex (`yara-l-issues`). `[DOC]` E a semântica de escape: string entre crases é literal, string entre aspas exige `\\` (`yara-l/expressions`). Foi exatamente esse escape que quebrou 6 de 10 regras em `projects/D08.md` §5.9. `[DOC]` + `[FATO]` (relatório anterior)

#### 3.1.4 Como interpretar agregações (stats e `outcome`)

- Sintaxe: filtro, depois `match:` (group by, com `by`/`over every` para buckets de tempo), `outcome:` (obrigatório), `order:` (padrão `asc`) e `limit:`. Funções: `array`, `array_distinct`, `avg`, `count`, `count_distinct`, `earliest`, `latest`, `max`, `min`, `stddev`, `sum` (`statistics-aggregations-in-udm-search`). `[DOC]`
- **Inflação por unnesting** (`yara-l-issues` §1–4): *"Counting `$e.target.ip` on an event with two IPs returns 2"*; repetidos aninhados formam produto cartesiano; campos de valor único se repetem nas linhas desaninhadas; com várias variáveis de evento, o outcome é calculado sobre todas as combinações. A doc recomenda `max`, `min`, `array_distinct` e `count_distinct`, e **não traz contorno para `sum`**. `[DOC]` Consequência: "N eventos" num relatório deve vir de `count_distinct(metadata.id)`, como fazem as regras oficiais em G5. `[INFERÊNCIA]`
- **Minúsculas em `match:`** com busca case-insensitive, o que quebra Base64, tokens, URLs e caminhos. A orientação é projetar o valor original no `outcome:` (`yara-l-issues` §10, `udm-search`). `[DOC]`
- **Truncamento**: `array`/`array_distinct` truncam a 1.000 elementos aleatórios em Search e a 25 em Dashboards e Rules `[DOC]`; o MCP local diz 25 sem distinguir (`tools/stats.py`) `[FATO]`. Resultado máximo de stats: 100.000 linhas, *"UI and long-running operation API only"* `[DOC]`. O MCP local corta em `max_values=60` por padrão e o SDK não devolve sinal de corte para stats (`stats.py::process_stats_results` não lê `moreDataAvailable`) `[FATO]`. Um "top 60" pode, portanto, ser lido como "todos". `[INFERÊNCIA]`
- **Cota**: *"statistics queries are limited to 120 per hour, and search views to 100 per minute"* (`multi-stage-yaral`). `[DOC]`
- **Latência de stats**: o MCP local afirma *"Statistical query results are available two hours after ingestion"* (`tools/stats.py`) `[FATO]`; a página oficial só diz que ficam disponíveis *"after ingestion processing completes"* `[DOC]`. A janela de stats não deve terminar em "agora" quando o objetivo é afirmar ausência. `[INFERÊNCIA]`
- **Multi-stage** (só em Search e Dashboards, **não em Rules**): até 4 estágios nomeados mais o raiz, 4 joins, 30 dias (14 dias com join sem `match`), 10.000 resultados, saída sempre agregada; serve para baseline × janela recente (z-score) (`multi-stage-yaral`). `[DOC]` Este é o recurso de *hunting por anomalia* mais forte do SecOps, e nenhum MCP o menciona. `[INFERÊNCIA]`

#### 3.1.5 Raw × UDM e as limitações dos parsers

- *"only a subset of the original log data is included in the UDM record"*; *"Unmapped values remain in the raw log, but are not stored in the UDM record"*; o parse falha se campos obrigatórios forem inválidos (`parsing-overview`). `[DOC]`
- Parser customizado **substitui** o padrão para o `LogType`; parser extension **acrescenta** mapeamento sem substituir. `[DOC]` Uma mudança de parser altera o que a mesma query encontra, e a doc lida não diz se o histórico é reprocessado. `[DOC]` (lacuna registrada)
- O enriquecimento **não sobrescreve** valor vindo do raw (*"doesn't override the value in the raw log field with the enrichment value"*), e a geolocalização nova não se aplica retroativamente (*"previously ingested UDM events aren't retroactively updated"*) (`data-enrichment`). `[DOC]`
- Raw Log Search: substring `raw = "ABC"` ou regex RE2 `raw = /AB*C/` (sem lookahead/lookbehind), `parsed = true|false`, `log_source = IN[...]`, campo de busca limitado a 150 caracteres, 10.000 resultados (acima disso, *"a representative sample of 10,000 results"*), lote recente limitado a 1.000; *"isn't designed as an ingestion accounting or volumetric audit ledger"*; buscas multi-fonte podem contar diferente de buscas por fonte, *"by design"* (`search-raw-logs`). A API `SearchRawLogs` aceita **1 QPM** (`service-limits`). `[DOC]`
- Alertas de parser CBN não aparecem na UI *Alerts & IOCs*, mas aparecem na Search API (`search-api`). `[DOC]`
- O MCP remoto expõe `list_parsers`, `get_parser` (read-only) e `run_parser`, este último **não** read-only pela anotação (G2), embora o nome sugira teste. `[DOC]` O MCP local expõe `run_parser_against_sample_logs` (`tools/parser_management.py`). `[FATO]` Para investigar inconsistência raw × UDM, o caminho read-only é Raw Log Search, que **nenhum dos dois MCPs expõe** (G1, G2). `[FATO]` + `[DOC]`

#### 3.1.6 Pivôs entre entidades

- **Aliasing** no enriquecimento: o asset funde `hostname`, `asset_id` e `mac` (e `ip` só se faltar `asset_id`); o usuário é preenchido com preferência por e-mail, depois SID Windows, user ID e employee ID; o processo usa PSPI (`data-enrichment`). `[DOC]` Pivô por usuário deve, então, tentar as várias formas de identidade. `[INFERÊNCIA]`
- **Entity Context Graph (ECG)**: referenciado como `$x.graph.entity.*`; o contexto vale num intervalo (`entity.metadata.interval`) e só casa com o evento se o timestamp do evento cair dentro dele; não existe regra só de entidade; entidade não pode ser pivô de sliding window (`context-aware-analytics`). Os tipos de fonte usados nas regras oficiais são `ENTITY_CONTEXT`, `DERIVED_CONTEXT` (prevalência, first/last seen) e `GLOBAL_CONTEXT` (WHOIS, Safe Browsing, threat intel) (G5, `[FATO]` nos `.yaral`). O contexto de entidade usa *"a five-day lookback window to handle late-arriving data"*. `[DOC]`
- **Busca de entidade (ECG search)** combina stores com e sem tempo; *"the interface displays only timeless entities, or only timed entities, or a different mix of them each time the query is run"* (`udm-search`). `[DOC]` Um mesmo pivô de entidade pode devolver conjuntos diferentes em execuções seguidas, e por isso não é evidência reproduzível. `[INFERÊNCIA]`
- **Ferramentas**: `summarize_entity` (remoto, a partir de uma *query* UDM) e `lookup_entity` (local, a partir de um *valor*), que trunca entidades relacionadas a 5 e só diz que existe prevalência (G1). `[FATO]` + `[DOC]` O SOAR tem `search_entity`, `list_involved_entities` e `get_involved_entity` (G2). `[DOC]`
- **Prevalência** no schema de saída de `udm_search`: `rollingMax`, `dayCount`, `rollingMaxSubDomains`, `dayMax` (*"The maximum number of assets per day accessing the resource over the trailing day_count days"*). `[DOC]`

#### 3.1.7 Correlação multievento em YARA-L

- Seções: `meta`, `events`, `match` (obrigatória para regra multievento; define o grupo e a janela), `outcome`, `condition`, `options`; e só em search/dashboard: `dedup`, `order`, `limit`, `select`, `unselect` (`yara-l-2-0-syntax`). `[DOC]`
- **Join por placeholder**: a mesma variável `$user` atribuída a partir de `$e1` e de `$e2` junta os dois fluxos; `over 5m` cria janela *hop*, `by` cria *tumbling*; `#e > 5` conta, `$e` exige existência; agregação é obrigatória em multievento (`yara-l-2-0-syntax`). Todo placeholder precisa vir de um campo de evento, e uma função deve depender de exatamente um evento (`yara-l/expressions`). `[DOC]`
- **Precedência** `not` > `and` > `or`; predicados sem operador são unidos por `and`, então um `or` explícito muda o agrupamento dos vizinhos (`yara-l/expressions`). `not (a or b)` sobre duas variáveis de evento gera falso positivo, e a recomendação é separar os `not` (`yara-l-issues` §8). `[DOC]`
- **Composite detections**: regras sobre detecções (`$d.detection.detection.variables["…"]`, `detection.collection_elements.references.event.*`); páginas antigas usam `outcomes[...]` e as novas usam `variables[...]` (via busca na doc, não lido a fundo). `[DOC]` Isso dá o padrão de "risco acumulado por entidade" que `projects/D05.md` analisou no Splunk (RBA). `[INFERÊNCIA]`
- **Agendamento e atraso**: single-event roda quase em tempo real; multievento com janela < 60 min a cada 10 min; até 48 h a cada hora; acima disso `match_window/10`; eventos atrasados entram em *true-up runs* em ~4 h e, opcionalmente, ~30 h (`detection/run-frequency`, `rule-replays`, via busca; páginas antigas dizem 5 h/24 h). `[DOC]` `[EXTERNO]` ao trecho lido. E também: *"Multi-event rules don't generate detections for events whose event timestamp is later than the ingest timestamp"* (`yara-l-issues` §15). `[DOC]`
- **Quota de regras**: Standard 1.000 regras (até 75 multievento), Enterprise 2.000 (200), Enterprise Plus 3.500 (400); 10.000 detecções por versão de regra por dia (`service-limits`). `[DOC]`

#### 3.1.8 O que o retrohunt oferece

- Aplica uma **regra existente** a dados históricos; o padrão da UI é uma semana; em multievento, o intervalo precisa ser maior ou igual à janela de `match`; o agendamento depende de recursos (*"completion times may vary"*); cancelar preserva o que já foi achado (`run-rule-historical-data`). `[DOC]`
- **Risco operacional**: com alerta ligado, *"creates a SOAR alert for every detection found"*. A doc recomenda desligar o alerta antes. E reference list: remover itens não atualiza resultados anteriores (*"Google SecOps doesn't delete detections from reference lists"*). `[DOC]`
- Limites: 3 retrohunts simultâneos por tenant; `RunRetrohunt`/`GetRetrohunt`/`WaitRetrohunt` a 1 QPS; texto combinado de regra até 1 MB (`service-limits`). `[DOC]`
- **Run Test não substitui retrohunt para afirmar ausência**: *"Run Test uses reconciled data, so it may show 'No Results' for alerts that fired live"* (`yara-l-issues` §13). `[DOC]`
- No MCP local, `create_retrohunt` exige `rule_id` e devolve só um `operation_id` com a nota *"may take minutes to hours"* (G1). `[FATO]` No remoto não há tool de retrohunt (lista de 70 nomes, G2). `[DOC]`
- `[INFERÊNCIA]` Para o harness, o retrohunt é uma ação **de escrita com efeito colateral no SOC** (cria regra e pode gerar alertas). Cabe na categoria `ask` da política, e não na de leitura.

#### 3.1.9 Cotas, limites e retenção (o que um orçamento precisa saber)

| Item | Valor | Fonte |
|---|---|---|
| Janela máx. por tipo (UI/plataforma) | UDM 365 d; RAW 365 d; JOIN interno 90 d; JOIN sem match 14 d; JOIN externo 14 d; STATS 90 d; CASE 90 d; ECG 365 d; limitado pela retenção do tenant | `udm-search` `[DOC]` |
| Janela máx. `udmSearch` (Backstory v1) | 90 dias | `search-api` `[DOC]` |
| Janela prática do MCP remoto `udm_search` | *"more than approximately one month may not complete successfully"* (API não streaming) | `reference/mcp/tools_list/udm_search` `[DOC]` |
| Resultado por busca | padrão 30k; 1 a 1M; UDM/ECG/join 1M; stats 100k; detecções 100k | `udm-search`, `service-limits` `[DOC]` |
| `limit` da API / `maxEvents` do MCP | ≤ 10.000 (API); MCP remoto padrão 100, máx. 10.000; SDK padrão 10.000; MCP local `None` | `search-api`, G2, G3, G1 |
| Sinal de truncamento | `moreDataAvailable` (*"set to true if the limit was reached and more matches exist"*); **sem next-page token** (*"there's no next page token"*); a saída é estreitar a janela | `search-api` `[DOC]` |
| Timeout | UI 1 h; API 10 min | `search-api` `[DOC]` |
| Cota de busca | 1.000 QPH na console; 2.000 QPH por API; 180 queries simultâneas simples e 180 complexas por tenant; 429 `RESOURCE_EXHAUSTED` com `google.rpc.QuotaFailure` | `udm-search` `[DOC]` |
| Outras APIs | ListEvents, ListIocs, ListIocDetails, ListAssetAliases, ListUserAliases 1 QPS; ListAssets 5 QPS; GetLog/GetEvent 60 QPS; SearchRawLogs 1 QPM; StreamTestRule 3 QPM; ListDetections 10 QPM | `search-api`, `service-limits` `[DOC]` |
| Disponibilidade após ingestão | UDM search 2–15 min (média ~5 min 30 s); regras disparam em 5–10 min; em janela > 30 dias, *"recently ingested events may take longer to appear"* | `expected-data-availability-for-search` `[DOC]` |
| Retenção | 12 meses por padrão, extensível a 5 anos por contrato; vale para todo o tenant; raw conta pela ingestão, UDM pelo tempo do evento | `about/data-retention` `[DOC]` |
| Data Lake (BigQuery) | *"typically retains data for six months"* | `alerts-iocs` `[DOC]` |
| Backstory Search API | **deprecada, descontinuação em 20/07/2027** | `search-api` `[DOC]` |

`[INFERÊNCIA]` As três janelas máximas diferentes (365 d, 90 d e "~1 mês") vêm de três superfícies diferentes (UI, API v1 legada, tool MCP). Um wrapper precisa da janela **da superfície que vai usar**, e uma reference que cite uma só delas induz o agente a erro.

#### 3.1.10 Enriquecimento e inteligência aplicada

- GeoIP cria `ip_geo_artifact` para cada IP externo não aliasado, e IP privado não recebe geo. VirusTotal (conforme licença) acrescenta hash, tamanho, imphash, assinatura, `first_seen_time` e `security_result.threat_verdict`, mas *"doesn't include advanced GTI functionality (for example, GTI Score)"*. Menos de 1% dos eventos pode ficar sem enriquecimento na primeira passada e ser reprocessado depois (`data-enrichment`). `[DOC]`
- **IOC matching**: domínios, IPs e hashes (MD5, SHA-1, SHA-256), *"particularly effective for domains and IPv4 addresses"*; **URL não está no matching automático**; campos casados variam por pacote (Enterprise: 10, incluindo `network.dns.answers`; Enterprise Plus: 17, incluindo `principal.ip` e `src.ip`); matching retroativo até a retenção; contexto de entidade válido por cerca de ±5 dias da ingestão; a aba IOC Matches mostra no máximo 10.000 matches e *"focuses on domains"*; o Data RBAC limita aos ativos que o usuário pode ver; *"Parsers must map raw log fields to the UDM fields above for matching to work"* (`alerts-iocs`). `[DOC]`
- ATI (Applied Threat Intelligence): em outubro de 2026, as regras curadas passaram a casar contra o feed `GTI_IOC`, e no Enterprise Plus a priorização é por GTI Score (release notes, via busca). `[DOC]` `[EXTERNO]` ao conteúdo lido.
- `[INFERÊNCIA]` O harness já usa o GTI (`.mcp.json`, servidor `gti`). Um IOC enriquecido no GTI e ausente em `get_ioc_match` não prova ausência: o IOC pode ser URL, o campo pode estar fora da lista do pacote, o parser pode não mapear o campo, ou o usuário pode não ter visibilidade (RBAC). A busca direta por campo (`udm_search`) é o teste que falta.

### 3.2 MCP e ferramentas para SecOps

#### 3.2.1 Inventário e estado

| Superfície | Estado | Read-only | Valida query de busca | Stats | Retrohunt / teste | Raw log | Tenant |
|---|---|---|---|---|---|---|---|
| G1 `google/mcp-security` `server/secops` (stdio, local) | ativo, Apache-2.0 | **não** (sem anotação, sem flag) | não (só `validate_rule`) | `get_stats` | `test_rule`, `create_retrohunt`, `get_retrohunt` | não | default embutido de terceiro + argumento do modelo |
| G2 MCP remoto `chronicle.googleapis.com/mcp` | ativo, status GA não declarado | **sim, por anotação + IAM** | não (só `validate_rule`) | **não** | **não** (só `list_rule_detections`) | não | argumento obrigatório por chamada |
| G3 SDK `secops` + CLI `secops` | ativo, 0.44.1 | depende do uso | **`validate_query`** | `get_stats` | `run_rule_test`, retrohunt | **`search_raw_logs`** | configurado no cliente |
| `chronicle-cli` (pedido no prompt) | **não encontrado como projeto oficial**: `google/chronicle-cli` dá 404; o único homônimo de autor Google é `mksyed-google/chronicle-cli`, de 2022, sem stars. O **substituto** é o CLI `secops` do G3 | — | — | — | — | — | — |
| G2 servidores irmãos `scc`, `gti`, `secops-soar` | ativos | SCC tem `set_finding_mute` (escrita); GTI tem `create_collection` etc.; SOAR carrega **~2.140 tools** de 295 integrações do marketplace via `--integrations` (`grep @server.tool` em `secops_soar_mcp/`) | — | — | — | — | — |

`[FATO]` exceto a linha G2 `[DOC]`. Observação: o harness **já roda** o `gti_mcp` deste mesmo repositório (`.mcp.json`: `"gti": {"command": "uvx", "args": ["gti_mcp"]}`) e já tem as tools de escrita dele em `ask` no `scripts/policy.json`. `[FATO]`

#### 3.2.2 Prompts e skills embutidos

- Docstrings como manual: as tools do G1 trazem "Workflow Integration", "Use Cases", "Next Steps" e "Troubleshooting". Os "Next Steps" empurram para ação (`search_security_events` sugere *"inform response actions (e.g., blocking an IP, isolating a host) via SOAR or endpoint MCP tools"*; a referência remota de `udm_search` sugere `execute_manual_action`). `[FATO]` + `[DOC]` Isso conflita com a coleta passiva do harness, e um guard que só olhe o nome da tool não percebe que o *prompt* está induzindo o pivô para escrita. `[INFERÊNCIA]`
- Iteração em zero: *"If your initial natural language search doesn't return the expected events… Broaden the Search… Remove Specific Event Types"* (G1) e *"If no results, broaden query"* (G4). `[FATO]` Para hunting de hipótese, alargar a busca depois de um zero muda a pergunta. O resultado deveria ser registrado como "zero na formulação A; achados na formulação B, que é mais ampla", e não como "achado". `[INFERÊNCIA]`
- O G2 marca a própria saída como não confiável na tool TDO (*"should be treated as untrusted"*). `[DOC]` O pipeline TDO → eventos sintéticos → `evaluate_rule_coverage` → `generate_rules` é engenharia de detecção, não hunting, mas `evaluate_rule_coverage` responde "uma regra existente cobriria este cenário?", que é uma pergunta útil ao fechar um hunt (hunt → detecção). `[OPORTUNIDADE]` Risco: os eventos sintéticos vêm de LLM e não provam a forma real dos logs do banco.
- Perfis por `disabledTools` no cliente (G4 `mcp_config.template.json`): o perfil "investigate" desliga `validate_rule` e `create_rule`, e o perfil "admin" desliga casos e alertas. `[FATO]` É filtro de cliente, sujeito à regra N1 (visibilidade não é autorização). Com o G2 a autorização real fica no IAM. `[INFERÊNCIA]`

#### 3.2.3 Contrato mínimo de execução (régua de `reviews/telemetry-review.md` §7)

| # | Elemento | G1 local | G2 remoto | G3 SDK |
|---|---|---|---|---|
| 1 | Janela declarada e não silenciosa | **parcial**: `hours_back=24` padrão silencioso quando o modelo omite `start_time` (`utils.py::parse_time_range`) | **atende** na declaração: exige tempos absolutos ISO 8601 `[DOC]` | parâmetros obrigatórios `start_time`/`end_time` `[FATO]` |
| 2 | Teto de linhas no protocolo, que o chamador só pode baixar | não: `max_events=None` repassado; o modelo pode pedir 10.000 | parcial: `maxEvents` padrão 100, máx. 10.000 `[DOC]`; sem teto do operador | `limit` ≤ 10.000 (API) |
| 3 | Timeout + cancelamento | timeout fixo do SDK (30 s busca, 120 s stats); sem cancelamento | não documentado | `timeout` por chamada; retry em 429/5xx (`auth.py::RetryConfig`) `[FATO]` |
| 4 | Teto de bytes para o modelo, com truncamento declarado | não (devolve o dict inteiro); `lookup_entity` trunca relacionadas a 5 **declarando** quantas omitiu | não documentado | n/a |
| 5 | Zero tipado (confirmado × não varrido) | **não**: erro e vazio com o mesmo envelope; CSV vazio vira `"No results found"` | não documentado | não; e `total_events = len(events)` com nome enganoso `[FATO]` |
| 6 | Eco do re-parse do motor | parcial: `udm_query` traduzida em NL search; `export_udm_search_csv` repassa `queryValidationErrors` | parcial: `translate_udm_query` devolve `query` + `message` `[DOC]` | `validate_query` devolve `queryType` (UDM × STATS) `[FATO]` |
| 7 | Binding de parâmetro, nunca interpolação | n/a: a query inteira é texto do modelo | idem | idem |
| 8 | Prévia de escopo antes da ação cara | não | não | não |
| 9 | Degradação que anuncia a mudança de escopo | não | parcial: a doc da tool manda o agente *"advise users to narrow"* `[DOC]` | não |

`[INFERÊNCIA]` Nenhum atende 5, 8 ou 9. O sinal de truncamento existe na API (`moreDataAvailable`) e o G1 o repassa sem destaque. Os elementos 5 e 9 só podem vir de um wrapper que **interprete** a resposta, e a plataforma dá a matéria-prima para isso: `moreDataAvailable`, `queryValidationErrors`, `runtimeErrors`, 429 `QuotaFailure`.

### 3.3 Datadog

#### 3.3.1 Interpretar logs de aplicações com schemas distintos

O Datadog não impõe schema de evento. Cada log é um JSON com **atributos** livres e mais três camadas de normalização opcionais. `[DOC]`

1. **Atributos reservados**: `host`, `source`, `status`, `service`, `trace_id`, `message`. `source` igual ao nome de uma integração instala parsers e facets daquela integração (`attributes_naming_convention`).
2. **Atributos padrão** (*"the backbone of the naming convention for your organization"*), por domínio: `network.*` (incluindo `network.client.ip` e `network.client.geoip.country.iso_code`), `http.*`, `usr.*` (`usr.id`, `usr.name`, `usr.email`), `evt.*` (`evt.name`, `evt.outcome`), `dns.*` (`dns.question.name`, `dns.answer.name`, `dns.flags.rcode`) (`standard-attributes`). O admin pode editar a lista.
3. **Aliasing/remapper**: mapeia `clientIP` ou `remote_address` para o atributo padrão, *"allows logs to carry both the source and destination attributes"*; se o log já tem o destino, o valor é sobrescrito; se vários sources mapeiam para o mesmo destino, *"only one is aliased"*; e *"Updates to standard attributes apply only to newly ingested logs"* (`attributes_naming_convention`).
4. **OCSF** (Cloud SIEM): pipelines prontos acrescentam atributos OCSF *"at ingestion time"*, em um atributo dedicado (`ocsf.*`), além dos atributos de origem; content packs (Okta, CloudTrail, GitHub, Windows Event Logs…) trazem pipelines OCSF (`open_cybersecurity_schema_framework`). A regra pronta de password spray já usa `@ocsf.src_endpoint.ip` (`default_rules/def-000-47i`).

`[INFERÊNCIA]` Para hunting entre aplicações heterogêneas, a ordem de preferência é: OCSF (quando a fonte tem pipeline), depois atributo padrão, depois atributo de origem. Uma query só com atributo padrão perde logs cujas aplicações não foram remapeadas, e uma query só com o atributo de origem perde as outras aplicações. Uma consulta robusta faz um OR entre as formas e registra quais delas retornaram algo. O mapeamento por aplicação não está na plataforma: está nos pipelines (`list_datadog_log_pipelines`/`get_datadog_log_pipeline`, D1), e é de lá que um agente o extrai.

#### 3.3.2 Atributo, facet e tag, e o impacto em query

| Conceito | O que é | Sintaxe de busca | Impacto |
|---|---|---|---|
| Tag | metadado `key:value` vindo do host ou da integração | `env:prod`; sem `key:value`, `tags:<tag>` | Sem `@`. `evt.name:x` sem `@` é busca de **tag**, não de atributo `[INFERÊNCIA]`: a própria página de sintaxe traz o exemplo `source:pan.firewall evt.name:reject CIDR(...)`, que pode ser erro da doc ou depender de uma tag com esse nome `[FATO]` (linha observada em `search_syntax.md`) |
| Atributo | campo do JSON do log | `@attr:value` (reservados sem `@`) | Busca **não exige facet** para string; **é case-sensitive** (*"For case-insensitive results, use full-text search or a Grok lowercase filter at parse time"*) |
| Facet (dimensão) | atributo ou tag promovido para filtro, contagem única e group by | igual ao atributo | Necessário para **group by** na Aggregate API (`group_by.facet [required]`) e nos dropdowns de analytics; *"Once a facet is created, its content is populated for all new logs"* (backfill não documentado) |
| Measure | facet numérico (long/double), com unidade | `@http.response_time:>100`, `[400 TO 499]` | Operadores numéricos e ranges *"require the attribute to be added as a facet first"* |

Também valem para a busca (`search_syntax`) `[DOC]`: termo solto só procura em `message`, `@title`, `@error.message` e `@error.stack`; `*:termo` procura em todos os atributos; `*` não cruza palavras (`**` cruza); wildcards entre aspas são ignorados; caracteres especiais dentro de `message` **não são pesquisáveis** sem antes passarem por um Grok Parser; `CIDR(@network.client.ip, 10.0.0.0/8)` aceita IPv4 e IPv6; `@attr:value` em array casa se **qualquer** item casar. A sintaxe de texto completo não funciona em filtros de índice, arquivo, pipeline, rehydration nem log-metric, nem no Live Tail.

`[INFERÊNCIA]` Consequências para hunting: (a) `@usr.name:Admin` não casa `admin`; (b) `@network.client.ip:[...]` exige facet; (c) uma busca em `message` por um token com `:` ou `/` dentro pode zerar só por causa da tokenização. Os três casos dão zero sem nenhum erro.

#### 3.3.3 O que é pesquisável e o que não é

| Destino do log | Pesquisável no Explorer/API? | Detalhe | Fonte |
|---|---|---|---|
| Índice padrão, dentro da retenção | sim | *"The index retention setting determines how long logs are stored and searchable"*; o log entra no **primeiro** índice cujo filtro casa | `indexes` `[DOC]` |
| Excluído por exclusion filter | **não** | *"Excluded logs are discarded from indexes, but still flow through the Livetail"* (e podem gerar métricas e ser arquivados); amostragem de 0 a 100%, por log ou por grupo de atributo | `indexes` `[DOC]` |
| Acima da cota diária do índice | **não** | *"After the daily quota is reached, logs are no longer indexed"*; a cota zera às 14:00 UTC por padrão | `indexes` `[DOC]` |
| Flex Logs | só com o toggle *"Include Flex Logs"* ou com `filter.storage_tier: flex` na API (o padrão é `indexes`) | retenção de 30 a 450 dias (Starter: 3, 6, 12 ou 15 meses); compute dimensionado por tier; *"Monitors are not supported in Flex Logs"*; com capacidade esgotada, a query fica em retry e pode falhar com *"Flex Logs compute capacity is constrained"* | `flex_logs`, `search-logs-post` `[DOC]` |
| Online archives | via `storage_tier: online-archives` | enum da API | `search-logs-post` `[DOC]` |
| Archive (S3/GCS/Azure) | não no Explorer | via **Archive Search** (*"streams results… without re-indexing, and charges only for the data scanned"*) ou **rehydration** (até 1 bilhão de eventos por historical view, retenção padrão de 15 dias, *"Index exclusion filters do not apply to historical views"*; tags só se o log tiver sido arquivado com elas) | `rehydrating` `[DOC]` |
| Analisado pelo Cloud SIEM | depende do modo | **Standalone**: *"Logs that do not match the filter are not indexed, and therefore are not analyzed by Cloud SIEM"*. **Security Filters** (Add-on com Flex, Legacy): *"Cloud SIEM evaluates every ingested log against all enabled Security Filters"*, e cada log recebe a tag `datadog.cloud_siem:true` ou `false` | `customize-which-logs-cloud-siem-analyzes` `[DOC]` |
| Campos de enriquecimento (geoIP, threat intel, OCSF) em Security Filters | não confiáveis | Security Filters rodam **antes** do enriquecimento; regras e queries de signal rodam depois | idem `[DOC]` |
| Restrição por RBAC | não para quem não tem acesso | *log restriction queries*, Data Access Control | `mcp_server` `[DOC]` |

`[INFERÊNCIA]` O "zero" do Datadog só tem significado junto com uma resposta para *"quais índices e tiers foram consultados, e o que os filtros desses índices deixam de fora?"*. Os dados para responder estão em `get_datadog_log_index` (D1). Um wrapper pode anexar ao resultado a lista de exclusion filters ativos dos índices consultados e o estado da cota diária.

#### 3.3.4 Como agregar

- **Aggregate API** `POST /api/v2/logs/analytics/aggregate` (`aggregate-events`) `[DOC]`: `compute[].aggregation` ∈ `count, cardinality, pc75, pc90, pc95, pc98, pc99, sum, min, max, avg, median`; `compute.type` `total` ou `timeseries` (intervalo padrão de 150 pontos); `group_by[].facet` **obrigatório**; `group_by.limit` padrão 10, *"at most 10000 buckets… the product of limits must not exceed 10000"*; histogram com no máximo 100 buckets; `missing` define o valor para logs sem o facet; `total: true` cria o bucket `$facet_total`; resposta com `meta.status` (`done`/`timeout`) e `meta.warnings`.
- `[INFERÊNCIA]` Na Aggregate API, `cardinality` dá a contagem distinta (o equivalente de `count_distinct`) para password spray: usuários distintos por IP de origem. O `missing` evita um viés comum: sem ele, logs sem o facet somem do group by, e "100% dos logins vieram de X" pode querer dizer só que "os logs sem IP não foram contados".
- **DDSQL** (`ddsql_reference`) `[DOC]`: `SELECT … FROM dd.logs(columns => ARRAY[...], filter => '...', indexes => ..., storage => ..., from_timestamp => ..., to_timestamp => ...) AS (col tipo, …)`; atributos fora do núcleo exigem `@`; o schema de saída é **declarado pelo usuário** no `AS`; *"When time is not specified, DDSQL defaults to the global time setting, which in DDSQL Editor is set to the past 1 hour"*; tem JOIN, window functions e `UNNEST`. A doc diz que o toolset MCP `ddsql` é *"(Preview)"* (`ddsql_reference`), enquanto a página de setup o lista entre os disponíveis (`mcp_server/setup`). `[DOC]` (inconsistência)
- **Log Workspaces/Notebooks**: transformações (Parse com grok, Join, Calculate, Group) e prévia de 100 linhas (`logs/workspaces`). `[DOC]`
- `analyze_datadog_logs` (D1) aceita SQL e exige a permissão `Timeseries`. `[DOC]`

#### 3.3.5 Como descobrir o schema de um índice

Não existe "schema de índice" no Datadog. O índice é um filtro de roteamento, e o schema é a união dos atributos dos logs que entraram nele. `[INFERÊNCIA]` Os mecanismos que existem são estes:

| Mecanismo | O que revela | Fonte |
|---|---|---|
| `ddsql_schema_search_unstructured_fields` | campos de logs, RUM e spans **ranqueados por frequência** | D1 `[DOC]` |
| `ddsql_schema_get_table_columns`, `ddsql_get_spec` | colunas estáticas e dialeto | D1 `[DOC]` |
| Painel de facets e autocomplete | facets existentes; autocomplete *"based on the content in logs of the current views"* | `facets` `[DOC]` |
| `list_datadog_log_pipelines`/`get_datadog_log_pipeline` | quais processadores (grok, remapper, OCSF) atuam em cada `source` | D1 `[DOC]` |
| `list_datadog_log_indexes`/`get_datadog_log_index` | filtros, exclusões, retenção, cota diária | D1 `[DOC]` |
| `get_datadog_security_signals_schema`, `get_datadog_security_ioc_schema` | campos de signals e de IoC Explorer | D1 `[DOC]` |
| Amostragem (o padrão do D3) | campos dos N logs mais recentes | D3 `[FATO]` |

`[INFERÊNCIA]` Pelo critério da revisão de telemetria (§8, "selecionar o modo de descoberta pelo tipo de catálogo"), o Datadog é um **catálogo aberto e heterogêneo**, e a descoberta por frequência é a correta. Ela não prova ausência de um campo raro: um campo que aparece em 0,01% dos logs pode não entrar no ranking. Afirmar "este campo não existe" exige uma query de existência (`@campo:*`) na janela.

#### 3.3.6 Limites de API e paginação

- `POST /api/v2/logs/events/search`: `filter.query`, `filter.from`/`to` (date math ou ms), `filter.indexes` (padrão `['*']`), `filter.storage_tier` (padrão `indexes`), `page.limit` (padrão 10), `page.cursor`, `sort`; resposta com `meta.page.after`, `meta.elapsed`, `meta.status` (`done`/`timeout`) e `meta.warnings` (*"partial results might be returned if warnings are present"*). O exemplo de warning é *"One or several indexes are missing or invalid, results hold data from the other indexes"* (`search-logs-post`). `[DOC]`
- `page.limit` máximo: o guia de paginação diz 1000; a referência traz um exemplo com 5000 que *"returns OK"*. `[DOC]` (inconsistência)
- Rate limit dos endpoints de leitura de logs: **não publicado** (*"included in the headers"*: `X-RateLimit-Limit`, `-Period`, `-Remaining`, `-Reset`, `-Name`); 429 quando excedido (`rate-limits`). `[DOC]`
- MCP oficial: 50 chamadas por 10 s (D1). `[DOC]`

#### 3.3.7 Cloud SIEM: regras, signals, inteligência

- Tipos de regra: **real-time** (logs que chegam), **scheduled** (*"Runs at set intervals on indexed logs"*, frequência personalizada de no mínimo 1 dia via RRULE) e **historical job** (*"A one-time query on past logs to backtest a rule"*, gera *lightweight signals* conversíveis em signals). `[DOC]`
- Métodos: Threshold, New Value (aprendizado em dias; *Forget Value* de 1 a 30 dias), Anomaly (sazonalidade diária e semanal), Content Anomaly, Impossible Travel (usa `@network.client.geoip`; baseline opcional suprime as primeiras 24 h), Third Party, Sequence (até 24 h). A janela de avaliação precisa ser ≤ *keep alive* e ≤ *maximum signal duration* (`create_rule`). `[DOC]` O enum da API inclui `threshold, new_value, anomaly_detection, impossible_travel, hardcoded, third_party, anomaly_threshold, sequence_detection` (via busca na referência de API). `[DOC]`
- Reference tables como filtro de regra (`IN`/`NOT IN`), até 1.000.000 de linhas; unit test de regra com log de exemplo (`detection_rules`). `[DOC]`
- Threat intel: tabelas de referência por tipo de indicador (`ip_address`, `sha256`…); match grava em `threat_intel.*`; regras devem usar `@threat_intel.results.category` e `@threat_intel.results.intention`; no máximo 10 tabelas de TI ativas; STIX 2.1 para IPv4/IPv6, domínios e SHA-256; *"Enrichment only applies to logs received after a table is enabled"* (busca nas páginas `threat_intelligence` e `stix_threat_intelligence`). `[DOC]`
- `[INFERÊNCIA]` Há duas assimetrias em relação ao SecOps. (a) O match de TI do Datadog é **feito na ingestão e só para frente**, enquanto o SecOps faz matching retroativo até a retenção (`alerts-iocs`). Um IOC novo no Datadog só aparece em `threat_intel.*` para logs que chegarem depois. Para o passado, é preciso buscar o valor diretamente. (b) As scheduled rules só veem logs **indexados**, e as real-time veem o que os Security Filters deixam passar. As duas populações não coincidem.

#### 3.3.8 Contrato mínimo aplicado ao Datadog

| # | Elemento | D1 oficial (só pela doc) | D3 comunitário (código) |
|---|---|---|---|
| 1 | Janela declarada | não documentado; DDSQL cai em 1 h silenciosamente quando o tempo é omitido `[DOC]` | `from`/`to` obrigatórios (zod) `[FATO]` |
| 2 | Teto de linhas no protocolo | `max_tokens` por tool `[DOC]` | `limit` do modelo, sem teto `[FATO]` |
| 3 | Timeout + cancelamento | não documentado | não |
| 4 | Teto de bytes com truncamento declarado | **sim, declarado**: *"Responses are truncated… The tools respond to AI agents with instructions on how to request more information"* `[DOC]` | não |
| 5 | Zero tipado | não documentado | **não**: `meta` descartado `[FATO]` |
| 6 | Eco do re-parse | não documentado | não |
| 7 | Binding | n/a | n/a |
| 8 | Prévia de escopo | não; porém `get_datadog_log_index` dá os insumos | não |
| 9 | Degradação anunciada | Flex em retry até falhar, com mensagem de capacidade `[DOC]` | não |

### 3.4 O que é conhecimento e o que é ferramenta

Critério usado `[INFERÊNCIA]`: vira **conhecimento** (skill/reference) o que o agente precisa *raciocinar* e que muda devagar. Vira **ferramenta** o que precisa ser *imposto* (não depender de o modelo lembrar), o que depende do estado do tenant, e o que produz evidência.

#### 3.4.1 Conhecimento (skill + references)

| Reference proposta | Conteúdo | Fonte primária | Envelhece? |
|---|---|---|---|
| `udm-semantica.md` | tabela dos substantivos (§3.1.1), `event_type` × campos obrigatórios, campos agrupados, armadilha `target.user` em login | `udm-usage`, `udm-field-list` | devagar |
| `yaral-busca-e-stats.md` | sintaxe de filtro, `match`/`outcome`/`order`/`limit`, multi-stage, funções, escape, precedência, armadilhas de unnesting e de minúsculas | `udm-search`, `statistics-…`, `multi-stage-yaral`, `yara-l-issues`, `yara-l/expressions` | médio |
| `secops-limites.md` | tabela §3.1.9 **com data e URL** por linha | `udm-search`, `search-api`, `service-limits` | rápido: precisa de revisão periódica |
| `datadog-busca.md` | atributo × facet × tag, case-sensitivity, wildcards, CIDR, arrays, reservados, padrão, OCSF | `search_syntax`, `facets`, `attributes_naming_convention`, `standard-attributes`, `open_cybersecurity_schema_framework` | devagar |
| `datadog-cobertura.md` | tabela §3.3.3 (índice, exclusão, cota, Flex, archive, Security Filters) | `indexes`, `flex_logs`, `rehydrating`, `customize-which-logs…` | médio |
| `zero-resultados.md` | taxonomia §3.6 com o teste de cada causa | todas as acima | médio |
| `hipoteses/*.md` | por hipótese: `event_type`/`source` candidatos, query modelo, contraprova, falso positivo comum | G5 e §3.5 | médio |
| `fontes/<log_type>.md` | **por fonte do banco**: quais campos o parser preenche, `event_type` gerados, quirks | **interno** (parsers e pipelines da organização) | quando o parser muda |

`[INFERÊNCIA]` A última linha tem o maior ganho e é a única que pesquisa pública não supre. Ela corresponde ao `data_sources/*.yml` do Splunk (`projects/D05.md`, `reviews/telemetry-review.md` T-04). Sem ela, o agente escreve queries sintaticamente válidas sobre campos que o parser do banco não preenche.

#### 3.4.2 Ferramenta (código)

| Capacidade | Por que precisa ser código | Alternativas | Trade-off |
|---|---|---|---|
| **Validador pré-execução** | sintaxe e limites não devem depender do modelo | (a) `:validateQuery` server-side via SDK (SecOps); (b) lint local de padrões conhecidos (crase × aspas, `(` inicial, campo repetido em `sum`, `match` sem `outcome` original para valores case-sensitive); (c) para Datadog, checagem local de `@` × tag, faceta exigida para operador numérico (a lista de facets vem da API) | (a) é a fonte da verdade mas gasta cota; (b) é barato e incompleto; (c) depende de cache de facets |
| **Executor read-only com orçamento** | impor janela, teto, cota por caso e allowlist | (a) MCP remoto oficial + allowlist no guard; (b) wrapper próprio sobre o SDK `secops` e a API v2 do Datadog; (c) os dois (§1.4 O3) | (a) sem código, mas sem tipagem do zero; (b) contrato completo, com código e credencial para manter |
| **Tipador de resultado** | o zero precisa carregar o motivo | dentro do executor; ou como pós-processador do resultado do MCP oficial, se o MCP repassar `moreDataAvailable`/`meta` | como pós-processador depende do formato não estável do MCP oficial |
| **Probe de cobertura** | P2: provar que a fonte existe na janela antes de concluir ausência | SecOps: stats por `metadata.log_type` (+ `parsed = false` em raw); Datadog: `get_datadog_log_index` + aggregate por `source`, `storage_tier` | custa 1 a 3 queries por hipótese |
| **Registrador de evidência** | query, janela, tenant/índices, tier, status, contagens, truncamento → `evidence-log.md` + `raw/` | extensão de `scripts/cases.py` ou do próprio executor | precisa mudar o template do caso |
| **Query builder por hipótese** | gerar a variante "campo padrão OR campo de origem OR OCSF" e as variantes de identidade (e-mail/SID/userid) | código com templates; ou skill que instrui e o validador confere | código é rígido; a skill depende do modelo |
| **Allowlist gerada** | fail-closed para servidores com centenas de tools | `sync-agents.py` lê as anotações `Read Only Hint` do G2 / a lista de write tools do D1 e escreve `scripts/policy.json` | muda o padrão do guard de `pass` para `deny` nesses servidores |

### 3.5 Exemplos de query por hipótese (com fonte)

Cada exemplo diz se é **verbatim da fonte** ou **construído** a partir da sintaxe documentada. Nenhum foi executado.

**H1. Password spray**
- SecOps, regra oficial, verbatim (trecho), [`rw_windows_password_spray_T1110_003.yaral`](https://github.com/chronicle/detection-rules/blob/main/rules/community/microsoft/windows/rw_windows_password_spray_T1110_003.yaral) `[FATO]`:
  ```
  events:
    $login.metadata.event_type = "USER_LOGIN"
    $login.metadata.vendor_name = "Microsoft"
    $login.principal.hostname = $hostname
    $login.target.user.userid = $user
    $login.security_result.action = "BLOCK"
  match:
    $hostname over 30m
  outcome:
    $target_user_distinct_count = count_distinct($user)
  condition:
    #user > 10
  ```
  Nota: agrupa por `principal.hostname`. Spray vindo de fora costuma ter `principal.ip` sem hostname, e então o agrupamento correto seria por IP. `[INFERÊNCIA]`
- SecOps, versão de hunt como stats, **construída** sobre o exemplo oficial *"Top IPs by user count"* de [`statistics-aggregations-in-udm-search`](https://docs.cloud.google.com/chronicle/docs/investigation/statistics-aggregations-in-udm-search) `[HIPÓTESE]`:
  ```
  metadata.event_type = "USER_LOGIN"
  security_result.action = "BLOCK"
  match:
      principal.ip
  outcome:
      $users = count_distinct(target.user.userid)
      $fails = count_distinct(metadata.id)
  order:
      $users desc
  limit:
      50
  ```
- Datadog: a regra pronta [`def-000-47i` "Password spray attack observed"](https://docs.datadoghq.com/security/default_rules/def-000-47i/) (beta) descreve *"a single source IP attempts to authenticate against multiple user accounts"* sobre Okta, CloudTrail, Auth0 e M365 e usa `@ocsf.src_endpoint.ip`. A página não mostra a query. `[DOC]` Versão **construída** para a Aggregate API, que depende de `@evt.outcome` e `@usr.id` serem facets e dos valores reais de `evt.outcome` na fonte `[HIPÓTESE]`:
  ```json
  {"filter": {"query": "@evt.outcome:failure", "from": "now-24h", "to": "now", "indexes": ["*"]},
   "group_by": [{"facet": "@network.client.ip", "limit": 50, "missing": "sem_ip",
                 "sort": {"type": "measure", "aggregation": "cardinality", "metric": "@usr.id", "order": "desc"}}],
   "compute": [{"aggregation": "cardinality", "metric": "@usr.id", "type": "total"}]}
  ```

**H2. Execução de LOLBin (certutil para download)**
- SecOps, regra oficial port de Sigma, verbatim (trecho), [`suspicious_download_via_certutil_exe.yaral`](https://github.com/chronicle/detection-rules/blob/main/rules/community/microsoft/windows/suspicious_download_via_certutil_exe.yaral) `[FATO]`:
  ```
  $process.metadata.event_type = "PROCESS_LAUNCH"
  (
      re.regex($process.target.process.file.full_path, `\\certutil\.exe$`) nocase or
      $process.src.process.file.full_path = "certutil.exe" nocase
  )
  (
      strings.contains(strings.to_lower($process.target.process.command_line), "urlcache ") or
      strings.contains(strings.to_lower($process.target.process.command_line), "verifyctl ")
  )
  strings.contains(strings.to_lower($process.target.process.command_line), "http")
  ```
  Nota: o processo lançado está em `target.process` e o pai em `principal.process` (§3.1.1). O ramo `src.process.file.full_path = "certutil.exe"` parece mapear o `OriginalFileName` do Sigma para `src`, mas isso depende do parser. `[INFERÊNCIA]`
- Datadog: nenhum exemplo de LOLBin foi encontrado nas páginas lidas. O campo depende do pipeline (Windows Event Logs content pack/OCSF). Passo **construído**: descobrir o campo com `ddsql_schema_search_unstructured_fields` restrito à fonte e depois buscar, por exemplo, `source:windows* @<campo_command_line>:*certutil*urlcache*`. `[HIPÓTESE]` Lembrete: a busca de atributo é case-sensitive, então `*CertUtil*` não casa.

**H3. Login de conta de serviço fora do padrão**
- SecOps, regra oficial, verbatim (trecho), [`gcp_service_account_key_used_from_multiple_countries.yaral`](https://github.com/chronicle/detection-rules/blob/main/rules/community/gcp/gcp_service_account_key_used_from_multiple_countries.yaral) `[FATO]`:
  ```
  $gcp.metadata.log_type = "GCP_CLOUDAUDIT"
  $gcp.security_result.action = "ALLOW"
  $gcp.principal.ip_geo_artifact.location.country_or_region != ""
  $gcp.principal.ip_geo_artifact.network.organization_name != /google/
  $gcp.security_result.detection_fields["key_id"] = $sa_key_id
  match:
    $sa_key_id over 1h
  outcome:
    $dc_principal_ip_country = count_distinct($gcp.principal.ip_geo_artifact.location.country_or_region)
  condition:
    $gcp and $dc_principal_ip_country > 2
  ```
  Nota: a guarda `!= ""` antes de usar o campo enriquecido segue a recomendação de `yara-l-issues` §12. Sem ela, um evento ainda sem GeoIP conta como país vazio. `[DOC]`
- Generalização para contas de serviço do banco, **construída** com multi-stage (baseline × recente), sobre [`multi-stage-yaral`](https://docs.cloud.google.com/chronicle/docs/investigation/multi-stage-yaral) `[HIPÓTESE]`: estágio 1 = hosts de origem por conta nos últimos 30 dias (teto de multi-stage); raiz = logins das últimas 24 h cujo par (conta, host) não está no estágio 1. Depende de uma **lista de contas de serviço** (data table ou reference list), que é dado interno.
- Datadog: o método **New Value** (*"detecting logins from a new country by grouping on user with a 7-day learning period"*) e o **Impossible Travel** (`@network.client.geoip`) de [`create_rule`](https://docs.datadoghq.com/security/cloud_siem/detect_and_monitor/custom_detection_rules/create_rule/) são as formas nativas. `[DOC]` Para hunting ad hoc sem criar regra, a forma é um **historical job** (que é escrita) ou uma consulta DDSQL que compare as janelas. `[INFERÊNCIA]`

**H4. DNS para domínio recém-registrado**
- SecOps, regra oficial, verbatim (trecho), [`dns_query_to_recently_created_domain.yaral`](https://github.com/chronicle/detection-rules/blob/main/rules/community/threat_intel/dns_query_to_recently_created_domain.yaral) `[FATO]`:
  ```
  $dns.metadata.event_type = "NETWORK_DNS"
  $dns.network.dns.questions.name = $dns_query
  $dns.principal.user.userid = $user
  $whois.graph.entity.hostname = $dns_query
  $whois.graph.metadata.entity_type = "DOMAIN_NAME"
  $whois.graph.metadata.vendor_name = "WHOIS"
  $whois.graph.entity.domain.creation_time.seconds > 0
  2592000 > timestamp.current_seconds() - $whois.graph.entity.domain.creation_time.seconds
  match:
    $user over 1h
  condition:
    $dns and $whois
  ```
  Notas: (a) `timestamp.current_seconds()` torna a regra **relativa ao momento da execução**, e num retrohunt "criado há menos de 30 dias" passa a ser contado a partir de hoje, não da data do evento `[INFERÊNCIA]`; (b) agrupa por `principal.user.userid`, e DNS de resolvedor sem usuário não entra `[INFERÊNCIA]`; (c) depende do contexto WHOIS fornecido pelo Google (*"whois data provided by GCTI"*, comentário da regra) `[FATO]`.
- Variante de prevalência, verbatim, [`network_http_low_prevalence_domain_access.yaral`](https://github.com/chronicle/detection-rules/blob/main/rules/community/threat_intel/network_http_low_prevalence_domain_access.yaral) `[FATO]`: `$prevalence.graph.metadata.source_type = "DERIVED_CONTEXT"`, `domain.prevalence.day_count = 10`, `rolling_max <= 3`.
- Datadog: nenhum enriquecimento WHOIS foi encontrado nas páginas lidas. A alternativa documentada é TI própria por reference table ou STIX (domínios suportados), com match **apenas para logs posteriores** à ativação da tabela (§3.3.7). `[DOC]` Com a lista de NRD vinda do harness (WhoisXMLAPI já está em `.mcp.json`, servidor `cti-extra`), a busca **construída** seria `@dns.question.name:(<d1> OR <d2> …)`, limitada pelo tamanho da query. `[HIPÓTESE]`

**H5. Entidade vista pela primeira vez (pivô de IOC)**
- SecOps, verbatim (trecho), [`network_connection_first_seen_in_past_day.yaral`](https://github.com/chronicle/detection-rules/blob/main/rules/community/threat_intel/network_connection_first_seen_in_past_day.yaral) `[FATO]`, **com o defeito de CIDR** descrito em G5:
  ```
  not net.ip_in_range_cidr ($network.target.ip, "10.0.0.0/24")
  not net.ip_in_range_cidr ($network.target.ip, "172.16.0.0/20")
  $entity.graph.metadata.source_type = "DERIVED_CONTEXT"
  86400 > timestamp.current_seconds() - $entity.graph.entity.artifact.first_seen_time.seconds
  ```
- Busca simples de IOC por tipo, verbatim, `extensions/google-secops/skills/hunt/SKILL.md` (G4) `[FATO]`: `principal.ip = "IOC" OR target.ip = "IOC" OR network.ip = "IOC"`; o campo agrupado `ip` da UDM Search cobre esses papéis e também `observer`/`intermediary` (§3.1.1).
- Datadog, verbatim de [`search_syntax`](https://docs.datadoghq.com/logs/explorer/search_syntax/) `[DOC]`: `source:vpc NOT(CIDR(@network.client.ip, 13.0.0.0/8)) CIDR(@network.destination.ip, 15.0.0.0/8)`.

**H6. Volume de login ao longo do tempo (baseline)**
- SecOps, verbatim de [`statistics-aggregations-in-udm-search`](https://docs.cloud.google.com/chronicle/docs/investigation/statistics-aggregations-in-udm-search) `[DOC]`:
  ```
  metadata.event_type = "USER_LOGIN"
  $security_result = security_result.action
  $security_result = "ALLOW"
  $date = timestamp.get_date(metadata.event_timestamp.seconds, "America/Los_Angeles")
  match:
      $security_result, $date
  outcome:
      $event_count = count(metadata.id)
  ```
  Para o banco o fuso seria `"America/Sao_Paulo"`. Usar `count(metadata.id)` aqui não infla, porque `metadata.id` não é repetido; `count` sobre um campo repetido inflaria (§3.1.4). `[INFERÊNCIA]`

### 3.6 Limitações das plataformas que afetam a semântica de "zero resultados"

Cada linha é uma causa documentada de zero, ou de contagem menor que a real, **sem erro**. A coluna "teste" é o que um tipador de resultado ou um probe precisaria checar. As causas vêm de `[DOC]`; o teste é `[INFERÊNCIA]`.

| # | Plataforma | Causa | Fonte | Teste / tipagem |
|---|---|---|---|---|
| Z1 | SecOps | Dado ainda não disponível: UDM 2 a 15 min; stats só *"after ingestion processing completes"*; janelas > 30 dias atrasam os eventos recentes | `expected-data-availability-for-search`, `statistics-…` | janela termina em `agora − margem`; senão `zero_inconclusivo(latência)` |
| Z2 | SecOps | Enriquecimento pendente (<1% na primeira passada); match em campo enriquecido dá falso negativo, e exclusão em campo nulo dá falso positivo | `data-enrichment`, `yara-l-issues` §11–12 | se a query usa campo **E**, repetir após o reprocessamento ou guardar `!= ""` |
| Z3 | SecOps | Run Test com dados reconciliados: *"may show 'No Results' for alerts that fired live"* | `yara-l-issues` §13 | `test_rule` vazio não prova ausência |
| Z4 | SecOps | Campo errado para o papel (`principal.user` × `target.user` em login; `email` × `user`) | `udm-usage`; exemplo no G1 | variantes de papel e de identidade; ou campo agrupado |
| Z5 | SecOps | Parser não mapeia o campo (*"Unmapped values remain in the raw log"*) ou o log falhou no parse | `parsing-overview`, `search-raw-logs` | Raw Log Search `parsed = false` + substring do valor |
| Z6 | SecOps | IOC matching restrito: sem URL; campos por pacote (10 × 17); contexto ±5 dias; aba focada em domínios | `alerts-iocs` | `get_ioc_match` vazio → busca direta por campo |
| Z7 | SecOps / Datadog | RBAC de dados: o usuário vê só um subconjunto (SecOps Data RBAC; Datadog *log restriction queries*) | `alerts-iocs`; `mcp_server` | registrar a identidade e o escopo de RBAC da consulta |
| Z8 | SecOps | Retenção (12 meses padrão; raw conta pela ingestão, UDM pelo evento) e janelas máximas por tipo (STATS 90 d; JOIN 14 a 90 d; MCP remoto ~1 mês) | `about/data-retention`, `udm-search`, G2 | rejeitar ou partir janelas acima do teto da superfície |
| Z9 | SecOps | Truncamento: `moreDataAvailable` sem next-page token; stats com `max_values=60` no MCP local, sem flag | `search-api`, G1/G3 | `parcial(truncado)` sempre que o teto for atingido |
| Z10 | SecOps | ECG não determinístico entre execuções | `udm-search` | pivô de entidade não serve como prova de ausência |
| Z11 | SecOps | Case-sensitivity: busca é case-insensitive por padrão, `match:` vem em minúsculas; `nocase` não vale para enum | `udm-search`, `yara-l/expressions` | ao contar valores codificados, projetar o original no `outcome` |
| Z12 | SecOps | Evento com timestamp futuro em relação à ingestão não gera detecção multievento; true-up em ~4 h/30 h | `yara-l-issues` §15, `run-frequency` | detecção ausente em janela recente fica `inconclusiva` até o true-up |
| Z13 | Datadog | Log excluído por exclusion filter ou acima da cota diária não é indexado | `indexes` | `get_datadog_log_index`: listar exclusões e cota na janela |
| Z14 | Datadog | Flex/online-archives fora da busca padrão (`storage_tier` padrão `indexes`) | `search-logs-post`, `flex_logs` | registrar o tier; repetir em `flex` antes de concluir ausência |
| Z15 | Datadog | Arquivo (S3/GCS) não indexado: só Archive Search ou rehydration | `rehydrating` | lacuna explícita se o período estiver só no archive |
| Z16 | Datadog | `meta.status: timeout` ou warning de índice inválido, com HTTP 200 e resultado parcial | `search-logs-post`, `aggregate-events` | `parcial(timeout)` / `parcial(índice inválido)`; o D3 descarta isso |
| Z17 | Datadog | Busca de atributo case-sensitive; token especial em `message` não pesquisável sem grok; `*` não cruza palavras; wildcard entre aspas ignorado | `search_syntax` | variantes de caixa; preferir atributo parseado |
| Z18 | Datadog | Atributo sem facet: operador numérico e group by não funcionam; facet só é preenchido para logs novos | `search_syntax`, `facets` | checar se o facet existe e desde quando |
| Z19 | Datadog | Atributo padrão ou alias atualizado só vale para logs novos; vários sources num destino aliasam só um | `attributes_naming_convention` | OR entre o atributo padrão e o de origem |
| Z20 | Datadog | TI e Security Filters: match de TI só em logs posteriores à tabela; Security Filter não vê campos enriquecidos; scheduled rule só vê logs indexados | `threat_intelligence`, `customize-which-logs…`, `create_rule` | `threat_intel.*` vazio não prova ausência; buscar o valor direto |
| Z21 | Datadog | DDSQL sem tempo explícito usa a janela global de 1 h | `ddsql_reference` | exigir `from_timestamp`/`to_timestamp` |

`[INFERÊNCIA]` Isso sugere uma taxonomia mínima para o tipador, compatível com a regra do harness ("zero resultados num dork é inconclusivo"):
- `zero_confirmado`: a fonte existe na janela (probe P2 positivo), o campo é preenchido pelo parser/pipeline (reference por fonte), não houve truncamento, timeout nem warning, a janela respeita a latência, e o tier e os índices consultados cobrem o período.
- `zero_inconclusivo(motivo)`: qualquer das condições acima falhou ou não foi verificada. O motivo vem da coluna de testes (Z1 a Z21).
- `parcial(motivo)`: há resultado, mas truncado, com timeout ou com índice inválido.
- `erro(motivo)`: validação, cota (429) ou permissão.

### 3.7 Padrões reutilizáveis: como reimplementar

1. **Probe → query → tipagem (P1+P2).** Um executor recebe `{plataforma, hipótese, query, janela, fontes_esperadas}` e faz quatro coisas: (i) valida (`:validateQuery` no SecOps; no Datadog, lint de `@`/facet contra uma lista de facets em cache); (ii) roda o probe de cobertura por fonte; (iii) roda a query com teto fixado pelo operador; (iv) devolve `status` conforme §3.6 e grava em `raw/` a query efetiva, a janela, os índices/tier, as contagens e os sinais de corte. Dependência: SDK `secops` ou HTTP direto e o cliente da API v2 do Datadog. `[OPORTUNIDADE]`
2. **Allowlist derivada de anotação (P3).** O `sync-agents.py` já gera config a partir de `scripts/policy.json`. Uma seção nova `allow_only: {"secops-remote": "<lista>"}`, gerada das páginas `tools_list/*.md.txt` (campo *Read Only Hint*), muda o padrão para `deny` **só nesses servidores**, sem afetar os 9 atuais. `[OPORTUNIDADE]` Trade-off: a lista precisa ser regenerada quando o Google adicionar tools, e uma anotação errada do servidor passa direto.
3. **Orçamento por caso (P6).** Contador por `case_id` (arquivo em `cases/<id>/raw/`, ou memória do hook) com tetos derivados da §3.1.9 (por exemplo, uma fração dos 2.000 QPH e dos 120 stats/h por tenant) e o burst de 50/10 s do Datadog. O hook decide `ask` quando o teto é atingido. `[OPORTUNIDADE]` Trade-off: o `guard.py` hoje é stateless; manter estado entre chamadas exige um arquivo e trava de concorrência entre agentes.
4. **Reference por fonte (P5).** Um YAML por `log_type` (SecOps) ou `source` (Datadog) com `campos_preenchidos`, `event_types`, `exemplo_raw` (sanitizado), `quirks` e `validado_em`. O conteúdo é gerado uma vez com o probe (stats de `count` não vazio por campo) e revisado por quem mantém o parser. `[OPORTUNIDADE]` Trade-off: o conteúdo é sensível (topologia de log do banco) e pertence a `cases/` ou a um diretório fora do git, nunca ao repositório público.
5. **Formulação e alargamento registrados (contra o "broaden query").** Quando o agente alarga uma query depois de um zero, o executor grava as duas formulações e o motivo, e o relatório distingue "nada na formulação A" de "achado na formulação B". `[OPORTUNIDADE]`

---

## 4. Limitações desta investigação

- **Nada foi executado.** Não houve acesso a tenant SecOps nem a org Datadog. Todas as queries de §3.5 marcadas como construídas são `[HIPÓTESE]`, e mesmo as verbatim de G5 não foram compiladas. O comportamento dos MCPs remotos (truncamento, erro, envelope de zero) só é conhecido pela documentação.
- **Leitura por resumo.** Parte das páginas foi lida com WebFetch, que resume com um modelo pequeno. Pedi trechos verbatim, mas o resumo pode omitir ressalvas. As páginas baixadas inteiras e lidas com `grep`/`sed` foram: a referência do MCP do SecOps (`reference/mcp.md.txt`, 137 KB, e `tools_list/udm_search.md.txt`, 314 KB), as anotações das 70 tools remotas, e no Datadog `mcp_server/tools.md` (268 KB), `mcp_server/setup.md`, `rbac/mcp_access.md`, `mcp_server/code_execution.md`, `search-logs-post.md`, `aggregate-events.md`, `collect-multiple-logs-with-pagination.md`, `search_syntax.md`, `ddsql_reference.md`, `standard-attributes.md` e o OCSF.
- **Fatos vindos de busca e não de página lida.** Os números de run frequency e true-up (4 h/30 h × 5 h/24 h), os campos de composite detections, a mudança do ATI para `GTI_IOC` e GTI Score, o enum de métodos de detecção do Datadog e os detalhes de TI/STIX do Datadog vieram de resultados de busca restritos a `docs.cloud.google.com` e `docs.datadoghq.com`, sem abrir as páginas. Estão rotulados `[DOC]` + `[EXTERNO]` onde a fonte é o resumo da busca, e merecem conferência.
- **Não lidos.** A lista completa de campos UDM (`udm-field-list`); a referência de funções YARA-L campo a campo; curated detections e content hub; dashboards nativos (SecOps); SQL mode (GoogleSQL) da busca do SecOps, só mencionado em `udm-search`; módulos de admin do G1 (feed, parser, data table, watchlist) e o servidor `secops-soar` além da contagem; `chronicle/detection-rules/tools/content_manager`; no Datadog, Archive Search, Investigator, content packs, a lista completa de standard attributes e os limites de historical jobs (não encontrados na página `create_rule`).
- **Pendências de verificação que mudam conclusões.**
  1. Se um custom role só de leitura (por exemplo, `roles/chronicle.viewer` + `roles/mcp.toolUser`) basta para as tools read-only do MCP remoto do SecOps. A página de uso pede papéis de admin, e a de Gemini Enterprise cita `chronicle.viewer`.
  2. O formato real do erro e do zero no MCP remoto do SecOps e no MCP oficial do Datadog (se repassam `moreDataAvailable`, `meta.status` e `warnings`).
  3. O `page.limit` máximo real da API v2 de logs (1000 × 5000).
  4. Se `execute_code` do Datadog respeita *log restriction queries* do usuário. A doc diz que cada chamada é autorizada com as permissões do usuário, mas não testei.
  5. A latência de stats (o MCP local afirma 2 h; a doc não dá número).
  6. O rate limit real dos endpoints de leitura de logs do Datadog (só via header).
- **Sem dados do projeto.** Nenhuma busca na web usou nome, domínio, IOC ou caso do repositório CTI. Nenhum segredo foi lido.
- **Conteúdo de terceiros com forma de instrução.** A página do MCP do Datadog tem uma seção *"Instructions for AI agents"*, o G1/G2 têm "Agent Responsibilities" e "Next Steps" que sugerem ação de resposta, e o G4 tem "CRITICAL: Before executing any step…". Tudo isso foi lido como objeto de estudo e não seguido.
