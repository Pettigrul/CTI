# Descoberta de capacidades nas APIs do Google SecOps e do Datadog

> Ticket de pesquisa #5 do mapa #1 (`wayfinder`), slug `capability-discovery`. Data: 2026-11-27.
> Ticket dependente: #14, "Contrato de fonte de telemetria com descoberta de capacidades".
> **Método:** só documentação oficial pública, lida com WebFetch (`docs.cloud.google.com`, `docs.datadoghq.com`, `google.github.io/mcp-security`). Nenhuma API foi chamada e nenhum tenant ou org foi acessado. Nenhum código de terceiros foi executado. Nenhum dado de caso ou do repositório foi usado em busca. Conteúdo das páginas foi tratado como dado.
> **Rótulos:** `[DOC]` doc oficial lida; `[EXTERNO]` fonte não oficial ou só snippet de busca; `[FATO]` verificado em arquivo; `[INFERÊNCIA]`; `[HIPÓTESE]`.
> **Leitura por resumo:** o WebFetch resume com um modelo pequeno. Os pontos que mais pesam (DDSQL REST, `content_packs/states`, campos de `LogType`, `Instance.entitlement`) foram conferidos numa segunda leitura. A tabela papel × permissão do IAM do Chronicle (página de ~870 mil caracteres) foi lida em blocos, e merece conferência antes de virar regra (ver Limitações).

---

## 1. Pergunta

O que as APIs e os MCPs públicos do Google SecOps e do Datadog expõem para um adaptador **de leitura** descobrir capacidades em tempo de execução? Isso inclui log types e fontes ingeridas, campos e valores presentes, metadado de campo UDM, índices, retenção e tiers, facets e schema, linguagens de consulta, funções de agregação, estatística, janela e correlação, entity graph, analytics nativos, e limites, cotas e paginação. Para cada item: endpoint ou tool MCP, permissão de leitura, e se a descoberta é por API ou só pela doc. Só o delta sobre a T3.

## 2. Já coberto pela pesquisa anterior

Citado, não repetido. Caminhos relativos a `docs/research/th-harness-evolution/`.

| Tema | Onde |
|---|---|
| Papéis UDM (`principal`, `target`, `observer`…), campos agrupados, `event_type` × `log_type` | `topics/T3-google-secops-datadog.md` §3.1.1–3.1.2 |
| `:validateQuery` (dialeto, `queryType`), UDM Lookup/`find_udm_field_values` e suas restrições, `test_rule` | T3 §3.1.3 |
| Stats na UDM Search (11 funções), unnesting, minúsculas em `match:`, truncamento de `array`, 120 stats/h, multi-stage | T3 §3.1.4 |
| Raw Log Search (`parsed = false`, 1 QPM), parser × extension, enriquecimento não retroativo | T3 §3.1.5 |
| ECG `graph.entity.*`, aliasing, prevalência, `summarize_entity`/`lookup_entity` | T3 §3.1.6 |
| YARA-L: seções, joins, janelas, composite detections, run frequency, cotas de regra | T3 §3.1.7 |
| Retrohunt e seus limites | T3 §3.1.8 |
| Janelas máximas por tipo (UDM 365 d, STATS 90 d…), cotas 1.000/2.000 QPH, `moreDataAvailable` sem page token, timeout, retenção de 12 meses | T3 §3.1.9 |
| IOC matching e ATI | T3 §3.1.10 |
| MCP remoto do SecOps (70 tools anotadas), MCP local `google/mcp-security`, SDK `secops`; contrato de 9 elementos | T3 §3.2 |
| Datadog: atributo/facet/tag, sintaxe, case-sensitive, o que é ou não pesquisável (exclusão, cota diária, Flex, archives, Security Filters) | T3 §3.3.1–3.3.3 |
| Aggregate API (funções, `group_by` exige facet, 10.000 buckets), DDSQL `dd.logs` com padrão de 1 h, Workspaces | T3 §3.3.4 |
| Descoberta de schema no Datadog: `ddsql_schema_search_unstructured_fields`, pipelines, índices, schemas de signals | T3 §3.3.5 |
| `POST /api/v2/logs/events/search` (`meta.status`, `warnings`), `page.limit` 1000 × 5000, rate limit só em header, MCP 50 chamadas/10 s | T3 §3.3.6 |
| Cloud SIEM: tipos de regra e métodos, reference tables, TI só para frente | T3 §3.3.7 |
| UDM (estrutura, 105 `event_type`), export para BigQuery, OCSF no Datadog | `topics/T4-log-analysis-telemetry-awareness.md` T4-03, T4-09 |
| Padrões P2 (probe de cobertura), P5 (schema por fonte), P7 (teto e truncamento explícito) | T3 §1.2; T4 §1.2 |
| Alternativas de acesso e de representação | `04-architecture-opportunity-map.md` E1, E2; `03-opportunity-catalog.md` OP-B2, OP-B3 |

A T3 descreveu **o que cada plataforma sabe fazer** e lista os mecanismos de descoberta de schema. Ela não respondeu **por qual endpoint, com qual permissão** o adaptador lê as próprias capacidades do tenant (o que foi ingerido, o que o principal vê, qual o pacote, qual a retenção). Este arquivo cobre esse delta, mais as famílias de funções YARA-L, o GoogleSQL, os dashboards nativos, a API REST de DDSQL e as leituras do Cloud SIEM que a T3 não abriu.

## 3. Achados

### 3.1 Google SecOps

#### 3.1.1 Mapa de descoberta (endpoint, permissão, papel)

Paths relativos a `https://chronicle.<região>.rep.googleapis.com`, com `{instance}` = `projects/*/locations/*/instances/*`. "viewer" = `roles/chronicle.viewer`.

| O que descobrir | Endpoint | Versão | Permissão IAM | No viewer? | Tool MCP remota | Por API? |
|---|---|---|---|---|---|---|
| Catálogo de log types e indício de ingestão | `GET /{instance}/logTypes` (`orderBy` só `data_size`) | v1, v1beta, v1alpha | `chronicle.logTypes.list` | **não** | `list_log_types` (read-only) | sim |
| Volume por product source | `GET /{instance}:queryProductSourceStats` | v1, v1alpha | `chronicle.events.queryProductSourceStats` | sim | — | sim |
| Janela de dados disponível | `POST /{instance}/legacy:legacySearchCustomerStats` | v1alpha | `chronicle.legacies.legacySearchCustomerStats` | sim | — | sim |
| Totais de ingestão (sem quebra) | `legacy:legacySearchIngestionStats` | v1alpha | `chronicle.legacies.legacySearchIngestionStats` | não verificado | — | sim |
| Feeds | `GET /{instance}/feeds` | v1alpha | `chronicle.feeds.list` | **não** | `list_feeds` | sim |
| Forwarders | `forwarders.list` | v1alpha | `chronicle.forwarders.list` | sim | — | sim |
| Parsers por log type | `logTypes.parsers.list` | v1alpha | `chronicle.parsers.list` | **não** | `list_parsers` (read-only) | sim |
| Campos usados no tenant | `GET /{instance}:suggestQueryFields` | v1alpha | `chronicle.instances.suggestQueryFields` | sim | — | sim |
| Valores e campos que casam um termo | `GET /{instance}:findUdmFieldValues` (`query`, `limit`; `hasMoreMatches`) | v1, v1alpha | `chronicle.events.findUdmFieldValues` | sim | — | sim |
| Schema UDM completo (tipos, enums) | **não existe endpoint** | — | — | — | — | **só doc** (`udm-field-list`) |
| Pacote, retenção contratada, volume | `GET /{instance}` → `entitlement` | só v1alpha | `chronicle.instances.get` | sim | — | sim, com ressalva |
| Escopos de Data RBAC | `GET /{instance}/dataAccessScopes` | v1alpha | `chronicle.dataAccessScopes.list` | sim | — | sim |
| Labels de Data RBAC | `GET /{instance}/dataAccessLabels` | v1alpha | `chronicle.dataAccessLabels.list` | **não** | — | sim |
| Regras, regras curadas, detecções | `GET /{instance}/rules`; `curatedRules.list`; `legacy:legacySearchDetections` | v1 / v1alpha | `chronicle.rules.list`, `chronicle.curatedRules.list`, `chronicle.legacies.legacySearchDetections` | sim | `list_rules`, `get_rule`, `list_rule_detections` | sim |
| Data tables e reference lists | `dataTables.list`, `dataTableRows.list`, `referenceLists.list` | v1 | `chronicle.dataTables.list`, `chronicle.dataTableRows.list`, `chronicle.referenceLists.list` | sim | `list_data_tables`, `list_data_table_rows`, `get_reference_list` | sim |
| Dashboards nativos e consulta a eles | `nativeDashboards.list`; `POST /{instance}/dashboardQueries:execute` | v1alpha | `chronicle.nativeDashboards.list`, `chronicle.dashboardQueries.execute` | sim | — | sim |
| Validação da query | `:validateQuery` | v1, v1alpha | `chronicle.events.validateQuery` | sim | — (T3 §3.1.3) | sim |

Fontes: lista de métodos da instância v1alpha [DOC] https://docs.cloud.google.com/chronicle/docs/reference/rest/v1alpha/projects.locations.instances ; permissões e papéis [DOC] https://docs.cloud.google.com/iam/docs/roles-permissions/chronicle ; tools MCP [DOC] https://docs.cloud.google.com/chronicle/docs/reference/mcp .

#### 3.1.2 O papel viewer não basta para listar o que foi ingerido

- `[DOC]` O `roles/chronicle.viewer` ("Read-only access to the Chronicle API resources") **não contém** `chronicle.logTypes.list`, `chronicle.parsers.list`, `chronicle.feeds.list` nem `chronicle.dataAccessLabels.list`. Na tabela de permissões, as três primeiras aparecem só em `roles/chronicle.admin`, `roles/owner`, `roles/admin`, `roles/iam.securityReviewer` e `roles/iam.securityAuditor`. O viewer tem o vizinho `chronicle.logTypeSchemas.list`. https://docs.cloud.google.com/iam/docs/roles-permissions/chronicle
- `[DOC]` O viewer **contém** a superfície de busca e de entidade: `chronicle.events.udmSearch`, `.searchRawLogs`, `.validateQuery`, `.findUdmFieldValues`, `.queryProductSourceStats`, `chronicle.searchSessions.search`, `chronicle.queries.suggestSql`, `chronicle.entities.find`, `.findRelatedEntities`, `.summarize`, `.searchEntities`, `chronicle.instances.get`, `chronicle.instances.suggestQueryFields`, `chronicle.dashboardQueries.execute`, `chronicle.dataAccessScopes.list`, `chronicle.globalDataAccessScopes.permit`. (mesma URL)
- `[DOC]` A página do MCP remoto continua pedindo `roles/mcp.toolUser`, `roles/chronicle.admin` e `roles/chronicle.soarAdmin`, com a nota *"Optional: Configure custom IAM roles with the permissions needed for the Chronicle API methods invoked by the MCP tools"*. Não há tabela tool → permissão. https://docs.cloud.google.com/chronicle/docs/secops/use-google-secops-mcp
- `[DOC]` Read-only no MCP remoto pode ser imposto por **IAM deny policy** sobre `mcp.googleapis.com/tools.call` com a condição `api.getAttribute('mcp.googleapis.com/tool.isReadOnly', false) == false`. Os atributos valem só em deny policy, não em allow policy. https://docs.cloud.google.com/mcp/prevent-read-write-tool-use
- `[INFERÊNCIA]` Isso responde em parte a pendência 1 da T3 (§4): viewer + `mcp.toolUser` cobre busca, entidade, regras e dashboards, mas **não** cobre `list_log_types`, `list_parsers` e `list_feeds`, embora as duas primeiras sejam anotadas read-only. A descoberta do catálogo de fontes pede um custom role (viewer + `logTypes.list` + `parsers.list` + `feeds.list`) ou um papel mais amplo (`iam.securityReviewer`). A deny policy por `isReadOnly` se soma a qualquer das duas.

#### 3.1.3 O que foi ingerido, e quando

- `[DOC]` O recurso `LogType` traz `lastIngestedTime` (*"The last time the log type was ingested"*), `collectionTime` (*"The time of the most recent log collection for this log type"*, output only, vazio se nunca houve coleta), `feedCount` (*"populated from FeedManagementService"*, `-1` em erro), `isCustom`, `parserType` (`CUSTOM_PARSER`/`PREBUILT_PARSER`), `golden`, `productSource` e `displayName` (*"the tag used in YARA-L rules and search queries"*). https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.logTypes
- `[DOC]` A página marca `lastIngestedTime` como *required*, não *output only*. A doc não diz em que `view` esses campos vêm preenchidos. `[HIPÓTESE]` Pode ser preciso `view=FULL`, e o valor pode ser aproximado.
- `[DOC]` `queryProductSourceStats` devolve `productSourceStats[]` com `productSource`, `dataSizeBytes` e `noData`. https://docs.cloud.google.com/chronicle/docs/reference/rest/v1alpha/projects.locations.instances/queryProductSourceStats
- `[DOC]` `legacySearchCustomerStats` devolve `oldestAvailableData`, `newestAvailableData`, `advancedSearchStartTimestamp` e `yaraL2AvailableTimeRange`. https://docs.cloud.google.com/chronicle/docs/reference/rest/v1alpha/projects.locations.instances.legacy/legacySearchCustomerStats `[INFERÊNCIA]` É a retenção **observada**, que é o que um "zero" precisa (a janela pedida cabe nos dados existentes?), e independe do contrato.
- `[DOC]` Ingestion metrics é fonte de dados de dashboard nativo (prefixo `ingestion`, 365 dias), e *"Some of these data sources are not yet available in YARA-L rules and Unified Data Model (UDM) search"*. https://docs.cloud.google.com/chronicle/docs/reports/native-dashboards `[INFERÊNCIA]` Pode ser lida por `dashboardQueries:execute`; os nomes de campo não foram confirmados.
- `[DOC]` Cloud Monitoring expõe `chronicle.googleapis.com/ingestion/log/bytes_count` no recurso `chronicle.googleapis.com/Collector`, com labels `log_type`, `collector_id`, `feed_name`, `ingestion_source` e `drop_reason_code`. A página não diz o papel de leitura. https://docs.cloud.google.com/chronicle/docs/ingestion/ingestion-notifications-for-health-metrics
- `[INFERÊNCIA]` Há quatro camadas de "fonte presente", de custo e permissão crescentes: (1) `logTypes.list` com `lastIngestedTime` (catálogo, exige permissão fora do viewer); (2) `queryProductSourceStats` (volume, viewer); (3) stats por `metadata.log_type` na janela da hipótese (T3 §3.1.2, cota de 120/h); (4) `parsed = false` no Raw Log Search (1 QPM). Só a (3) prova presença **na janela e em UDM**.

#### 3.1.4 Campos, valores e schema

- `[DOC]` Não há endpoint que devolva o schema UDM com tipos e enums. O schema completo está só em https://docs.cloud.google.com/chronicle/docs/reference/udm-field-list (o viewer tem `chronicle.logTypeSchemas.list`, que não foi aberto).
- `[DOC]` `suggestQueryFields` devolve `suggestions[].udmField` (*"The fully qualified UDM field name (e.g. "principal.ip")"*), ordenados *"by usage and relevance"*. https://docs.cloud.google.com/chronicle/docs/reference/rest/v1alpha/projects.locations.instances/suggestQueryFields `[INFERÊNCIA]` É o mais perto de "quais campos este tenant preenche", e é v1alpha.
- `[DOC]` `findUdmFieldValues` devolve `valueMatches[]`, `fieldMatches[]` e `hasMoreMatches`, e está em v1. https://docs.cloud.google.com/chronicle/docs/reference/rest/v1alpha/projects.locations.instances/findUdmFieldValues
- `[INFERÊNCIA]` O schema do SecOps é fixo e versionado pela doc. Um adaptador pode embutir a lista de campos como conhecimento estático e usar `suggestQueryFields` mais stats por campo para medir preenchimento. É o padrão P5 da T3 (schema por fonte), agora com uma fonte de API para alimentá-lo.

#### 3.1.5 Pacote, retenção e Data RBAC

- `[DOC]` O `Instance` da v1alpha tem `entitlement.packageTier` (*"Output only. The customer's package tier."*: `LEVEL_ONE`, `LEVEL_TWO`, `LEVEL_THREE`, `NEXUS`, `GUS`, `SOAR_STANDALONE_*`, `SCCE_LEVEL_*`), `entitlement.dataRetentionDuration` (*"The customer's data retention duration"*), `entitlement.dataVolume` (*"The data volume purchased in GB"*), `serviceStartTime` e `serviceEndTime`. O `Instance` da v1 só mostra `name`. https://docs.cloud.google.com/chronicle/docs/reference/rest/v1alpha/projects.locations.instances
- `[INFERÊNCIA]` O pacote importa para capacidade: o IOC matching cobre 10 campos no Enterprise e 17 no Enterprise Plus, e as cotas de regra mudam por pacote (T3 §3.1.7, §3.1.10). `[HIPÓTESE]` Não está documentado se `entitlement` vem preenchido para um principal viewer.
- `[DOC]` `dataAccessScopes.list` devolve *"all existing data access scopes for the customer"* e `globalDataAccessScopeGranted` (*"Whether or not global scope is granted to the user"*). https://docs.cloud.google.com/chronicle/docs/reference/rest/v1alpha/projects.locations.instances.dataAccessScopes/list
- `[DOC]` *"The Chronicle API Restricted Data Access role identifies a user as a scoped user"*; os escopos de cada usuário são atribuídos por IAM Conditions nesse papel. https://docs.cloud.google.com/chronicle/docs/administration/datarbac-overview
- `[INFERÊNCIA]` O adaptador sabe se enxerga tudo (`globalDataAccessScopeGranted`), mas, se for escopado, **quais** escopos lhe cabem está na policy IAM do projeto, não na Chronicle API. Ler isso pede `resourcemanager.projects.getIamPolicy`, que está fora do escopo de um adaptador de SIEM.

#### 3.1.6 Linguagens e analytics nativos (delta)

- `[DOC]` Famílias de funções YARA-L 2.0, comuns a *"Rules, Search, and Dashboard"*: `arrays.*` (concat, index_to_float/int/str, join_string, length, max, min, size), `bytes.to_base64`, `cast.*` (as_bool, as_float, as_int, as_string), `hash.*` (fingerprint2011, sha256), `group` (só na seção `events` de uma busca), `math.*` (abs, ceil, floor, geo_distance, is_increasing, log, pow, random, round, sqrt), `metrics.*` (métricas derivadas no `outcome`), `net.ip_in_range_cidr`, `optimization.sample_rate`, `re.*` (regex, capture, capture_all, replace), `strings.*` (20 funções, incluindo base64_decode, coalesce, extract_domain, extract_hostname, url_decode), `timestamp.*` (as_unix_seconds, current_seconds, get_date, get_day_of_week, get_hour, get_minute, get_timestamp, get_week, now) e `window.*` (avg, first, last, median, mode, range, stddev, variance). https://docs.cloud.google.com/chronicle/docs/yara-l/functions ; métricas: https://docs.cloud.google.com/chronicle/docs/detection/metrics-functions . O endereço antigo `/detection/yara-l-2-0-functions` responde 404.
- `[DOC]` **GoogleSQL na busca, Pre-GA** (*"covered by Pre-GA Offerings Terms"*): tabelas `events`, `graph`, `detections`, `cases` e `case_history`, e data tables pelo nome; *"all searches have a limit of 1,000,000 rows"*; *"You can run SQL queries programmatically by setting the `queryDialect` parameter to `SQL` in the `udmSearch` API call"*. https://docs.cloud.google.com/chronicle/docs/reference/standard-sql/getting-started-googlesql `[DOC]` Na v1, `udmSearch` tem `queryDialect` (`YL2` ou `SQL`); na v1alpha o parâmetro não aparece. `[EXTERNO]` Post de comunidade sobre release notes de 21/09/2026 chama de *public preview*.
- `[DOC]` `chronicle.queries.suggestSql` está no viewer, e `suggestSql`/`translateUdmQuery`/`translateYlRule` existem na instância v1alpha. (URL da lista de métodos acima)
- `[DOC]` **Busca de longa duração**: `POST /v1alpha/{instance}:search` com `dialect` `YL2`, `SQL` ou `RAW_LOG`, `resultLimit` padrão 10.000 e máximo 1.000.000; devolve uma `Operation`. Permissão `chronicle.searchSessions.search`. `[INFERÊNCIA]` É a forma de ultrapassar o teto de 10.000 de `udmSearch` e a janela de "~1 mês" do MCP, ao custo de lidar com operação assíncrona.
- `[DOC]` `udmSearch` v1: `GET /v1/{instance}:udmSearch`, `limit` (*"Anything over 10000 will be coerced to 10000"*), `stats` com `results`, `tooManyResults`, `hasJoin` e `hasDataTable`; sem page token. https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances/udmSearch
- `[DOC]` `searchRawLogs` v1alpha: `baselineQuery`, `baselineTimeRange`, `logTypes[]`, `caseSensitive`; `nextPageToken` *"used only to indicate whether more value matches are available"*. Permissão `chronicle.events.searchRawLogs` (viewer).
- `[DOC]` **Dashboards nativos**: `POST /v1alpha/{instance}/dashboardQueries:execute`, corpo com `query` (janela em `input.time_window`) e `filters[]`, resposta com `results[]`, `dialect` e `queryRuntimeErrors`; fontes de dados com janela própria (events 90 d; detection, graph, ingestion, ioc e ruleset 365 d); 1.000 linhas por padrão, até 10.000 com `limit`. https://docs.cloud.google.com/chronicle/docs/reports/native-dashboards
- `[DOC]` Entidades: `summarizeEntity` (sem paginação, até 1.000 entidades), `findRelatedEntities` (`limit` ≤ 100, sem paginação), `findEntity`, `searchEntities`, `findEntityAlerts` e `summarizeEntitiesFromQuery`. (lista de métodos v1alpha)
- `[DOC]` GA × alpha: em v1 estão `udmSearch` (com SQL), `findUdmFieldValues`, `queryProductSourceStats`, `summarizeEntity`, `findRelatedEntities`, `searchEntities` e `validateQuery`. Só em v1alpha: `searchRawLogs`, `suggestQueryFields`, `suggestSql`, o `search` de longa duração, `Instance.entitlement` e todos os `legacy:*`.
- `[HIPÓTESE]` A tool remota `udm_search` devolve `stats` e não tem parâmetro de dialeto. Uma query de stats pode passar por ela, o que contradiria em parte o "sem stats no MCP remoto" da T3 §1.4. Precisa de teste.

### 3.2 Datadog

#### 3.2.1 Mapa de descoberta (endpoint, permissão, papel)

Paths relativos a `https://api.<site>`. "Read Only" = Datadog Read Only Role.

| O que descobrir | Endpoint | Permissão | No Read Only? | Tool MCP oficial (toolset) | Por API? |
|---|---|---|---|---|---|
| Índices: filtro, exclusões, retenção, Flex, cota, estouro | `GET /api/v1/logs/config/indexes`, `…/indexes/{name}` | `logs_read_config` | sim | `list/get_datadog_log_index(es)` (`logs-configuration`) | sim |
| Ordem de roteamento | `GET /api/v1/logs/config/index-order` | `logs_read_config` | sim | — | sim |
| Pipelines e processadores | `GET /api/v1/logs/config/pipelines` | `logs_read_config` | sim | `list/get_datadog_log_pipeline(s)` (`logs-configuration`) | sim |
| Métricas derivadas de logs | `GET /api/v2/logs/config/metrics` | `logs_read_config` | sim | — | sim |
| Restrição de dados do principal | `GET /api/v2/logs/config/restriction_queries/user/{user_id}` (e `…/role/{role_id}`) | `logs_read_config` | sim | — | sim (public beta) |
| Volume por índice e hora | `GET /api/v1/usage/logs_by_index`; `GET /api/v2/usage/hourly_usage` | `usage_read` | **não** (Admin) | — | sim, com atraso de até 72 h |
| Volume quase em tempo real | Metrics API sobre `datadog.estimated_usage.logs.ingested_events/_bytes` | `metrics_read`/`timeseries_query` | sim | — | sim |
| Fonte de SIEM chegando | `GET /api/v2/security_monitoring/content_packs/states` | `security_monitoring_filters_read` **ou** `logs_read_index_data` | não verificado | — | sim (preview) |
| O que entra no Cloud SIEM | `GET /api/v2/security_monitoring/configuration/security_filters` | `security_monitoring_filters_read` | não verificado | — | sim |
| Supressões que afetam regras | `GET /api/v2/security_monitoring/configuration/suppressions`, `…/suppressions/rules/{rule_id}` | `security_monitoring_suppressions_read` | não verificado | `get_datadog_security_suppressions` (`security`) | sim |
| Regras (inclui default) | `GET /api/v2/security_monitoring/rules` | `security_monitoring_rules_read` | sim | `get_datadog_security_detection_rules` (`security`) | sim |
| Signals | `POST /api/v2/security_monitoring/signals/search`; `GET …/signals/{id}`, `…/investigation_queries`, `…/entities` | `security_monitoring_signals_read` | sim | `search_/get_/analyze_datadog_security_signal(s)` (`security`) | sim |
| Risco por entidade | `GET /api/v2/security-entities/risk-scores` | `security_monitoring_signals_read` | sim | — | sim (public beta) |
| Contexto de entidade (identidade) | `GET /api/v2/security_monitoring/entity_context` | `siem_entities_read` | **não** (Admin) | — | sim (preview) |
| Schema de logs | DDSQL `dd.logs` + `ddsql_schema_*` | `timeseries_query` + acesso à fonte | — | `ddsql_schema_search_unstructured_fields`, `ddsql_schema_get_table_columns` (`ddsql`) | só via MCP; REST não tem tool de schema |
| Lista de facets/measures | **sem API pública** | — | — | — | **só UI** |
| Reference tables | `GET /api/v2/reference-tables/tables`, `…/{id}/rows` | `reference_tables_read` | sim | `list_reference_tables`, `list/get_reference_table_rows` (`reference-tables`) | sim |

Fontes: https://docs.datadoghq.com/api/latest/ (páginas citadas abaixo) e https://docs.datadoghq.com/account_management/rbac/permissions/ ; tools MCP: https://docs.datadoghq.com/bits_ai/mcp_server/tools/ .

#### 3.2.2 Índices, retenção, tier e cobertura

- `[DOC]` `GET /api/v1/logs/config/indexes` devolve, por índice: `name`, `filter.query`, `exclusion_filters[]` (`name`, `is_enabled`, `filter.query`, `sample_rate`, `sample_attribute`), `num_retention_days` (Standard), `num_flex_logs_retention_days` (*"total days … across Standard and Flex Tier"*), `daily_limit`, `daily_limit_reset`, `daily_limit_warning_threshold_percentage`, `tags` e `is_rate_limited` (read-only; o índice *"has exceeded its daily limit"*). https://docs.datadoghq.com/api/latest/logs-indexes/get-all-indexes.md
- `[INFERÊNCIA]` Com esses campos, o adaptador declara por índice: retenção Standard, retenção Flex (diferença), se está descartando por cota **agora** (`is_rate_limited`) e o que as exclusões tiram. Junto com `index-order` (*"the first index whose filter matches"*), dá para dizer para qual índice um log de dada `source` iria. É a matéria-prima do "zero" que a T3 §3.3.3 pedia.
- `[DOC]` `logs_by_index` (`start_hr`, `end_hr`, `index_name`) devolve `event_count`, `index_name` e `retention` por hora, mas *"Usage data is delayed by up to 72 hours"*, tem retenção de 15 meses e pede `usage_read`, que é do Admin Role. https://docs.datadoghq.com/api/latest/usage-metering/get-hourly-usage-for-logs-by-index.md ; https://docs.datadoghq.com/api/latest/usage-metering/
- `[DOC]` As métricas `datadog.estimated_usage.logs.ingested_events`/`ingested_bytes` contam *"including excluded logs"* e têm as tags `datadog_index`, `datadog_is_excluded`, `service` e `status`. A margem de erro é de *"10-20%"*. https://docs.datadoghq.com/account_management/billing/usage_metrics/estimated_usage_metrics/ ; https://docs.datadoghq.com/logs/log_configuration/logs_to_metrics/ `[INFERÊNCIA]` Provam "chegou volume do service X no índice Y, e quanto foi excluído" quase em tempo real, com permissão de leitura comum. Não têm tag `source` documentada nem provam um evento.
- `[DOC]` `content_packs/states` (*"This endpoint is in preview and is subject to change"*) devolve por content pack `status` (`install`, `activate`, `initializing`, `active`, `warning`, `broken`, `not_configured`), `logs_seen_from_any_index` (*"Whether logs for this content pack have been seen in any Datadog index in the last 72 hours"*), `data_last_seen` (`not_seen`, `within_24_hours`, `within_24_to_72_hours`, `over_72h_to_30d`, `over_30d`), `filters_configured`, `meta.cloud_siem_index_incorrect` e `meta.sku`. https://docs.datadoghq.com/api/latest/security-monitoring/get-content-pack-states.md `[INFERÊNCIA]` É o único sinal nativo, nas duas plataformas, de "a fonte X está chegando" já classificado por recência, mas só cobre fontes com content pack.
- `[DOC]` `security_filters` devolve `query`, `exclusion_filters[]`, `filtered_data_type`, `is_builtin` e `is_enabled`. https://docs.datadoghq.com/api/latest/security-monitoring/get-all-security-filters.md

#### 3.2.3 Schema, facets e restrição de acesso

- `[DOC]` Não há API pública para listar facets ou measures de logs, nem para standard attributes. `[EXTERNO]` Uma issue do provider Terraform cita um endpoint interno não documentado (`/api/v1/logs/scopes/{scope_id}/facets`). https://github.com/DataDog/terraform-provider-datadog/issues/225 `[INFERÊNCIA]` Como `group_by` exige facet (T3 §3.3.4), o adaptador só descobre que um atributo é agregável tentando agregar e lendo o erro, ou por configuração declarada.
- `[DOC]` DDSQL `dd.logs` tem colunas fixas (`timestamp`, `host`, `source`, `service`, `status`, `message`, `trace_id`, `id`, `ingest_size_in_bytes`, `random_draw`…); atributos `@x` vão em `columns` e *"Must follow with AS (…)"*; `storage` *"Defaults to 'hot'. Use 'flex_tier'"*. https://docs.datadoghq.com/ddsql_reference/data_directory/dd/dd.logs.dataset/
- `[DOC]` Pipelines devolvem `filter.query`, `is_enabled`, `is_read_only` e `processors[]` tipados (`grok-parser`, `attribute-remapper`, `date-remapper`, `category-processor`…). https://docs.datadoghq.com/api/latest/logs-pipelines/get-all-pipelines.md `[INFERÊNCIA]` Os remappers mostram, por `source`, quais atributos de origem viram atributo padrão, que é o mapeamento que a T3 §3.3.1 dizia estar "nos pipelines".
- `[DOC]` Restriction queries (*"This endpoint is in public beta"*): `GET /api/v2/logs/config/restriction_queries/user/{user_id}` (*"Get all restriction queries for a given user"*) devolve `attributes.restriction_query`; também por role e por id; `page[size]` máximo 100; permissão `logs_read_config`. https://docs.datadoghq.com/api/latest/logs-restriction-queries/get-all-restriction-queries-for-a-given-user.md `[INFERÊNCIA]` Diferente do SecOps, aqui o próprio adaptador consegue ler **a query que restringe o que ele vê**, e anexá-la ao resultado.

#### 3.2.4 Linguagens e analytics nativos (delta)

- `[DOC]` **DDSQL tem API REST pública**, não só Editor e MCP: `POST /api/v2/ddsql/query/tabular` e `POST /api/v2/ddsql/query/tabular/fetch` (por `query_id`). *"This endpoint requires the `timeseries_query` permission"*, e o principal precisa de acesso à fonte, que `timeseries_query` *"does not grant"*. `row_limit` *"Defaults to 5,000… Must be between 1 and 10,000 inclusive"*; `time.from_timestamp` e `time.to_timestamp` em ms são obrigatórios (*"Results from static tables… are not affected by the time window"*); a resposta é `running` com `query_id` opaco ou `completed`. A página não diz preview nem documenta timeout ou validade do `query_id`. https://docs.datadoghq.com/api/latest/ddsql/execute-a-tabular-ddsql-query.md ; https://docs.datadoghq.com/api/latest/ddsql/fetch-the-result-of-a-ddsql-query.md
- `[INFERÊNCIA]` Na REST, a janela é obrigatória, ao contrário do padrão silencioso de 1 h do Editor e do MCP (T3 §3.3.4, §3.3.8). Para evidência, a REST atende o elemento 1 do contrato e o MCP não.
- `[DOC]` Funções DDSQL: agregação (MIN, MAX, COUNT, SUM, AVG, BOOL_AND/OR, ARRAY_AGG, `APPROX_PERCENTILE … WITHIN GROUP`), janela (RANK, ROW_NUMBER, LEAD, LAG, FIRST_VALUE, LAST_VALUE, NTH_VALUE), regex ICU (REGEXP_LIKE, REGEXP_MATCH, REGEXP_REPLACE), JSON (`json_extract_path(_text)`, `json_array_elements(_text)`), tempo (DATE_TRUNC, DATE_BIN, EXTRACT, TO_TIMESTAMP), `inet` e `hstore` (tags). `approx_count_distinct` não está documentado. https://docs.datadoghq.com/ddsql_reference/
- `[DOC]` Só UI, sem API encontrada: Log Workspaces (https://docs.datadoghq.com/logs/workspaces/), Calculated Fields (`#campo`, *"temporary and do not persist beyond your Log Explorer session"*, até 5; https://docs.datadoghq.com/logs/explorer/calculated_fields/), Transactions (agrupamento por atributo com Duration e Maximum Severity; https://docs.datadoghq.com/logs/explorer/analytics/transactions/) e Patterns (*"based on 10,000 log samples"*; https://docs.datadoghq.com/logs/explorer/analytics/patterns/).
- `[DOC]` Logs to Metrics é avaliado na ingestão e só sobre logs dos *"past 20 minutes"*. `[INFERÊNCIA]` Não serve para janela passada.
- `[DOC]` Reference tables: até 200 colunas, uma primary key, tipos STRING/INT32; fontes `LOCAL_FILE`, `S3`, `GCS`, `AZURE`, `SERVICENOW`, `SALESFORCE`, `DATABRICKS`, `SNOWFLAKE`; `POST /api/v2/reference-tables/queries/batch-rows`. https://docs.datadoghq.com/api/latest/reference-tables/list-tables.md

#### 3.2.5 Cloud SIEM: leitura × escrita

- `[DOC]` `GET /api/v2/security_monitoring/rules`: `page[size]` ≤ 100, `query` por type/source/tags; cada regra traz `isDefault`, `isEnabled`, `isDeleted`, `deprecationDate`, `queries`, `cases`, `filters`, `referenceTables` e `schedulingOptions`. https://docs.datadoghq.com/api/latest/security-monitoring/list-rules.md
- `[DOC]` Exigem **`security_monitoring_rules_write`**: `POST …/rules/validation`, `POST …/rules/test` (roda sobre logs de amostra enviados no corpo, `ruleQueryPayloads`, e devolve `results[]` booleano) e `POST /api/v2/siem-historical-detections/jobs` (*"in beta"*). https://docs.datadoghq.com/api/latest/security-monitoring/test-a-rule.md ; https://docs.datadoghq.com/api/latest/security-monitoring/run-a-historical-job.md `[INFERÊNCIA]` Num adaptador só de leitura, validação e teste de regra **não estão disponíveis** no Datadog, ao contrário do `:validateQuery` do SecOps, que está no viewer.
- `[DOC]` `POST …/signals/search`: `filter{query,from,to}`, `page{limit,cursor}` (padrão 10, máximo não documentado), `meta.page.after`. https://docs.datadoghq.com/api/latest/security-monitoring/get-a-list-of-security-signals.md
- `[DOC]` Entidades: `risk-scores` (`page[size]` ≤ 1000, `filter[query]`, `from` padrão de 2 semanas; devolve `riskScore`, `severity`, `signalsDetected`, `first/lastDetected`). https://docs.datadoghq.com/api/latest/entity-risk-scores/list-entity-risk-scores.md `entity_context` (preview, só `siem_entity_identity`, `from` padrão now-7d, `limit` 250, permissão `siem_entities_read` do Admin). https://docs.datadoghq.com/api/latest/security-monitoring/get-entity-context.md
- `[INFERÊNCIA]` O toolset `investigator` do MCP é o Bits AI genérico, não um Investigator de Cloud SIEM; não foi achada API do Investigator.

#### 3.2.6 MCP oficial: o que serve à descoberta

- `[DOC]` Endpoint `https://mcp.<site>/v1/mcp`; `?toolsets=a,b` escolhe toolsets; sem o parâmetro, só `core`; `all` traz todos os GA exceto `chat`; existem `omit_tools=` e o header `X-Datadog-MCP-Toolsets`. Permissões `mcp_read` (Read Only Role) e `mcp_write`, além da permissão do recurso. https://docs.datadoghq.com/bits_ai/mcp_server/setup/
- `[DOC]` Tools de descoberta: `core` (`search_datadog_logs`, `analyze_datadog_logs`), `logs-configuration` (índices, pipelines; archives pede Logs Read Archives), `ddsql` (`ddsql_get_spec`, `ddsql_schema_search_tables`, `ddsql_schema_get_table_columns`, `ddsql_schema_search_unstructured_fields`, `ddsql_run_query`, `ddsql_search_saved_queries`), `security` (schemas de signals e regras, signals, IoC, supressões), `reference-tables`, `audit-trail`. https://docs.datadoghq.com/bits_ai/mcp_server/tools/
- `[INFERÊNCIA]` O MCP não tem tool para security filters, content packs, restriction queries, risk scores, usage ou facets. A descoberta de cobertura e de restrição fica **só na REST**; a de schema por frequência fica **só no MCP**.

### 3.3 Limites, cotas e paginação (delta)

| Superfície | Limite | Fonte |
|---|---|---|
| SecOps `udmSearch` v1 | `limit` coagido a 10.000; sem page token; `stats.tooManyResults` | [DOC] `udmSearch` v1 |
| SecOps `search` v1alpha | `resultLimit` 10.000 padrão, até 1.000.000; assíncrono | [DOC] |
| SecOps GoogleSQL | 1.000.000 linhas por busca | [DOC] `getting-started-googlesql` |
| SecOps `dashboardQueries:execute` | 1.000 padrão, 10.000 máx.; janela por fonte (events 90 d) | [DOC] `native-dashboards` |
| SecOps `findRelatedEntities` / `summarizeEntity` | ≤ 100 / ≤ 1.000, sem paginação | [DOC] |
| SecOps `rules.list` | `pageSize` ≤ 1.000 (5.000 com `view=CONFIG_ONLY`) | [DOC] |
| Datadog DDSQL REST | `row_limit` 1–10.000 (padrão 5.000); timeout não documentado | [DOC] |
| Datadog rules / historical jobs / restriction queries | página ≤ 100 | [DOC] |
| Datadog risk scores / hourly_usage | página ≤ 1.000 / ≤ 500 | [DOC] |
| Datadog signals search | padrão 10, máximo não documentado | [DOC] |
| Datadog `logs-queries/list` (v1) e search v2 | `limit` até 1.000 pelo guia de paginação | [DOC] https://docs.datadoghq.com/logs/guide/collect-multiple-logs-with-pagination/ |
| Datadog rate limits de logs, signals, usage, DDSQL | não publicados: *"not comprehensive of all rate limits"*; só headers `X-RateLimit-*` | [DOC] https://docs.datadoghq.com/api/latest/rate-limits/ |
| Datadog usage metering | atraso de até 72 h | [DOC] |

`[INFERÊNCIA]` As cotas de busca do SecOps são publicadas (T3 §3.1.9). As do Datadog, para leitura de logs, só se descobrem em tempo de execução pelos headers. O orçamento por caso (P6 da T3) precisa, no Datadog, ser alimentado pelo próprio adaptador a partir de `X-RateLimit-Remaining`.

## 4. Implicações para o ticket dependente (#14)

Sem decidir: são insumos e tensões que o contrato precisa enfrentar.

1. **Descoberta é em camadas, e cada camada tem permissão e frescor próprios.** O catálogo (log types, índices), a presença recente (`lastIngestedTime`, `content_packs/states`, métricas estimadas), a presença na janela (stats, aggregate) e o schema efetivo (`suggestQueryFields`, `ddsql_schema_search_unstructured_fields`) são fontes diferentes. Um campo único "capabilities" esconderia que cada camada pode faltar por permissão. `[INFERÊNCIA]`
2. **A falta de permissão para descobrir é um estado de primeira classe.** Com o viewer do SecOps, `logTypes.list` falha; com o Read Only do Datadog, `usage_read` e `siem_entities_read` falham. O contrato pode precisar distinguir "capacidade ausente na plataforma", "presente, mas sem permissão" e "não verificada", no mesmo espírito do zero tipado. `[INFERÊNCIA]`
3. **Parte das capacidades só é descobrível pela doc.** O schema UDM completo, a lista de funções YARA-L e DDSQL, a existência de facets no Datadog, os limites de janela e as cotas do SecOps não têm endpoint. Um manifesto estático por plataforma, versionado com data e URL, parece inevitável ao lado da descoberta por API. `[INFERÊNCIA]`
4. **As extensões nativas são assimétricas e não se reduzem a um denominador.** SecOps: YARA-L com `window.*`, `metrics.*`, multi-stage, ECG e (Pre-GA) GoogleSQL sobre `events`/`graph`/`detections`. Datadog: DDSQL com window functions e JOIN, Aggregate API com percentis, Transactions e Patterns só na UI, risk score por entidade. Um plano de query comum cobre filtro, janela, contagem e group by; o resto cabe em "extensão nativa com dialeto declarado" (`YL2`, `SQL`, `RAW_LOG`, `DDSQL`, `logs-search`). `[INFERÊNCIA]`
5. **O dialeto e a superfície mudam limites.** O mesmo SecOps tem `udmSearch` (10.000, sem paginação), `search` (até 1.000.000, assíncrono), dashboards (10.000) e o MCP (~1 mês). O Datadog tem REST DDSQL (janela obrigatória) e MCP DDSQL (1 h padrão). A capacidade descoberta precisa estar ligada à **superfície**, não só à plataforma, como a T3 §3.1.9 já apontava para janelas. `[INFERÊNCIA]`
6. **Validação de query não é simétrica num principal só de leitura.** O SecOps valida busca (`:validateQuery`) com o viewer. O Datadog não tem validador de busca de logs, e validar ou testar regra exige `security_monitoring_rules_write`. Uma etapa "validar" no plano de query precisaria de fallback declarado no Datadog. `[INFERÊNCIA]`
7. **O que o principal não vê é descobrível só no Datadog.** O Datadog devolve a restriction query do usuário; o SecOps só diz se o escopo é global. Isso afeta o que o envelope de evidência consegue declarar sobre visibilidade. `[INFERÊNCIA]`
8. **O mock e os logs fornecidos precisam simular as mesmas camadas.** Se o contrato expuser catálogo, presença, schema e restrição, o adaptador de mock precisa fingir os quatro, inclusive "sem permissão", para que o eval exercite os caminhos de zero inconclusivo. `[INFERÊNCIA]`
9. **Muita coisa útil é v1alpha, preview ou beta.** `suggestQueryFields`, `searchRawLogs`, `entitlement`, `legacy:*` (SecOps); `content_packs/states`, `entity_context`, restriction queries, risk scores, historical jobs (Datadog); GoogleSQL é Pre-GA. Um contrato que dependa delas precisa tolerar a ausência. `[INFERÊNCIA]`

## 5. Limitações e pendências

- **Nada foi executado.** Nenhum endpoint foi chamado; todos os campos e comportamentos são da documentação. A forma real das respostas, inclusive para principais sem permissão, é desconhecida.
- **Papéis × permissões do Chronicle a conferir.** A ausência de `logTypes.list`, `parsers.list` e `feeds.list` no `roles/chronicle.viewer` apareceu em duas leituras independentes da página de IAM (a lista do papel e a linha da permissão), mas a página foi lida em blocos e resumida por modelo. Conferir com a página do papel ou com `gcloud iam roles describe roles/chronicle.viewer` (fora deste ticket, que não toca ambiente real) antes de desenhar um custom role.
- **Não confirmado (SecOps):** se `Instance.entitlement` vem preenchido para quem não é admin; se `lastIngestedTime`/`collectionTime` exigem `view` específico (e por que `lastIngestedTime` é *required*); o papel mínimo para as métricas do Cloud Monitoring; os campos da fonte `ingestion` em `dashboardQueries:execute`; se a tool remota `udm_search` aceita stats; o mapeamento tool MCP → permissão (a doc não tem); como um usuário escopado lê os próprios escopos pela Chronicle API (não há método); o conteúdo de `logTypeSchemas.list`; status GA do GoogleSQL (doc diz Pre-GA, comunidade diz public preview).
- **Não confirmado (Datadog):** permissão de leitura de historical jobs (`GET …/jobs` não cita); máximo de `page.limit` em signals search; rate limits de logs, signals, usage e DDSQL; scopes OAuth de índices, pipelines, restriction queries, logs-metrics, reference tables e risk scores (as páginas citam só a permissão); o que `rules/validation` devolve; tag `source` nas métricas `estimated_usage`; Flex em `hourly_usage`; timeout do DDSQL e validade do `query_id`; se `rules` devolve regras default desativadas ou removidas; se há API para facets, Workspaces, Patterns, Transactions ou Calculated Fields (não encontrada).
- **Pendências da T3 §4 ainda abertas:** formato do zero e do erro nos MCPs oficiais; `page.limit` real da v2 (o guia diz 1.000); se `execute_code` respeita restriction queries; latência de stats.
- **Leitura por resumo.** As páginas foram lidas com WebFetch, que resume com um modelo pequeno. Os itens que sustentam as implicações 2, 4, 5 e 7 foram conferidos numa segunda leitura direta (DDSQL REST, `content_packs/states`, `LogType`, `Instance`). Os demais merecem conferência antes de virar código.
