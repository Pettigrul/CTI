# T4 — Análise de logs independente de plataforma, modelos de dados, telemetry awareness e extensibilidade

> Frente R7 · Data: 2026-11-27 · Etapa: Discovery & Deep Research. Este arquivo não decide arquitetura.
> **Método:** inspeção estática de clones rasos em `scratchpad/clones/` (lista e commits em §4), de `refs/tenzir`
> (commit `c3abc87`, 2026-09-18), de arquivos avulsos baixados por `raw.githubusercontent.com` e da documentação
> oficial (Google SecOps, Datadog, DuckDB, MITRE). Nenhum código de terceiros foi executado.
> **Regra de delta:** pySigma (`threat-hunting-benchmark/projects/D02.md`) e Security-Datasets (`.../E01.md`) já
> tinham relatório, então aqui entra só o delta. A revisão `.../reviews/telemetry-review.md` (T-12, T-13, T-15) é o
> ponto de partida para telemetry awareness.
> **Caminhos:** os caminhos de arquivo citados são relativos à raiz do repositório de cada referência.

---

## 1. Síntese para consolidação

### 1.1 Os achados que mais importam

1. **[FATO] Já existe um mapeamento publicado e testado entre UDM (Google SecOps) e OCSF, e ele perde dados.**
   O pacote `google` de `tenzir/library` (PR 158, 2026-06-13) traz `google::ocsf::from_udm` e
   `google::udm::from_ocsf`, com testes em `google/tests/`. O mapa de eventos (`google/operators/ocsf/udm/event/map.tql`,
   490 linhas) traduz 51 valores de `metadata.eventType` para classes OCSF 1.9.0. Ele só preserva o registro UDM
   original em `unmapped` quando cai no fallback `class_uid = 0` (linhas finais do arquivo). Nos eventos mapeados, o
   que não tem destino some. [INFERÊNCIA] Quem usar esse mapa em vez de consultar o UDM nativo vai perder campo em
   silêncio. A tradução serve para trocar dado entre ferramentas, mas não serve de evidência.

2. **[FATO] Normalizar não obriga a apagar o original, e os três schemas maduros já reservam lugar para ele.** OCSF tem
   `raw_data`, `raw_data_hash`, `unmapped`, `metadata.original_time`, `metadata.original_event_uid`,
   `metadata.transformation_info_list` e `metadata.loggers` (`events/base_event.json`, `dictionary.json`,
   `objects/metadata.json`, versão 1.10 de 2026-11-20). ECS tem `event.original` (não indexado, `index: false`) e
   `event.hash` (`schemas/event.yml`). O Datadog Cloud SIEM grava o OCSF à parte, num atributo `ocsf` dedicado, ao lado
   do log original [DOC]. [INFERÊNCIA] O padrão a copiar é o envelope: o evento normalizado leva o original, o hash
   dele e a cadeia de transformações. Converter e descartar o original fica de fora.

3. **[FATO] A Microsoft escolheu normalizar na query, e o ASIM mostra como fazer isso barato.** O parser
   `imProcessCreate` (`Parsers/ASimProcessEvent/Parsers/imProcessCreate.yaml`, atualizado em 2026-11-27) une parsers
   por fonte e aceita **parâmetros de filtragem** (`starttime`, `endtime`, `commandline_has_any`, `hashes_has_any`…).
   Cada parser de fonte aplica esses filtros **sobre o dado bruto, antes de normalizar**: em
   `vimProcessCreateMicrosoftSysmon.yaml` há `EventData has_any (commandline_has_any)` antes do parse. Um watchlist
   `ASimDisabledParsers` desliga parsers sem editar código. [INFERÊNCIA] Para o harness, esse é o desenho mais
   próximo de "consultar o Chronicle ou o Datadog sem reingerir": manter uma camada fina de entidades, levar o filtro
   para a fonte nativa e normalizar só o resultado.

4. **[FATO] O ATT&CK passou a ter uma chave de telemetria que máquina lê.** Na v18 (out/2025), *Data Sources*
   foram depreciados e entraram *Detection Strategies* e *Analytics* (691 e 1.739 no Enterprise) [DOC]. O
   `attack-data-model` define `x_mitre_log_sources` com tuplas únicas `(name, channel)` no Data Component
   (exemplos: `sysmon`/`1`, `auditd`/`SYSCALL`). O Analytic tem `x_mitre_log_source_references`, a tupla
   `(data_component_ref, name, channel)`, e `x_mitre_mutable_elements`, que são os parâmetros ajustáveis
   (`src/schemas/sdo/data-component.schema.ts`, `analytic.schema.ts`). A versão atual é a v20 (2026-10-13) [EXTERNO], o que o DeTT&CT corrobora com `ATTACK_VERSION = '20'` (`constants.py:211`) [FATO].
   [INFERÊNCIA] Essa tupla é a chave natural para um registro de telemetria: liga técnica → analytic → fonte de log →
   o que existe no ambiente. Ninguém precisa inventar taxonomia.

5. **[FATO] O ecossistema Sigma ganhou avaliação local de eventos, e isso muda o que D02 concluiu.** O pySigma 2.1.0
   (2026-11-09) trouxe `sigma.matching`, que avalia eventos contra regras em Python, com correlação e regex RE2 por
   padrão (`sigma/matching/*.py`, 947 linhas; `docs/guides/matching.rst`). O próprio guia diz que o módulo não serve
   para alto volume e aponta o **rsigma** (`timescale/rsigma`, MIT, v0.28.0 de 2026-11-24). O rsigma é um motor
   Rust com entrada JSON, syslog 3164/5424, logfmt, CEF, EVTX, texto e OTLP, autodetecção por linha
   (`crates/rsigma-runtime/src/input/auto.rs`) e um **MCP server** com `evaluate_events`, `lint_rules`,
   `convert_rules` e `list_fields`, cujo acesso a arquivos fica confinado a um diretório (`crates/rsigma-mcp/src/input.rs`,
   `resolve_confined_path`). [INFERÊNCIA] Para logs entregues pelo operador, dá para avaliar Sigma localmente sem
   SIEM. Na época do D02, isso exigia Chainsaw, Hayabusa ou Zircolite, só para EVTX.

6. **[FATO] Os backends Sigma para as duas plataformas da organização são frágeis.** `pysigma-backend-datadog` está
   **arquivado** (2025-04-29) e preso a `pysigma ~=0.11.14`. `pySigma-backend-secops` (AttackIQ, `devel` no
   diretório de plugins, último push 2025-11-28) declara `pysigma = "^1.0.0"` (`pyproject.toml`), mas o pySigma atual
   é o 2.1.2. Dois pontos fortes do backend SecOps: valida campos contra um `udm_field_schema.json` (1.681 linhas) e
   gera YARA-L 2.0 (`sigma/backends/secops/secops.py`). [INFERÊNCIA] "Traduzir Sigma para Chronicle e Datadog" depende
   hoje de pacotes que ninguém mantém para a versão corrente. Tratar Sigma como única via para essas plataformas é um
   risco que dá para medir.

7. **[FATO] Detectar lacuna temporal na telemetria já é capacidade de ferramenta, não ideia.** O Chainsaw 2.18
   `analyse gaps` aponta saltos de `RecordID` e intervalos sem evento acima de um limiar (`--min-time-gap-minutes`,
   padrão 30) em EVTX (`src/main.rs:307-332`, `src/analyse/gaps.rs`). O Timesketch tem o analyzer `win_evtxgap.py`. O
   Hayabusa 4.5 tem `log-metrics`, `eid-metrics` e `computer-metrics` (`src/main.rs:817-821`). O Google SecOps
   exporta uma tabela de *ingestion metrics* para o BigQuery [DOC]. [INFERÊNCIA] Esses são os sensores de
   completude que um registro de telemetria precisaria consumir.

8. **[FATO] O padrão "o agente consulta, não lê" tem implementação e evidência empírica.** O MCP da MotherDuck
   limita linhas e caracteres (`max_rows=1024`, `max_chars=50000`) e marca `truncated: true` ao truncar
   (`src/mcp_server_motherduck/database.py:350-393`). O Zircolite achata eventos numa tabela SQLite `logs` com
   `row_id INTEGER PRIMARY KEY` (`zircolite/core.py:561`). O analyzer LLM do Timesketch devolve `_id` e `_index` de
   cada evento (`timesketch/lib/analyzers/llm_log_analyzer.py:96-107`). Três artigos de 2026 sustentam a abordagem:
   arXiv 2604.25846 (SQL sobre Suricata, verdito com evidência bruta extraída), 2603.18196 (biblioteca de queries
   ligada ao ATT&CK, com ablação mostrando que o filtro por query é essencial) e 2606.10281 (AuditBench). [EXTERNO]

9. **[EXTERNO] Log é entrada adversarial.** O arXiv 2605.24421 ("Poisoning the Watchtower") mede injeção de
   prompt por campos de log controlados pelo atacante (user-agent, URL, DNS, username). *Persona hijack* suprimiu 68%
   dos logs maliciosos com classificador ingênuo, e *context manipulation* em sumarização chegou a 96% sem defesa e
   38% com saída restrita. [INFERÊNCIA] Mandar volume ao LLM custa token e também amplia a superfície de injeção.
   Agregar antes e devolver o bruto só sob demanda, como dado citado e não como instrução, é controle de segurança,
   além de economia.

10. **[FATO] Nenhuma referência separa "não observável" de "não observado" como estado de primeira classe.** O
    DeTT&CT chega perto: pontua visibilidade como razão de *data components* disponíveis sobre aplicáveis por sistema
    (`data_source_mapping.py:78-112`) e qualidade em 5 dimensões, `device_completeness`, `data_field_completeness`,
    `timeliness`, `consistency` e `retention` (`sample-data/data-sources-endpoints.yaml`). Mas é um inventário
    declarado à mão, sem ligação com execução de query. [INFERÊNCIA] Esse é o espaço em que o harness pode passar as
    referências (§3.4).

### 1.2 Padrões reutilizáveis (detalhe em §3)

| # | Padrão | De onde vem | Como reimplementar (resumo) |
|---|---|---|---|
| P1 | **Envelope de evidência**: normalizado + `raw` + `raw_hash` + `source_ref` + `transformations[]` | OCSF base_event/metadata, ECS `event.original`/`event.hash` | toda linha extraída ganha `ev_ref = sha256(raw)` + `(arquivo, offset/linha)` ou `(plataforma, id nativo)`; o normalizado nunca substitui o bruto |
| P2 | **Normalização sob demanda com filtro empurrado para a fonte** | ASIM `im*`/`vim*` + parâmetros | uma função por (entidade, fonte) que aceita filtros tipados; o filtro é aplicado no dialeto nativo antes do mapeamento |
| P3 | **Camada fina de entidades** (poucos papéis: ator, alvo, src, observador) em vez de schema completo | UDM nouns, OCSF `observables`, ECS `related.*`, OSSEM-DM `<entidade> <verbo> <entidade>` | normalizar só ~15 campos-pivô (ip, host, user, processo, hash, domínio, url) + tempo; o resto fica nativo |
| P4 | **Chave de telemetria ATT&CK `(name, channel)`** | `attack-data-model` v18+ | registro de telemetria indexado por essa tupla; cada entrada liga a uma fonte concreta (índice, log_type, tabela) |
| P5 | **Qualidade de fonte em dimensões declaradas** | DeTT&CT (5 dims 0–5) | mesma grade, mas com campo `medido_em`/`evidência` e valores calculados por query quando possível |
| P6 | **Sensor de lacuna** (saltos de RecordID, buracos de tempo, contagem por host/dia) | Chainsaw `analyse gaps`, Hayabusa `*-metrics`, SecOps ingestion metrics | job de perfilamento que grava `coverage.json` por fonte antes do hunt |
| P7 | **Consulta com teto e truncamento explícito** | MotherDuck MCP `max_rows`/`max_chars`/`truncated` | toda ferramenta de query devolve `{rows, row_count_total, truncated, query_hash}`; zero linhas vem com o estado de cobertura |
| P8 | **Ponteiro estável para o evento** | Zircolite `row_id`, Timesketch `_id`/`_index`, OCSF `original_event_uid` | o LLM cita `ev_ref`; uma ferramenta `get_event(ev_ref)` devolve o bruto, marcado como não confiável |
| P9 | **Mapa de pré-condição de logsource** (categoria Sigma → provider + EventID) | Chainsaw `mappings/sigma-event-logs-all.yml` `preconditions` | tabela declarativa que diz que eventos uma categoria exige; serve para saber se a regra **pode** casar |
| P10 | **Template mining para texto livre** | Drain3, LILAC (cache de templates), LogParser-LLM | agrupar linhas em templates; o LLM vê templates + contagens, nunca as linhas; LLM só para templates novos |

### 1.3 Lacunas comprovadas do harness atual

- [FATO] Não há ferramenta, skill, schema ou script de análise de log, Sigma, query language, SIEM ou telemetria
  interna. O `grep` por `duckdb|sigma|evtx|ocsf|udm|chronicle|datadog|telemetr` em `.agents/skills`, `scripts`,
  `templates`, `.mcp.json` e `docs/ROADMAP.md` só acha 2 menções a "sigma" em `.agents/skills/google-dorking/data/packs.json`
  (catálogo de dorks), e "telemetria" no `AGENTS.md:31` significa telemetria **de terceiros** (VT, Shodan).
- [FATO] `evidence-log.md` tem as colunas `SHA-256` e `Artefato` (`templates/case/evidence-log.md`;
  `scripts/cases.py:26`). [INFERÊNCIA] Já existe ponto de extensão para ponteiro por evento, mas a granularidade hoje
  é de coleta, não de registro.
- [FATO] `iocs.csv` tem `indicator,type,veredito,confianca,fontes,primeira_vez,tlp,comentario`
  (`templates/case/iocs.csv`). Não há campo de entidade observada em telemetria interna (host, conta, sessão).
- [INFERÊNCIA] A regra "Zero resultados num dork é *inconclusivo*" (`AGENTS.md`) é a semente certa. Ela ainda não
  vale para telemetria e não diferencia "a fonte não existe", "a fonte existe mas não cobre o período ou os
  ativos" e "a fonte cobre e não há ocorrência".

### 1.4 Oportunidades (com trade-off)

- [OPORTUNIDADE] **Store local de investigação em DuckDB por caso** (`cases/<id>/work/*.duckdb` ou Parquet), com os
  arquivos brutos imutáveis em `raw/`, sandbox (`enable_external_access=false` + `allowed_directories`) e uma
  ferramenta de query com teto. Ganho: logs de qualquer tamanho sem tocar o contexto. Custo: dependência binária
  nova; dados sensíveis num arquivo a mais no caso, que o `doctor` precisaria verificar.
- [OPORTUNIDADE] **Registro de telemetria machine-readable** (`telemetry/registry.yaml` + `cases/<id>/coverage.json`),
  chaveado por `(name, channel)` ATT&CK. Cada entrada traz plataforma, local de consulta, campos, retenção, latência
  e os 5 eixos DeTT&CT com `medido_em`. Custo: manutenção humana. O valor depende de alguém medir em vez de declarar.
- [OPORTUNIDADE] **Estado de conclusão em 4 valores** no `cases.py check`: `nao_observavel`, `nao_verificado`,
  `observavel_nao_observado`, `observado`. Uma afirmação negativa só passa com cobertura medida. Custo: rigidez. Um
  hunt rápido vira trabalho de inventário.
- [OPORTUNIDADE] **rsigma como avaliador local** (MCP já existe) para logs entregues pelo operador. Trade-off:
  binário Rust novo, projeto de 2026-02 (jovem, mas com commits diários), MIT.
- [OPORTUNIDADE] **Adaptador por plataforma com camada fina de entidades** para SecOps e Datadog, e Sigma como
  formato *opcional* de conteúdo, não como caminho único. Detalhe em §3.5.
- [REC. PRELIMINAR] Não adotar um schema canônico completo (OCSF ou UDM) como representação interna do harness. Usar
  o **envelope** (P1), a **camada fina de entidades** (P3) e o OCSF só como vocabulário de nomes de classe e de
  entidade. Fundamento: as duas plataformas da organização já normalizam cada uma para o próprio modelo (UDM no
  SecOps; atributos padrão + `ocsf` no Datadog), o mapa UDM↔OCSF publicado perde dados (achado 1) e o harness não
  ingere, só consulta.

---

## 2. Entradas de catálogo

### T4-01 — OCSF (Open Cybersecurity Schema Framework)
- Schema · https://github.com/ocsf/ocsf-schema · ok · Apache-2.0 · push 2026-11-20; release 1.10 (2026-11-20), 1.9.0 (2026-08-03)
- Finalidade: schema aberto de eventos e achados de segurança, com categorias, classes, objetos, perfis e extensões.
- Maturidade: alta. Releases semestrais, CHANGELOG com seções fixas, `changelog.d/` por PR, metaschema JSON
  (`metaschema/*.schema.json`) e verificação de compatibilidade com o branch de release (commit `5f58932`). Versão de
  trabalho `1.11.0-dev` (`version.json`).
- Funcionalidades verificadas:
  - 8 categorias (`categories.json`: system 1, findings 2, iam 3, network 4, discovery 5, application 6,
    remediation 7, unmanned_systems 8) e 89 arquivos de classe em `events/` — IMPLEMENTED.
  - `base_event` com `raw_data`, `raw_data_hash`, `raw_data_size`, `unmapped`, `observables`, `timezone_offset`,
    `count`, `start_time`/`end_time` (`events/base_event.json`) — IMPLEMENTED (no schema; preencher é com o produtor).
  - `metadata` com `original_time` (string nativa, sem normalizar), `original_event_uid`, `logged_time`,
    `received_time`, `processed_time`, `sequence`, `loggers[]`, `transformation_info_list[]`, `is_truncated`,
    `untruncated_size`, `log_format`, `log_source` (`objects/metadata.json`, `dictionary.json`) — IMPLEMENTED.
  - 14 perfis (`profiles/`: cloud, host, container, datetime, network_proxy, security_control, osint, incident,
    record_integrity, trace, ai_operation…) e extensões de plataforma `linux`, `macos`, `windows` (`extensions/`) — IMPLEMENTED.
  - 1.050 atributos de dicionário e 23 tipos (`ip_t`, `hostname_t`, `file_hash_t`, `timestamp_t`…) (`dictionary.json`) — IMPLEMENTED.
  - Mapeamentos de fonte → OCSF em `ocsf/examples` (`mappings/markdown/{Zeek,AWS,Microsoft,Okta,Falco,Cisco,…}`,
    `mappings/bloblang/AWS/CloudTrail`, `mappings/dataprepper/AWS`), com amostras `.raw`/`.ocsf` — PARTIAL
    (exemplos, cobertura irregular, sem teste automatizado visível).
- Arquivos relevantes: `events/base_event.json`, `objects/metadata.json`, `objects/observable.json`,
  `objects/transformation_info.json`, `dictionary.json`, `profiles/*.json`.
- Padrões identificados: envelope com bruto + hash + cadeia de transformação (P1); `observables[]`, uma lista plana
  de entidades com caminho de atributo (P3); três tempos separados (`time`, `logged_time`, `processed_time`) mais
  `original_time` textual.
- Pontos fortes: o mais neutro entre fornecedores; separa bem tempo de origem e tempo de pipeline; `unmapped`
  como saída honesta; perfis que se combinam.
- Limitações: grande (89 classes, mais de 1.000 atributos) e com enums numéricos (`class_uid`, `activity_id`,
  `type_uid = class_uid*100+activity_id`) que o LLM erra se gerar livre. Ainda muda de versão com frequência.
- Aplicabilidade ao harness: alta como **vocabulário** (nomes de classe e entidade) e como modelo do envelope; baixa
  como schema interno completo (§3.1).
- Cobertura desta análise: lido a fundo na estrutura e nos atributos-chave; não li todas as classes nem as regras de
  compatibilidade do metaschema.

### T4-02 — ECS (Elastic Common Schema)
- Schema · https://github.com/elastic/ecs · ok · Apache-2.0 · push 2026-11-27; release v9.5.0 (2026-08-04), dev 9.6.0
- Finalidade: schema de campos do Elastic Stack, cada vez mais alinhado às OpenTelemetry Semantic Conventions.
- Maturidade: alta. 57 fieldsets em `schemas/`, 2.742 campos (386 `core`, 2.356 `extended`) em
  `generated/csv/fields.csv` e RFCs numeradas em `rfcs/text/` (até 0060).
- Funcionalidades verificadas:
  - Categorização em 4 eixos: `event.kind` (alert, asset, enrichment, event, metric, state, pipeline_error, signal),
    `event.category` (20 valores: authentication, process, network, iam, file, registry…), `event.type`
    (access, creation, deletion, start…) e `event.outcome` (`schemas/event.yml`) — IMPLEMENTED.
  - `event.original` com `index: false`/`doc_values: false`, guardado e não pesquisável, e `event.hash` para
    integridade (`schemas/event.yml:679-720`) — IMPLEMENTED.
  - `event.created`, `event.ingested`, `event.timezone` e `@timestamp`: tempos separados — IMPLEMENTED.
  - 205 anotações `otel:` de equivalência com OTel semconv (`otel-semconv-version` = v1.44.0) — IMPLEMENTED.
  - Fieldset `entity` com `entity.target.*` (`schemas/entity.yml`) e `related.*` (pivôs) — IMPLEMENTED.
- Arquivos relevantes: `schemas/event.yml`, `schemas/entity.yml`, `schemas/related.yml`, `generated/ecs/ecs_flat.yml`,
  `otel-semconv-version`.
- Padrões identificados: original guardado e não indexado (P1); categorização por eixos ortogonais em vez de uma
  árvore de classes; `related.*` como índice de entidades (P3).
- Pontos fortes: chave plana (`process.command_line`), boa para SQL e LLM; ponte com OTel.
- Limitações: acoplado ao Elastic na prática; o eixo categoria/tipo é mais frouxo que a classe OCSF.
- Aplicabilidade ao harness: média. Os nomes planos servem de inspiração para as colunas do store local. Nenhuma das
  duas plataformas da organização usa ECS nativamente [INFERÊNCIA].
- Cobertura desta análise: parcial (event, entity, contagens, OTel). Não li os pipelines `generated/elasticsearch`.

### T4-03 — Google SecOps UDM (Unified Data Model)
- Modelo de dados proprietário (documentação) · https://docs.cloud.google.com/chronicle/docs/event-processing/udm-overview · ok (o host antigo `cloud.google.com` redireciona 301) · proprietário · página viva
- Finalidade: modelo de normalização do Google SecOps (Chronicle) para eventos e entidades.
- Maturidade: alta em produção, mas é **[DOC]**. Não há código público do parser.
- Funcionalidades verificadas (todas [DOC]):
  - Event: `metadata`, `additional`, `principal`, `src`, `target`, `intermediary`, `observer`, `about`,
    `security_result`, `network`, `extensions`, `extracted`, `grouped`. Entity: `metadata`, `entity`, `relations`,
    `additional`, `risk_score`, `metric` (UDM field list).
  - `Metadata.EventType` com 105 valores, incluindo `EVENTTYPE_UNSPECIFIED`, em 21 grupos (PROCESS_*, USER_*,
    NETWORK_*, FILE_*, RESOURCE_*, ANALYST_*…).
  - `metadata.event_timestamp` obrigatório mais pelo menos um *noun*; cada `event_type` define campos obrigatórios;
    hostname acima de 256 caracteres derruba o log na validação.
  - Tempos: `event_timestamp`, `collected_timestamp`, `ingested_timestamp`; `product_log_id`, `log_type`,
    `base_labels`. **Não há campo que aponte para o raw log** no UDM. O SecOps guarda o bruto e o UDM em paralelo.
  - Export: UDM para BigQuery (`datalake.events`, partição `hour_time_bucket`, retenção padrão de 366 dias, atraso de
    até 5 dias para dado com mais de 24 h de diferença) e tabelas de *ingestion metrics*. Raw logs para GCS pela
    Data Export API (Enhanced), com o layout `gs://<bucket>/<job>/<logtype>/<event-time-bucket>/<epoch>/<shard>.csv`.
- Arquivos relevantes: não há (proprietário). O par mais próximo em código é `tenzir/library` `google/` (T4-08) e
  `AttackIQ/pySigma-backend-secops` `sigma/pipelines/secops/udm_field_schema.json` (T4-06).
- Padrões identificados: papéis de entidade (*nouns*) em vez de campos por tipo de evento (P3); classificação
  obrigatória por `event_type` na ingestão.
- Pontos fortes: modelo de papéis enxuto e bom para pivô; entidade como objeto de primeira classe (entity graph).
- Limitações: o mapeamento log → UDM é responsabilidade do parser, que o harness não vê; sem ponteiro do UDM para o
  bruto; enum mutável (ANALYST_*, TRIAGE_AGENT_* recentes).
- Aplicabilidade ao harness: **crítica**, porque é a plataforma da organização. O harness vai consultar UDM nativo e
  precisa conhecer os *nouns* para montar consultas de entidade.
- Cobertura desta análise: documentação (overview, field list lido em dois trechos, BigQuery e raw export). Não li
  YARA-L nem os guias de parser.

### T4-04 — ASIM (Advanced Security Information Model, Microsoft Sentinel)
- Schema + parsers KQL · https://github.com/Azure/Azure-Sentinel/tree/master/Parsers · ok · MIT · commit em `Parsers/ASimProcessEvent` em 2026-11-27
- Finalidade: normalizar na query (com opção de normalizar na ingestão) no Sentinel.
- Maturidade: alta. 15 diretórios de schema `ASim*` em `Parsers/` (Authentication, Dns, NetworkSession, ProcessEvent,
  FileEvent, RegistryEvent, WebSession, AuditEvent, UserManagement, DhcpEvent, AlertEvent, AssetEntity, AgentEvent,
  EmailEvent, mais os de produto).
- Funcionalidades verificadas:
  - Hierarquia `im<Schema>` (unificador) → `vim<Schema><Fonte>` (parser por fonte), com versão do parser e do schema
    (`imProcessCreate.yaml`: `Parser.Version 0.1.5`, `Normalization.Version 0.1.0`) — IMPLEMENTED.
  - **Parâmetros de filtragem** tipados no unificador (`starttime`, `endtime`, `commandline_has_any`,
    `actingprocess_has_any`, `hashes_has_any`, `dvchostname_has_any`, `eventtype`…) — IMPLEMENTED.
  - Filtro aplicado no bruto antes do parse (`vimProcessCreateMicrosoftSysmon.yaml:80-88`, `EventData has_any`) — IMPLEMENTED.
  - Desligar parser por watchlist `ASimDisabledParsers` sem editar código (`imProcessCreate.yaml`) — IMPLEMENTED.
  - `vimProcessEmpty.yaml` (198 linhas): parser vazio que define o schema canônico como tabela tipada — IMPLEMENTED.
  - Cerca de 20 parsers de fonte para ProcessEvent (Sysmon Windows e Linux, Security 4688, M365D, CrowdStrike,
    SentinelOne, CarbonBlack, Trend Micro, MD4IoT) — IMPLEMENTED.
- Arquivos relevantes: `Parsers/ASimProcessEvent/Parsers/imProcessCreate.yaml`, `vimProcessCreateMicrosoftSysmon.yaml`, `vimProcessEmpty.yaml`.
- Padrões identificados: P2 (pushdown de filtro), parser vazio como contrato de schema, kill switch por configuração.
- Pontos fortes: dispensa reingerir; convive com tabelas nativas; o filtro empurrado mantém o custo baixo.
- Limitações: só KQL e Sentinel; a correção depende de cada `vim*`; não declara campos não mapeados.
- Aplicabilidade ao harness: alta **como padrão**. O harness não usa Sentinel, mas o desenho (função de entidade
  parametrizada, filtro na fonte, normalização só do resultado) vale para UDM Search e Datadog Log Search.
- Cobertura desta análise: 3 arquivos lidos e listagem de um schema. Não li a documentação de ingestion-time.

### T4-05 — OSSEM (OTRF): CDM, DD e DM
- Modelos/dicionários · https://github.com/OTRF/OSSEM (push 2023-02-27), `OSSEM-CDM` (2022-09-20), `OSSEM-DD` (2025-01-22), `OSSEM-DM` (2022-10-11) · ok · MIT · baixa atividade
- Finalidade: CDM = modelo comum de entidades; DD = dicionário por evento de fonte; DM = relacionamentos
  `<entidade> <verbo> <entidade>` ligados a ATT&CK e a eventos.
- Maturidade: baixa a média. Conteúdo rico e manutenção parada. O CDM tem 37 entidades
  (`schemas/entities/*.yml`), o DD tem 33.333 arquivos de providers ETW e dicionários para Sysmon, osquery, Zeek,
  MDE e CarbonBlack, e o DM tem 183 relacionamentos (`relationships/*.yml`).
- Funcionalidades verificadas:
  - DD por evento com `standard_name` (CDM), `name` nativo, `type`, `sample_value` (`windows/sysmon/events/event-1.yml`) — IMPLEMENTED.
  - DM: `relationship_id`, `attack.data_source`/`data_component`, `behavior.{source,relationship,target}`,
    `security_events[]` com `event_id`, `channel`, `log_source`, `audit_category`, `event_version`
    (`relationships/user_terminated_process.yml`) — IMPLEMENTED.
  - `use-cases/mitre_attack/techniques_to_events_mapping.{json,yaml}` — IMPLEMENTED (congelado em 2022).
  - `pySigma-pipeline-ossem` (`devel`, push 2026-10-28, mas preso a `pysigma ~=0.8.1` no diretório de plugins) — PARTIAL.
- Arquivos relevantes: os acima.
- Padrões identificados: comportamento → *data component* → eventos concretos (com versão do evento). É o "tradutor"
  de hipótese para telemetria que o T-12 da `telemetry-review.md` não achou no corpus anterior.
- Pontos fortes: o DM é exatamente o grafo que um registro de telemetria precisa; o DD tem amostras de valor.
- Limitações: amarrado a data sources do ATT&CK que a v18 depreciou; foco em Windows; cloud quase ausente; sem
  manutenção desde 2022–2023.
- Aplicabilidade ao harness: média. Serve de semente de conteúdo para o registro (P4), migrando para a chave
  `(name, channel)` da v18+.
- Cobertura desta análise: estrutura e amostras. Não li a árvore de ETW.

### T4-06 — pySigma: delta sobre D02 (2026-10-11 → 2026-11-24)
- Biblioteca · https://github.com/SigmaHQ/pySigma · ok · LGPL-2.1 · HEAD `2b8f7ed` (2026-11-24); releases 2.0.2, 2.0.3, 2.1.0, 2.1.1, 2.1.2
- Finalidade: ver `threat-hunting-benchmark/projects/D02.md`.
- Delta verificado:
  - **`sigma.matching`** (2.1.0): `Event(timestamp, logsource, data, raw)`, `SigmaMatcher`, `SigmaMatch(rule, events,
    timestamp, group_values)`, roteamento por contenção de logsource, pipeline aplicado antes do match, RE2 via
    `SafePolicy`, correlação (`correlation_matcher.py`, 380 linhas) (`sigma/matching/*.py`;
    `docs/guides/matching.rst`) — IMPLEMENTED. O guia declara que não serve para alto volume e recomenda o rsigma.
  - Segurança: endurecimento do sandbox de templates contra *callable smuggling* e `Context.call`, mais `SigmaPolicy`
    aplicada em `sigma.matching` contra ReDoS (commits de 2026-11-14 a 2026-11-24) — IMPLEMENTED.
  - Validação de nomes de regra duplicados em coleção (2026-11-16) — IMPLEMENTED.
  - Diretório de plugins (`pySigma-plugin-directory`, `a220de7`, 2026-10-30): 39 plugins (34 backends, 5 pipelines),
    contra 38 no D02.
  - **Backends das plataformas da organização:** `secops` (`devel`, `AttackIQ/pySigma-backend-secops`, push
    2025-11-28, `pysigma = "^1.0.0"` em `pyproject.toml`, UDM search + YARA-L, validação contra
    `udm_field_schema.json`) — PARTIAL/EXPERIMENTAL; `datadog` (`testing`, `DataDog/pysigma-backend-datadog`,
    **arquivado** 2025-04-29, `~=0.11.14`) — sem manutenção.
  - `pipeline ocsf` (`stable`, push 2026-11-25, mas com `pysigma-version ~=0.11` declarado no diretório) — PARTIAL.
- Padrões identificados: avaliação local com o mesmo pipeline da conversão, o que mantém consistência entre "testar
  localmente" e "consultar no SIEM".
- Limitações: as versões declaradas no diretório de plugins estão defasadas em relação ao core (risco de
  incompatibilidade, a confirmar em execução); D02 já mostrou que o `logsource` não diz onde o dado está.
- Aplicabilidade ao harness: o matching permite testar regra contra log exportado sem SIEM. A tradução para
  SecOps e Datadog não é confiável hoje.
- Cobertura desta análise: delta de commits, módulo matching lido, backends inspecionados por estrutura. Não verifiquei
  em execução a compatibilidade entre pySigma 2.x e o backend SecOps [HIPÓTESE a testar].

### T4-07 — rsigma (timescale)
- Motor/toolkit Sigma + MCP server · https://github.com/timescale/rsigma · ok · MIT · criado 2026-02-10, push 2026-11-27, v0.28.0 (2026-11-24)
- Finalidade: parser, linter (90 checks da spec Sigma 2.1.0, segundo o README), avaliador com correlação,
  conversão, daemon de streaming, LSP e MCP.
- Maturidade: média. Projeto jovem e muito ativo, 9 crates (cerca de 360 mil linhas Rust somando `rsigma-cli`,
  `-eval`, `-runtime`, `rstix`…), testes de MCP por stdio e HTTP (`crates/rsigma-mcp/tests/`), `fuzz/` e `BENCHMARKS.md`.
- Funcionalidades verificadas:
  - Entrada JSON, syslog, logfmt, CEF, EVTX, texto (`crates/rsigma-runtime/src/input/{json,syslog,logfmt,cef,evtx,plain}.rs`) — IMPLEMENTED.
  - Autodetecção por linha JSON → syslog → texto; logfmt e CEF ficam **fora** da autodetecção por ambiguidade,
    decisão documentada (`input/auto.rs:1-10`) — IMPLEMENTED.
  - Saída como OCSF Detection Finding (2004) e Incident Finding (2005), com o que não tem destino em `unmapped`
    ("a consumer reading OCSF loses nothing", `src/ocsf/mod.rs`); ingestão no schema de chegada, sem normalizar a entrada — IMPLEMENTED.
  - MCP: cerca de 25 tools (`evaluate_events` com `events_path` NDJSON e `match_detail` off/summary/full,
    `lint_rules`, `fix_rules`, `validate_rules`, `convert_rules` para postgres, lynxdb e fibratus nativos ou
    delegando ao sigma-cli, `list_fields` com proveniência, `tune_rules` que propõe filtro e garante não suprimir TP,
    `test_exemplars`, `reverse` Lucene → Sigma, incidentes e silences de um daemon) (`crates/rsigma-mcp/src/tools/*.rs`) — IMPLEMENTED.
  - Confinamento de caminho em `resolve_confined_path` e `--rules-dir`; `write: true` só com root confinado
    (`crates/rsigma-mcp/src/input.rs:30-110`) — IMPLEMENTED.
  - Skill própria em `skills/rsigma/SKILL.md` — DOCUMENTED.
- Padrões identificados: "zero não é limpo" (`list_risk_entities` devolve nota quando não há acumulador "so that is
  not mistaken for a clean estate"); distinção entre erro de configuração e achado (`test_exemplars`); saída
  OCSF sem perda via `unmapped`.
- Pontos fortes: cobre de uma vez a lacuna "Sigma sobre log local, qualquer formato"; MCP pronto; licença permissiva.
- Limitações: novo (menos de 10 meses); backends nativos de conversão são poucos (postgres, lynxdb, fibratus); para
  SecOps e Datadog depende do sigma-cli, ou seja, dos backends frágeis de T4-06; não li o código do avaliador a fundo.
- Aplicabilidade ao harness: alta para logs entregues pelo operador.
- Cobertura desta análise: parcial (MCP, input, OCSF, README). O motor de avaliação e o daemon ficaram pendentes.

### T4-08 — Tenzir / TQL e tenzir/library
- Pipeline engine + biblioteca de pacotes · https://github.com/tenzir/tenzir (BSD-3-Clause, push 2026-11-27, v7.0.0-rc.9 e v6.23.3) · https://github.com/tenzir/library (Apache-2.0, push 2026-11-27) · ok
- Finalidade: coletar, parsear, normalizar, agregar e rotear telemetria com a linguagem TQL.
- Maturidade: alta no engine; a biblioteca cresce rápido (6.100 entradas na árvore, cerca de 40 pacotes).
- Funcionalidades verificadas (`refs/tenzir`, `c3abc87`, 2026-09-18):
  - Formatos: `cef`, `leef`, `syslog`, `json`, `xml`, `xsv`, `yaml`, `kv`, `grok` (com `grok-patterns`),
    `zeek_tsv`, `pcap`, `netflow`, `feather`, `lines` (`libtenzir/builtins/formats/*.cpp`) — IMPLEMENTED.
  - `read_auto` com candidatos de detecção por plugin, estados `reject/need_more/match`, especificidade e erro
    explícito em ambiguidade ("read_auto detection is ambiguous", `libtenzir/builtins/operators/read_auto.cpp:160-224`) — IMPLEMENTED.
  - Operadores `taste`, `sample`, `summarize`, `top_rare`, `deduplicate`, `timeshift`, `sigma`
    (`libtenzir/builtins/operators/`) — IMPLEMENTED.
  - OCSF: `ocsf::cast` (valida e converte, descarta evento sem versão ou classe resolvível), `ocsf::trim`
    (`drop_optional`/`drop_recommended`), `ocsf::derive` (pares enum/sibling) (`libtenzir/builtins/operators/ocsf.cpp:1696-1793`);
    funções `ocsf_class_uid`/`ocsf_class_name`… (`functions/ocsf.cpp`) — IMPLEMENTED.
  - Biblioteca: mapeamentos `*/operators/*/ocsf/map.tql` com testes `.input`/`.txt` em microsoft (497 arquivos OCSF),
    splunk, suricata, zeek, okta, fortinet, paloalto, abusech… — IMPLEMENTED.
  - **`google`**: UDM ↔ OCSF 1.9.0 (`google/operators/ocsf/from_udm.tql`, `.../udm/event/map.tql`,
    `.../udm/entity/map.tql`, `google/operators/udm/from_ocsf.tql`, testes `google/tests/{ocsf,udm}/*`) — IMPLEMENTED;
    perde dados fora do fallback (achado 1).
  - `tenzir/mcp` (Apache-2.0, push 2026-04-16) — não lido.
- Padrões identificados: detecção de formato com estado de ambiguidade explícito; `map.tql` + `.input` + `.txt`
  esperado como teste de golden file para cada mapeamento.
- Pontos fortes: o único lugar com mapeamento UDM↔OCSF versionado e testado; mapeamentos como dados testáveis.
- Limitações: engine pesado (C++, node + platform); parte do valor depende da Tenzir Platform, comercial [INFERÊNCIA];
  TQL é mais uma linguagem para o LLM aprender.
- Aplicabilidade ao harness: média. Como engine local é exagero para o caso; como **fonte de mapeamentos e testes**
  (UDM↔OCSF, Zeek, Sysmon) é alta.
- Cobertura desta análise: parcial (operadores, OCSF, `google/`). Não li o operador `sigma` (3.856 linhas).

### T4-09 — Datadog Cloud SIEM: OCSF e archives (documentação)
- Produto (doc) · https://docs.datadoghq.com/security/cloud_siem/open_cybersecurity_schema_framework/ · ok · proprietário
- Finalidade: enriquecer logs de segurança com atributos OCSF na ingestão.
- Funcionalidades verificadas (todas [DOC]):
  - Pipelines OOTB que **acrescentam** OCSF num atributo dedicado (`OCSF`/`ocsf`) ao lado do log, para cerca de 45
    fontes, entre elas CloudTrail, GCP Audit Logs, Kubernetes Audit Logs, Microsoft Sysmon, Windows Event Logs, Zeek,
    Okta, CrowdStrike, Palo Alto e Linux Audit. A versão OCSF não é explícita (a página cita 1.4.0).
  - Processador OCSF genérico para fontes arbitrárias e mapeamento no Observability Pipelines; packs de UDM para
    SecOps no Observability Pipelines (blog de 2026-07-27) [EXTERNO].
  - Archives: JSON comprimido (zstd por padrão, gzip opcional) em
    `/<prefix>/dt=<YYYYMMDD>/hour=<HH>/archive_<HHmmss.SSSS>.<UUID>.json.gz`, com *rehydration* e Archive Search.
    O schema do registro arquivado não aparece na página.
- Padrões identificados: normalização aditiva (P1); layout de partição por hora, que DuckDB e Polars leem com hive partitioning.
- Limitações: versão OCSF e cobertura de classes não declaradas; schema do archive não documentado nessa página.
- Aplicabilidade ao harness: crítica (plataforma da organização). Um export de archive pode ser lido localmente.
- Cobertura desta análise: só documentação. Não li a API de Logs Search nem os limites dela.

### T4-10 — DuckDB 2.0 e MCP da MotherDuck
- Banco analítico embarcado + MCP server · https://github.com/duckdb/duckdb (MIT, v2.0.1 de 2026-11-20) · https://github.com/motherduckdb/mcp-server-motherduck (MIT, push 2026-11-14) · ok
- Finalidade: SQL analítico local sobre JSON, NDJSON, CSV e Parquet sem ingestão prévia; MCP expõe SQL ao agente.
- Funcionalidades verificadas:
  - `read_json` com `format` auto/newline_delimited/array/unstructured, `sample_size` (padrão 20.480, `-1` lê tudo),
    `union_by_name`, `ignore_errors` (só NDJSON), `maximum_object_size` (16 MiB), `map_inference_threshold` (200),
    `field_appearance_threshold` (0.1), `timestampformat` iso → `TIMESTAMPTZ`, `filename` virtual desde a 1.3,
    `hive_partitioning`; `read_json_objects` devolve cada objeto como coluna `json` [DOC] — base técnica de P1.
  - Endurecimento para SQL não confiável: `enable_external_access=false`, `allowed_directories`/`allowed_paths`
    (definidos antes), `disabled_filesystems`, `lock_configuration`, `autoload/autoinstall_known_extensions=false`,
    `allow_community_extensions=false`, `memory_limit`, `threads`, `max_temp_directory_size`; a doc diz que isso não
    substitui sandbox [DOC].
  - MotherDuck MCP: `execute_query`, `list_databases`, `list_tables`, `list_columns`, `switch_database_connection`
    (opcional); `read_only`, `max_rows=1024`, `max_chars=50000`, `query_timeout` (padrão `-1`, desligado), busca
    `max_rows+1` para detectar truncamento e devolve `truncated: true` com mensagem
    (`src/mcp_server_motherduck/server.py:33-152`, `database.py:350-393`) — IMPLEMENTED.
  - O MCP **não** aplica `enable_external_access`/`allowed_directories` (grep vazio em `database.py`) [FATO]. Logo,
    `read_only` protege o arquivo do banco, mas não impede `read_text('/qualquer/arquivo')` [INFERÊNCIA a confirmar
    em execução].
- Padrões identificados: P7 (teto mais truncamento explícito); catálogo como tools separadas, com a anotação
  `readOnlyHint` (always read-only).
- Pontos fortes: o DuckDB lê direto o export de qualquer plataforma (JSON, NDJSON, CSV, Parquet) e particionado por hora.
- Limitações: inferência por amostra pode errar tipos em logs esparsos (`sample_size`); o MCP genérico não sabe de
  evidência nem de ponteiro; o timeout vem desligado.
- Aplicabilidade ao harness: alta como store local de investigação. O MCP serve de referência; usá-lo como está deixa
  sem resposta sandbox, timeout e envelope.
- Cobertura desta análise: docs do DuckDB (2 páginas) e o MCP inteiro (1.716 linhas). Não li `sniff_csv` nem `read_csv` a fundo.

### T4-11 — Polars, jq e jaq (ferramentas de manipulação)
- Bibliotecas/CLIs · https://github.com/pola-rs/polars (MIT, py-2.2.0 de 2026-11-24) · https://github.com/jqlang/jq (push 2026-11-02) · https://github.com/01mf02/jaq (MIT, v3.2.0 de 2026-11-19) · ok
- Finalidade: DataFrames lazy (Polars) e filtros JSON em linha de comando (jq; jaq é um clone em Rust).
- Maturidade: alta (metadados). Não li código.
- Funcionalidades: UNVERIFIED nesta análise (scan lazy de NDJSON e Parquet no Polars; jq e jaq por streaming).
- Aplicabilidade ao harness: complementar. DuckDB cobre o caso SQL; jq e jaq servem para inspecionar a forma de
  amostras pequenas. [INFERÊNCIA] Para o agente, SQL é a interface mais auditável: uma query vira uma linha no
  `evidence-log`.
- Cobertura desta análise: só metadados.

### T4-12 — Chainsaw (WithSecure)
- Ferramenta DFIR (Rust) · https://github.com/WithSecureLabs/chainsaw → **renomeado** para `WithSecureOpenSource/chainsaw` · ok · GPL-3.0 · v2.18.0 (2026-11-15)
- Finalidade: caçar em EVTX, MFT, hives e ESEDB com Sigma e regras próprias; analisar Shimcache, SRUM e lacunas.
- Maturidade: alta.
- Funcionalidades verificadas:
  - Leitores `src/file/{evtx,json,xml,mft,hve,esedb}` — IMPLEMENTED.
  - `hunt`, `search`, `dump`, `lint`, `analyse {shimcache,gaps,evtx,srum}` (`src/main.rs:276-1217`) — IMPLEMENTED.
  - **`analyse gaps`**: saltos de RecordID e de tempo (`--min-time-gap-minutes` 30, `--no-record-id-gaps`,
    `--no-time-gaps`, `--from`/`--to`, `--timezone`) (`src/main.rs:307-332`; `src/analyse/gaps.rs`, com teste
    `detects_record_id_gap`) — IMPLEMENTED.
  - Mapeamento Sigma → EVTX com `preconditions` por `logsource.category` (por exemplo `process_creation` ⇒
    Sysmon EID 1 **ou** Security 4688) e `exclusions` de regras ruidosas (`mappings/sigma-event-logs-all.yml`) — IMPLEMENTED.
- Padrões identificados: P6 (lacuna) e P9 (pré-condição de logsource).
- Aplicabilidade ao harness: alta para EVTX entregue pelo operador. A GPL-3.0 pesa se o harness embarcar o código;
  usar como CLI externo não tem esse problema [INFERÊNCIA, não é parecer jurídico].
- Cobertura desta análise: comandos, gaps, mapping. O motor `hunt` não foi lido.

### T4-13 — Hayabusa (Yamato Security)
- Ferramenta DFIR (Rust) · https://github.com/Yamato-Security/hayabusa · ok · AGPL-3.0 · v4.5.0 (2026-11-27)
- Finalidade: timeline rápida de EVTX com Sigma e regras próprias.
- Funcionalidades verificadas: ações `DfirTimeline` (csv e json), `Search`, `ExtractBase64`, `PivotKeywordsList`,
  `LogMetrics`, `EidMetrics`, `ComputerMetrics` (`src/main.rs:396-3551`); perfis de saída (`config/profiles.yaml`,
  `default_profile.yaml`) — IMPLEMENTED.
- Padrões identificados: perfilamento antes de caçar (`*-metrics` dá contagem por EID e por host, ou seja, inventário
  de telemetria presente); `pivot-keywords-list` extrai entidades para pivô.
- Limitações: só EVTX; AGPL-3.0.
- Aplicabilidade ao harness: alta para a etapa "o que tem neste EVTX?" antes de qualquer hunt.
- Cobertura desta análise: lista de ações e configs. Não li as regras nem a saída.

### T4-14 — Zircolite
- Ferramenta (Python) · https://github.com/wagga40/Zircolite · ok · LGPL (texto em `LICENSE`; API reporta NOASSERTION) · v4.8.0, push 2026-11-23
- Finalidade: Sigma convertido em SQL e executado em SQLite sobre eventos achatados.
- Funcionalidades verificadas: formatos `evtx`, `xml`, `sysmon_linux`, `auditd`, `csv`, `evtxtract`, JSON
  (`zircolite/formats.py:20-121`); tabela `logs(row_id INTEGER PRIMARY KEY, …)` (`zircolite/core.py:561`), banco em
  memória ou em disco e reaproveitamento (`core.py:344-551,1098`); regras pré-convertidas em SQL (`rules/*.json`) — IMPLEMENTED.
- Padrões identificados: "achatar e consultar" com `row_id` estável (P8); reuso do banco para não reextrair.
- Limitações: SQLite em linha (mais lento que colunar); a regra é SQL gerado, frágil a nomes de campo.
- Aplicabilidade ao harness: alta como **prova do padrão**. DuckDB é o substituto natural do SQLite.
- Cobertura desta análise: formats e core por trechos.

### T4-15 — evtx (omerbenamram) / evtx_dump
- Parser EVTX (Rust) · https://github.com/omerbenamram/evtx · ok · Apache-2.0 · push 2026-11-27, v0.15.1 (2026-11-01)
- Finalidade: parser EVTX rápido, com `evtx_dump` para JSON, JSONL e XML.
- Funcionalidades: UNVERIFIED nesta análise (só metadados). [INFERÊNCIA] A licença permissiva faz dele o conversor
  EVTX → JSONL mais simples de embutir num fluxo DuckDB. O rsigma também lê EVTX direto (T4-07).
- Cobertura desta análise: só metadados.

### T4-16 — Plaso e Timesketch
- Ferramentas DFIR · https://github.com/log2timeline/plaso (Apache-2.0, release 20261027) · https://github.com/google/timesketch (Apache-2.0, push 2026-11-26) · ok
- Finalidade: extração de *super timeline* (Plaso) e análise colaborativa de timeline em OpenSearch (Timesketch).
- Funcionalidades verificadas (Timesketch):
  - Import JSONL e CSV com 3 campos obrigatórios, `message`, `datetime` (ISO 8601) e `timestamp_desc`, e mapeamento de
    cabeçalhos na UI (`docs/guides/user/import-from-json-csv.md`) — IMPLEMENTED.
  - Analyzers `win_evtxgap.py` (316 linhas), `sigma_tagger.py`, sessionizers, `llm_log_analyzer.py`
    (`timesketch/lib/analyzers/`) — IMPLEMENTED.
  - `llm_log_analyzer` chama a *feature* `log_analyzer` com `return_fields` = `data_type, datetime, message,
    timestamp, timestamp_desc, tag, _id, _index` (`llm_log_analyzer.py:96-107`) e grava o resultado como Story — IMPLEMENTED.
- Padrões identificados: `timestamp_desc`, ou seja, **qual** tempo é aquele (criado, modificado, logado), como campo
  obrigatório; P8 (`_id`/`_index`).
- Limitações: infraestrutura pesada (OpenSearch, PostgreSQL, Redis); Plaso não foi lido.
- Aplicabilidade ao harness: baixa como dependência; alta como padrão (`timestamp_desc` + ponteiro).
- Cobertura desta análise: Timesketch parcial; Plaso só metadados.

### T4-17 — Template mining: Drain3, LILAC, LogParser-LLM, Loghub
- Biblioteca + artigos + benchmark · https://github.com/logpai/Drain3 (MIT, IBM, push **2025-02-04**) · arXiv 2310.01796 (LILAC, FSE 2024) · arXiv 2408.13727 (LogParser-LLM, 2024) · https://github.com/logpai/loghub (push 2026-11-27) · `logpai/loghub-2.0` (ISSTA'24, push 2025-10-08) · ok
- Finalidade: transformar texto livre em templates com parâmetros.
- Funcionalidades verificadas:
  - Drain3: árvore de prefixo com `sim_th=0.4`, `max_children=100`, `max_clusters`, `extra_delimiters`
    (`drain3/drain.py:65-100`); mascaramento por regex antes da mineração (`drain3/masking.py`); persistência em
    arquivo, Redis ou Kafka (`*_persistence.py`) — IMPLEMENTED.
  - LILAC: ICL com amostragem hierárquica de demonstrações e **cache adaptativo de templates**, que reduz as chamadas
    ao LLM em várias ordens de grandeza [EXTERNO, abstract].
  - LogParser-LLM: no LogPub (média de 3,6 milhões de logs por dataset, 14 datasets), 272,5 invocações de LLM em média,
    F1 de agrupamento 90,6% e acurácia de parsing 81,1% [EXTERNO, abstract].
- Padrões identificados: P10. O LLM só vê templates **novos**; o cache resolve o resto.
- Limitações: Drain3 sem commits desde 2025-02; os benchmarks são de logs de sistema (HDFS, BGL), não de segurança.
- Aplicabilidade ao harness: média, para `syslog` e texto livre do operador. Templates mais contagens cabem no contexto.
- Cobertura desta análise: Drain3 parcial; artigos só pelo abstract.

### T4-18 — Literatura de "agente consulta, não lê" e de risco de log adversarial
- Artigos · arXiv 2604.25846 (2026-04-28), 2603.18196 (2026-03-18, v3), 2507.14201 (ExCyTIn-Bench, 2025-07), 2606.10281 (AuditBench, 2026-06), 2605.24421 (2026-05-23) · ok (metadados pela API do arXiv)
- Achados [EXTERNO, abstracts]:
  - 2604.25846: workflow com queries predefinidas de **visão geral dos dados**, e só depois o LLM escolhe queries,
    **extrai evidência bruta** e dá o verdito. A acurácia é significativamente maior que a do mesmo LLM sem o workflow.
  - 2603.18196: biblioteca de queries ligada a técnicas ATT&CK; ablação mostra que filtrar por query é essencial; recall
    de 94% (Claude Sonnet 4) e 89% (DeepSeek V3, 15 vezes mais barato) em 17 cenários de malware.
  - ExCyTIn-Bench: ambiente SQL (MySQL) com perguntas derivadas de grafos de investigação.
  - AuditBench: mais de 50 cenários, maliciosos e benignos; o desempenho muda com a **representação do dado** e com o prompt.
  - 2605.24421: taxonomia S1–S4 de injeção via log; números no achado 9.
- Aplicabilidade ao harness: sustenta P7, P8 e a etapa "visão geral antes de caçar".
- Cobertura desta análise: só abstracts. Não li o método nem os números completos.

### T4-19 — DeTT&CT (Rabobank CDC)
- Framework + ferramenta · https://github.com/rabobank-cdc/DeTTECT · ok · GPL-3.0 · v2.2.0 (2026-01-21), push 2026-11-05
- Finalidade: administrar data sources, visibilidade e detecção por técnica ATT&CK e gerar layers do Navigator.
- Maturidade: alta e estável (`VERSION = '2.2.0'`, `ATTACK_VERSION = '20'` em `constants.py:7,211`).
- Funcionalidades verificadas:
  - Arquivo `data-source-administration` v1.1: `systems[]` (`applicable_to`, `platform`) e `data_sources[]`
    (`data_source_name` = nome de *data component*, `date_registered`, `date_connected`, `products`,
    `available_for_data_analytics`, `data_quality{device_completeness, data_field_completeness, timeliness,
    consistency, retention}`) (`sample-data/data-sources-endpoints.yaml`) — IMPLEMENTED.
  - Score de visibilidade automático: por sistema aplicável, *data components* disponíveis ÷ aplicáveis × 100, média
    entre sistemas, faixas de cor de 25/50/75/99/100 (`data_source_mapping.py:78-112`); atualização com `score_logbook`,
    `auto_generated` e comentário (`data_source_mapping.py:528-740`) — IMPLEMENTED.
  - "DeTT&CT data sources", além dos componentes ATT&CK (`data/dettect_data_sources.json`) — IMPLEMENTED.
  - Fonte "verdadeira" exige as 5 dimensões > 0 (`data_source_mapping.py:383`) — IMPLEMENTED.
- Padrões identificados: P5; histórico de score (`score_logbook`) separando automático de manual.
- Limitações: tudo é **declarado**, nada é medido contra o dado; escala 0–5 subjetiva; sem retenção em dias nem
  latência em minutos; GPL-3.0.
- Aplicabilidade ao harness: alta como modelo do registro (os eixos) e como formato de troca. Baixa como motor.
- Cobertura desta análise: formato e scoring lidos; editor web e `generic.py` só por grep.

### T4-20 — Modelo de dados do ATT&CK v18+ (Detection Strategies, Analytics, Log Sources)
- Especificação/dados · https://github.com/mitre-attack/attack-data-model (Apache-2.0, push 2026-11-11) · https://attack.mitre.org/resources/updates/updates-october-2025/ · ok
- Funcionalidades verificadas:
  - Data Component com `x_mitre_log_sources[]` `{name, channel}` únicos e `x_mitre_data_source_ref` marcado para
    remoção ("TODO remove in attack spec 4.0.0") (`src/schemas/sdo/data-component.schema.ts`) — IMPLEMENTED (schema).
  - Analytic com `x_mitre_log_source_references[]` `{x_mitre_data_component_ref, name, channel}` únicos,
    `x_mitre_mutable_elements` (parâmetros ajustáveis) e `x_mitre_platforms` (`analytic.schema.ts`) — IMPLEMENTED (schema).
  - v18: 37 Data Sources Enterprise depreciados; 691 Detection Strategies, 1.739 Analytics e 106 Data Components no
    Enterprise [DOC]. v19 (2026-04-28) dividiu Defense Evasion; v20 em 2026-10-13 [EXTERNO].
- Padrões identificados: P4; `mutable_elements` equivale aos `parameters[]` que o T-14 da `telemetry-review.md` não
  achou em nenhum corpus de hunt.
- Aplicabilidade ao harness: alta. O MCP `mitreattack` do harness (`.mcp.json`, `mitre-mcp`) talvez não exponha esses
  objetos [HIPÓTESE a testar].
- Cobertura desta análise: schemas e nota de release. Não baixei o bundle STIX.

### T4-21 — CTID Sensor Mappings to ATT&CK
- Mapeamentos · https://github.com/center-for-threat-informed-defense/sensor-mappings-to-attack · ok · Apache-2.0 · push **2025-06-21**
- Finalidade: mapear eventos de sensores (Auditd, CloudTrail, OSQuery, Sysmon, WinEvtx, Zeek) para data components do ATT&CK.
- Funcionalidades verificadas: CSV `EVENT ID, EVENT DESCRIPTION, ATT&CK DATA SOURCE ID, ATT&CK DATA SOURCE,
  ATT&CK DATA COMPONENT, SOURCE, RELATIONSHIP, TARGET` (o mesmo `<fonte> <verbo> <alvo>` do OSSEM-DM), 947 linhas
  em 6 sensores (CloudTrail 215, Zeek 227, OSQuery 204, WinEvtx 149, Auditd 123, Sysmon 29), STIX e layers
  (`mappings/input/enterprise/csv/*.csv`, `mappings/stix/enterprise/*.json`) — IMPLEMENTED.
- Limitações: base ATT&CK **v13.1** (`mappings/input/enterprise-attack-v13.1-datasources.csv`, `docs/levels/index.rst`),
  anterior à depreciação de data sources; sem GCP Audit, Azure, Kubernetes nem Datadog.
- Aplicabilidade ao harness: média. É semente para o registro (CloudTrail e Zeek, sobretudo) e precisa ser migrado para v18+.
- Cobertura desta análise: estrutura e CSVs.

### T4-22 — CTID Security Stack Mappings
- Mapeamentos · https://github.com/center-for-threat-informed-defense/security-stack-mappings · **arquivado** (push 2024-04-03) · Apache-2.0
- Finalidade: controles nativos de Azure, AWS e GCP mapeados para ATT&CK (v8.2 e v9).
- Achado: o README manda para o **Mappings Explorer** (`center-for-threat-informed-defense/mappings-explorer`,
  Apache-2.0, push 2026-11-18), registrado aqui como **substituto** e não lido.
- Aplicabilidade ao harness: baixa (são controles de prevenção e detecção, não telemetria, e estão defasados).
- Cobertura desta análise: README e árvore.

### T4-23 — OTRF Security-Datasets: delta sobre E01
- Dataset · https://github.com/OTRF/Security-Datasets · ok · push **2024-03-20**
- Delta: **zero commits** desde 2026-10-13 (API). Continua valendo o relatório anterior: JSON Lines sem EVTX, sem
  rótulo por evento, loader oficial quebrado, nenhum caminho SQLite ou DuckDB (E01 §8.4 e §8.7).
- Aplicabilidade ao harness: corpus de teste para o store local (DuckDB lê o JSONL direto) e para o rsigma.

### T4-24 — Google SecOps MCP (`google/mcp-security`, servidor `secops`)
- MCP server · https://github.com/google/mcp-security · ok · HEAD `7dceed2` (2026-11-20)
- Funcionalidades verificadas: tools `search_udm`, `search_security_events` (`hours_back`, `start_time`/`end_time`,
  `max_events`), `get_stats`, `get_available_log_types`, `list_parsers`/`get_parser`, `get_ioc_matches`,
  `get_rule_detections`, `get_retrohunt`, `list_data_table_rows`… (`server/secops/secops_mcp/tools/*.py`;
  `search.py:30-71`) — IMPLEMENTED.
- Relevância aqui: `get_available_log_types` e `list_parsers` são **descoberta de capacidade** (o que existe), e
  `get_stats` é **agregação no servidor** (P7). Outros pesquisadores podem cobrir este MCP a fundo.
- Cobertura desta análise: só a lista de tools.

---

## 3. Análise aprofundada

### 3.1 Modelos de dados e estratégias de normalização

#### 3.1.1 Comparação dos modelos

| Eixo | OCSF 1.10 | ECS 9.5 | UDM (SecOps) | ASIM | OSSEM |
|---|---|---|---|---|---|
| Unidade | classe de evento (89) em 8 categorias | fieldsets (57), categorização em 4 eixos | `event_type` (105) + papéis (*nouns*) | schema por domínio (cerca de 15) | entidades CDM (37) + relacionamentos DM (183) |
| Entidades | objetos (`device`, `user`, `process`…) + `observables[]` | fieldsets (`host`, `user`, `process`) + `related.*` + `entity` | `principal`/`src`/`target`/`intermediary`/`observer`/`about` + Entity model | colunas por papel (`Acting*`, `Target*`, `Dvc*`), evidenciadas pelos nomes dos parâmetros de `imProcessCreate.yaml` [FATO parcial] | `<entidade> <verbo> <entidade>` |
| Original | `raw_data`, `raw_data_hash`, `unmapped`, `original_time`, `original_event_uid` | `event.original`, `event.hash` | guardado à parte pela plataforma, sem ponteiro no UDM | fica na tabela nativa | n/a |
| Extensão | perfis + extensões de plataforma | campos custom fora do namespace ECS | `extensions`, `additional` | colunas extras | n/a |
| Onde normaliza | ingestão (produtor) | ingestão (pipeline) | ingestão (parser CBN) | **query** (ou ingestão opcional) | documento |
| Maturidade | alta, muda rápido | alta, estável | alta, proprietária | alta, proprietária | parada desde 2022–2023 |
| Quem adota | AWS Security Lake, Datadog (aditivo), Splunk, Tenzir, rsigma (saída), pySigma (pipeline) [DOC/FATO] | Elastic, OTel (semconv) | Google SecOps | Microsoft Sentinel | OTRF ThreatHunter-Playbook (prosa) |

**Mapeamentos publicados entre eles** [FATO, salvo indicação]:
- UDM ↔ OCSF 1.9.0: `tenzir/library` `google/` (T4-08), com perda fora do fallback.
- Fonte → OCSF: `ocsf/examples` `mappings/` (Zeek, CloudTrail, Windows Defender, Okta…), Tenzir `*/ocsf/map.tql`,
  Datadog OOTB [DOC].
- ECS ↔ OTel: anotações `otel:` no ECS.
- OSSEM → Sigma: `pySigma-pipeline-ossem` (devel). Sigma → OCSF: `pySigma-pipeline-ocsf`. Sigma → UDM:
  `pySigma-backend-secops` com `sigma/pipelines/secops/mappings.py` (por exemplo `QueryName → network.dns.questions.name`).
- [INFERÊNCIA] Não encontrei crosswalk oficial ECS ↔ OCSF nem ASIM ↔ OCSF nesta busca. Fica como lacuna desta
  pesquisa, não como prova de inexistência.

#### 3.1.2 As quatro estratégias

| Estratégia | Exemplo real | Ganha | Perde | Encaixe no harness |
|---|---|---|---|---|
| **A. Normalizar tudo para um schema na ingestão** | SecOps → UDM; Security Lake → OCSF; Tenzir `ocsf::cast` | conteúdo escrito uma vez; queries simples | campo sem destino; custo de mapear cada fonte; o erro do parser vira verdade | o harness **não ingere** nas plataformas. Isso já foi feito por elas (UDM; `ocsf` aditivo no Datadog). Só vale para o store local |
| **B. Normalizar sob demanda, na query** | ASIM `im*`/`vim*` | dado nativo intacto; filtro empurrado; adiciona fonte sem reingerir | uma função por fonte e por entidade; o custo vai para a query | **bom encaixe** para SecOps e Datadog: funções de entidade parametrizadas que geram a busca nativa |
| **C. Manter nativo e traduzir a query** | pySigma backends + pipelines (D02); rsigma `convert_rules` | conteúdo portátil; validação determinística | expressividade limitada; backends SecOps e Datadog frágeis (T4-06); "converte" não quer dizer "casa" (D02 §8.1) | útil para **conteúdo** (regras), arriscado como **única** via de consulta |
| **D. Camada semântica fina de entidades** | UDM *nouns*, OCSF `observables`, ECS `related.*`, OSSEM-DM | pequena (cerca de 15 campos); fácil para o LLM; pivô entre fontes | não modela semântica de evento completa | **melhor encaixe para o raciocínio do agente**: a evidência e o pivô são entidades |

[INFERÊNCIA] As estratégias se combinam. O desenho mais coerente com as restrições do harness (consulta e não
ingere; duas plataformas que já normalizam; logs avulsos do operador) parece ser **D como contrato do agente +
B para as plataformas + A só no store local + C como formato opcional de conteúdo**. O §3.5 detalha.

#### 3.1.3 Delta sobre D02 (pySigma)

O D02 concluiu que o LLM deve escrever a regra e não a query, e que "o que pySigma não resolve, nenhum agente resolve
sem executar". O delta:

1. [FATO] Agora dá para executar localmente: `sigma.matching` (pySigma 2.1.0) e rsigma (`evaluate_events`).
   A pergunta "a regra casa este dado?" deixou de exigir SIEM quando o dado é um export.
2. [FATO] Os backends das plataformas da organização estão em pior estado do que o D02 mediu para o conjunto
   (o D02 contou 22 `stable`; Datadog e SecOps não estão entre eles). [INFERÊNCIA] O trade-off expressividade ×
   verificabilidade do D02 §15.3 pende mais para a query nativa parametrizada nessas duas plataformas.
3. [FATO] O backend SecOps valida nome de campo contra um schema UDM embutido (`validators.py:1-134`), que é a peça que
   o D02 dizia faltar (*"nome de campo existe no schema alvo — Sim, se houver pipeline + StrictFieldMappingFailure"*).
   [OPORTUNIDADE] Reusar o **schema** (o JSON) como validador de campo das queries UDM geradas pelo agente,
   independentemente de usar Sigma.

### 3.2 Análise local de logs fornecidos pelo operador

#### 3.2.1 Pipeline de referência (padrões, não produto)

```
raw/ (imutável, sha256 por arquivo)
  └─ 1. identificar formato ──► 2. descobrir schema/perfilar ──► 3. parse + envelope ──► 4. store colunar
                                                                                       (DuckDB/Parquet)
  5. visão geral (contagens, tempo, entidades) ──► 6. hunt por query/Sigma ──► 7. evidência por ev_ref
```

1. **Identificar formato.** [FATO] Há duas abordagens maduras. Uma é a autodetecção por linha com ordem fixa e
   exclusão de formatos ambíguos (rsigma `input/auto.rs`: JSON → syslog → texto, logfmt e CEF de fora). A outra é a
   detecção por candidatos com estado `need_more` e **erro explícito em ambiguidade** (Tenzir `read_auto.cpp`).
   [INFERÊNCIA] Para o harness, "ambíguo" deve virar pergunta ao operador ou lacuna registrada, nunca escolha silenciosa.
   Heurísticas baratas por formato [INFERÊNCIA]: EVTX pelo magic `ElfFile`; JSON array ou NDJSON pelo primeiro byte
   não branco e pela contagem de `\n{`; CEF por `CEF:\d+\|`; LEEF por `LEEF:\d(\.\d)?\|`; syslog 5424 por
   `<PRI>1 `; 3164 por `<PRI>Mmm dd hh:mm:ss`; Zeek TSV por `#separator`/`#fields`; CloudTrail por `Records[]` com
   `eventVersion`/`eventSource`; GCP Audit por `protoPayload.@type = type.googleapis.com/google.cloud.audit.AuditLog`;
   Kubernetes audit por `apiVersion: audit.k8s.io/v1` + `kind: Event`; Azure Activity por `operationName` +
   `resourceId` + `category`; export do SecOps (CSV de raw log ou BigQuery `datalake.events` em UDM); Datadog
   (archive `dt=/hour=` JSON zstd/gzip, ou CSV do Log Explorer).
2. **Descobrir schema e perfilar.** [FATO] `read_json` do DuckDB infere por amostra (`sample_size` 20.480;
   `field_appearance_threshold` 0.1 vira `MAP` em esquemas esparsos). [FATO] O E01 mediu num dataset Sysmon 162
   chaves distintas e só 22 universais. [INFERÊNCIA] Consequência: em log de segurança, inferir por amostra **esconde
   campos raros**, que são justamente os interessantes. O perfil deve rodar com `sample_size=-1` ou sobre
   `read_json_objects` + `json_keys`, e registrar por campo: presença (%), cardinalidade, nulos, exemplos e tipo
   inferido. Hayabusa `eid-metrics`/`computer-metrics` fazem o equivalente para EVTX.
3. **Parse com envelope (P1).** Cada registro guarda `ev_ref` (sha256 do bruto canônico), `src_file`,
   `src_offset`/`line_no` (ou `RecordID` no EVTX, `eventID` no CloudTrail, `insertId` no GCP Audit, `auditID` no K8s,
   `_id` no Datadog, `metadata.product_log_id` no UDM), `raw` (texto ou JSON), `parser`+`versão`, `t_event`,
   `t_event_raw` (string original), `tz_assumida` e `t_ingest` quando houver. Isso replica OCSF `raw_data`/
   `raw_data_hash`/`original_time`/`original_event_uid`/`transformation_info_list` sem obrigar OCSF.
4. **Store colunar.** DuckDB sobre Parquet: leitura direta, hive partitioning (`dt=`/`hour=` do Datadog), sem
   servidor. [FATO] O Zircolite prova o padrão com SQLite e `row_id`; o DuckDB é colunar e lê JSON, CSV e Parquet nativamente [DOC].
5. **Visão geral antes de caçar.** [EXTERNO] O 2604.25846 roda queries de visão geral antes do LLM escolher as de
   hunt. Mínimo: contagem por fonte/EID/host/dia, min/max de tempo por fonte, top entidades, buracos de tempo
   (Chainsaw `gaps`), taxa de parse falho.
6. **Hunt.** SQL (agente) ou Sigma (rsigma, `sigma.matching`) sobre o store.
7. **Evidência.** O relatório cita `ev_ref`; `get_event(ev_ref)` devolve o bruto (§3.3).

#### 3.2.2 Tempo: fuso, skew e dedup

- [FATO] OCSF separa `time` (normalizado), `original_time` (string), `timezone_offset` (minutos), `logged_time`,
  `processed_time` e `received_time`. ECS separa `@timestamp`, `event.created`, `event.ingested` e `event.timezone`.
  UDM separa `event_timestamp`, `collected_timestamp` e `ingested_timestamp`. Timesketch exige `timestamp_desc`.
- [INFERÊNCIA] Riscos práticos que o harness precisa tratar explicitamente:
  - **syslog 3164 sem ano nem fuso**: o rsigma tem `--syslog-tz` (`input/auto.rs`, `SyslogConfig`). Fuso e ano
    assumidos têm de virar campo (`tz_assumida`) e lacuna no caso.
  - **Hora local brasileira**: Brasil sem horário de verão desde 2019 [EXTERNO, conhecimento geral], mas logs antigos e
    equipamentos mal configurados ainda carregam DST. O perfilamento deve comparar `t_event` com `t_ingest` por fonte
    e marcar skew > N minutos.
  - **Atraso de chegada**: o BigQuery do SecOps pode levar até 5 dias para dado com mais de 24 h de atraso [DOC].
    Uma consulta "das últimas 24 h" pode estar incompleta por construção, o que dá lacuna de *timeliness* (DeTT&CT).
- **Dedup:** [FATO] OCSF sugere `raw_data_hash` para dedup e integridade; ECS `event.hash`; Tenzir tem `deduplicate`.
  [INFERÊNCIA] Dedup por hash do bruto canônico (JSON com chaves ordenadas) resolve reenvio. Dedup semântico
  (mesmo evento coletado por dois agentes) precisa de chave por fonte (`RecordID`+`Computer`+`Channel`; `eventID`
  no CloudTrail) e não deve apagar nada: marca `dup_of`. O mesmo evento visto por duas fontes é **evidência
  independente** só se as fontes forem independentes (regra de duas fontes do `AGENTS.md`).

#### 3.2.3 Grande volume e investigação incremental

- [INFERÊNCIA] O agente nunca carrega o arquivo; ele cria **visões** (`CREATE VIEW ev AS SELECT … FROM read_parquet(...)`)
  e trabalha em subconjuntos materializados nomeados (`subset_<n>` com a query que o gerou). Cada subconjunto vira
  linha no `evidence-log.md` (Fonte = arquivo, Consulta = SQL, SHA-256 = hash do resultado). Isso dá investigação
  incremental auditável entre sessões, porque o caso é a memória.
- Texto livre volumoso: Drain3 (ou LILAC/LogParser-LLM) gera templates; o agente vê `template_id, template, count,
  first_seen, last_seen, exemplo_ev_ref`. [EXTERNO] O LogParser-LLM resolve 3,6 milhões de logs com cerca de 272
  chamadas de LLM.

### 3.3 Como evitar mandar volume para o LLM

#### 3.3.1 Contrato de ferramenta de query (reunindo fragmentos)

A `telemetry-review.md` (2026-10-13, §7 "Minimum safe query-execution contract", e T-05/T-06) já havia montado um contrato de 9 elementos a partir de fragmentos (C02,
C03, C07). O que este estudo acrescenta [FATO nas fontes citadas; desenho = INFERÊNCIA]:

| Elemento | Fonte observada | Forma proposta |
|---|---|---|
| Teto de linhas e caracteres + `truncated` | MotherDuck MCP `max_rows`/`max_chars` | `{rows≤N, row_count_total, truncated, bytes}` |
| Agregação no servidor | SecOps MCP `get_stats`; DuckDB `GROUP BY` | ferramentas `summarize(field, by, window)` antes de `rows` |
| Amostra estratificada | Tenzir `sample`, `taste` | `sample(query, strata=[fonte,host,eid], k_por_estrato)` em vez de `LIMIT` |
| Ponteiro estável | Zircolite `row_id`; Timesketch `_id`/`_index`; OCSF `original_event_uid` | `ev_ref` em toda linha; o bruto fica fora do resultado padrão |
| Bruto sob demanda, marcado | 2605.24421 (injeção por log) | `get_event(ev_ref)` devolve `{raw, untrusted: true}` e o agente cita, nunca obedece |
| Timeout e recursos | DuckDB `memory_limit`, `threads`; MotherDuck `query_timeout` (desligado por padrão) | timeout obrigatório |
| Sandbox de arquivo | DuckDB `enable_external_access=false` + `allowed_directories` + `lock_configuration` | só `cases/<id>/` |
| Zero ≠ limpo | rsigma `list_risk_entities` ("not mistaken for a clean estate"); `AGENTS.md` (dork zero = inconclusivo) | todo resultado vazio leva `coverage_state` (§3.4) |
| Query registrada | `evidence-log.md` (já existe) | hash da query + hash do resultado + `E-xxxx` |

#### 3.3.2 Amostragem e resumo

- [INFERÊNCIA] Sequência que respeita orçamento de tokens: (1) **perfil** (contagens, tempo, campos), dezenas de linhas;
  (2) **raros primeiro** (`top_rare`/`count … HAVING count < k`), porque hunt é sobre o raro; (3) **amostra
  estratificada** por fonte, host e tipo; (4) **eventos brutos** só por `ev_ref`, um de cada vez ou em lote pequeno.
- Orçamento: [INFERÊNCIA] definir no caso um teto por chamada (por exemplo 50 linhas ou 20 mil caracteres) e um teto
  por sessão. Estourar o teto vira estado `truncated` explícito, nunca corte silencioso. [EXTERNO] O AuditBench mostra
  que a **representação** do dado muda o desempenho; isso é variável a testar (tabela, JSON ou template).
- [EXTERNO] O 2603.18196 indica que filtrar por query vem antes do LLM e que modelos baratos chegam perto (89% contra
  94%). [HIPÓTESE] Um agente que "consulta, não lê" deixa o custo por modelo menos decisivo.

#### 3.3.3 Segurança

- [EXTERNO] O 2605.24421 mostra injeção eficaz por campos de log, e a sumarização é a tarefa de maior risco.
  [INFERÊNCIA] Corolários: (a) resumos estatísticos (contagem, cardinalidade) são mais seguros que resumos textuais
  gerados pelo LLM sobre bruto; (b) valores de campo controláveis pelo atacante (UA, URL, query DNS, username, command
  line) devem ir ao LLM delimitados e marcados como dado; (c) o `guard.py` do harness hoje filtra argumentos de tools
  MCP e poderia rotular saídas de `get_event` como não confiáveis [OPORTUNIDADE; custo: hook de PostToolUse ou
  marcação no próprio MCP].

### 3.4 Telemetry awareness

#### 3.4.1 O que as referências medem

| Dimensão | Quem mede | Como | Declarado ou medido |
|---|---|---|---|
| Presença de fonte por técnica | DeTT&CT score de visibilidade; CTID Sensor Mappings; OSSEM-DM; ATT&CK `x_mitre_log_sources` | razão de data components disponíveis/aplicáveis; tabela evento → componente | declarado |
| Qualidade da fonte | DeTT&CT `data_quality` (5 eixos 0–5) | à mão | declarado |
| Cobertura de ativos | DeTT&CT `applicable_to` + `device_completeness`; Hayabusa `computer-metrics` | inventário × hosts vistos | declarado (DeTT&CT) / medido (Hayabusa, só no arquivo) |
| Cobertura temporal / lacunas | Chainsaw `analyse gaps`; Timesketch `win_evtxgap`; SecOps ingestion metrics [DOC] | saltos de RecordID e de tempo; volume por log_type | medido |
| Retenção | SecOps BigQuery 366 dias padrão [DOC]; DeTT&CT `retention` (0–5) | contrato / declaração | declarado |
| Latência / atraso | SecOps até 5 dias para atraso > 24 h [DOC]; DeTT&CT `timeliness` | doc / declaração | declarado |
| Completude de campos | DeTT&CT `data_field_completeness`; perfil DuckDB | % de presença por campo | declarado / mensurável |
| Problemas de parsing | Tenzir `ocsf::cast` (descarta e diagnostica); ECS `event.kind: pipeline_error`; UDM drop por hostname > 256 [DOC] | diagnósticos de pipeline | medido (no pipeline) |
| Duplicidade | OCSF `raw_data_hash`; Tenzir `deduplicate` | hash | mensurável |
| Limites de query | MotherDuck `max_rows`; SecOps MCP `max_events`; T-04 anterior (C07 conta o que descartou) | teto e truncamento | medido por chamada |
| Capacidade disponível | SecOps MCP `get_available_log_types`, `list_parsers` | API | medido |

[FATO] Nenhuma referência junta medida e declaração num artefato que o agente consulte antes de concluir. O A01
(ThreatHunter-Playbook) separa *Gaps* e *Assumptions* em prosa (T-13 da `telemetry-review.md`), e o DeTT&CT tem o
formato mas não a medida.

#### 3.4.2 Não observável × não observado: modelo de estados

[INFERÊNCIA] Para cada par (hipótese ou comportamento, escopo de ativos, janela de tempo), o harness pode calcular um
estado, em vez de deixar o LLM inferir:

| Estado | Condição | O que o relatório pode afirmar |
|---|---|---|
| `nao_observavel` | nenhuma fonte do registro cobre o `(name, channel)` exigido pela analytic, ou cobre outra plataforma | "Não há telemetria para observar X" é lacuna, não negativa |
| `nao_verificado` | a fonte existe no registro mas a cobertura do escopo e da janela não foi medida, ou a medição está vencida | nada sobre X; só a lacuna |
| `parcial` | cobertura medida < limiar (hosts, tempo ou campos), há buracos, a query truncou ou estourou a retenção | "não observado em Y% do escopo; Z sem cobertura" |
| `observavel_nao_observado` | cobertura medida ≥ limiar, query executada sem truncamento, zero ocorrências | negativa **com escopo**: "não observado em … entre … (E-xxxx)" |
| `observado` | ocorrência com `ev_ref` | afirmação com evidência |

Essa tabela estende a regra atual "zero resultados num dork é *inconclusivo*" para telemetria. O `cases.py check`
poderia recusar `concluido` se uma afirmação negativa no relatório não vier com estado `observavel_nao_observado`
e evidência de cobertura [OPORTUNIDADE; trade-off: mais fricção, e exige convenção de marcação no `relatorio.md`].

#### 3.4.3 Formato machine-readable (esboço, não decisão)

[OPORTUNIDADE] Dois artefatos: um registro global (`telemetry/registry.yaml`, versionado, sem segredo) e uma
cobertura por caso (`cases/<id>/coverage.json`, gerada por medição). Esboço:

```yaml
# telemetry/registry.yaml (esboço)
version: 0.1
sources:
  - id: secops-winevt-sysmon
    platform: google_secops            # google_secops | datadog | local_export | ...
    locator: {log_type: WINDOWS_SYSMON} # SecOps log_type / Datadog source:service / caminho
    attack_log_sources:                # chave ATT&CK v18+ (name, channel)
      - {name: sysmon, channel: "1"}
      - {name: sysmon, channel: "3"}
    entity_fields:                     # camada fina (P3) -> campo nativo
      host: principal.hostname
      user: principal.user.userid
      process_cmd: target.process.command_line
      src_ip: principal.ip
    applicable_to: [estacoes-windows]  # inventário de ativos (denominador)
    retention_days: {declared: 366, source: contrato}
    latency: {declared_max_h: 120, source: doc}
    quality:                           # eixos DeTT&CT, cada um com proveniência
      device_completeness: {value: null, measured_at: null, method: "hosts_vistos/hosts_inventario"}
      data_field_completeness: {value: null, measured_at: null, method: "perfil de campos"}
      timeliness: {value: null, measured_at: null, method: "t_ingest - t_event p95"}
      consistency: {value: null, measured_at: null}
      retention: {value: null, measured_at: null, method: "min(t_event) disponível"}
    query_limits: {max_rows: 10000, max_window_days: 90, source: doc}
    known_parse_issues: []
```

```json
// cases/<id>/coverage.json (gerado; esboço)
{"window": ["2026-11-01T00:00Z", "2026-11-27T00:00Z"],
 "scope": {"assets": "estacoes-windows", "n_expected": 1200},
 "checks": [
   {"source": "secops-winevt-sysmon", "attack": {"name": "sysmon", "channel": "1"},
    "hosts_seen": 1104, "coverage_hosts": 0.92,
    "time_gaps": [{"from": "2026-11-12T02:00Z", "to": "2026-11-12T09:00Z", "hosts": 340}],
    "truncated": false, "evidence": "E-0007", "state": "parcial"}]}
```

[INFERÊNCIA] Escolhas de desenho que vêm das referências: chave `(name, channel)` (T4-20); eixos DeTT&CT (T4-19), mas
com `measured_at` e `method` para não repetir o "declarado como medido" que a `telemetry-review.md` criticou (T-01);
`entity_fields` como camada fina (T4-03, T4-01); lacunas temporais como lista (T4-12).

#### 3.4.4 Como medir sem ler

[INFERÊNCIA] Toda medida de cobertura vira **query agregada** (contagem por host/dia, min/max de tempo, % de campo
presente), barata e sem bruto no contexto, o que bate com §3.3. No SecOps, `get_stats`/UDM Search com agregação e a
tabela de ingestion metrics [DOC]; no Datadog, agregações da Logs API [não verificado nesta pesquisa]; no store local,
SQL. O denominador (ativos esperados) não vem da telemetria: vem de inventário (CMDB, EDR, AD), que o harness não tem
hoje. Essa é uma lacuna **de dados**, não de código [FATO: `telemetry-review.md` T-12 já registrava "o projeto tem um eixo"].

### 3.5 Extensibilidade (Sentinel, Defender, Splunk, Elastic, CrowdStrike, EDR, NDR, customizado)

#### 3.5.1 Alternativas

| Alternativa | Como | Prós | Contras | Evidência |
|---|---|---|---|---|
| **1. Adaptador por plataforma** (MCP por fornecedor) | cada plataforma com seu MCP (SecOps `google/mcp-security`, Sentinel MCP, `falcon-mcp`, Elastic) | usa a capacidade nativa inteira; agregação no servidor | a lógica investigativa vaza para prompts por fornecedor; contratos de saída diferentes | T4-24; C01–C04 no benchmark anterior |
| **2. Tradução de query via Sigma** | conteúdo Sigma + backend + pipeline | conteúdo portátil, validação determinística (D02) | backends SecOps e Datadog frágeis (T4-06); expressividade limitada; "converte" ≠ "casa" | T4-06, D02 |
| **3. Schema canônico** (OCSF) | tudo traduzido para OCSF antes de raciocinar | um vocabulário só | perda (achado 1); custo de mapear; duplica o que a plataforma já fez | T4-08, T4-09 |
| **4. Camada de entidades + funções parametrizadas** (ASIM-like) | contrato `find_process(cmd_has_any, host, window)`, `find_auth(user, …)`, `find_network(ip, …)` implementado por adaptador em UDM Search, Datadog query, KQL, SPL, ES|QL ou SQL local | lógica investigativa neutra; filtro na fonte; poucas funções; o adaptador declara cobertura e limites | cada função × plataforma é código a manter e testar; semântica fina pode divergir entre adaptadores | T4-04 (ASIM), T4-03 (*nouns*), C01 (custom tools parametrizadas, `telemetry-review.md` T-14) |

#### 3.5.2 Leitura

[INFERÊNCIA] As alternativas não são exclusivas. Um arranjo consistente com as evidências:

- **Contrato do agente = alternativa 4.** O agente raciocina sobre entidades, janelas e estados de cobertura. Os
  ~15 campos-pivô são os de `observables` OCSF e *nouns* UDM: ip, host, user, processo, hash, domínio, url, e-mail,
  arquivo, sessão.
- **Implementação = alternativa 1 por baixo.** Cada adaptador usa o MCP ou a API nativa e expõe as funções do
  contrato. O adaptador devolve `{rows, truncated, coverage_state, ev_ref}` uniforme (§3.3.1), declara no registro
  (§3.4.3) o que cobre, e tem testes golden file `entrada → saída esperada`, no padrão dos `map.input`/`map.txt` do Tenzir.
- **Sigma = alternativa 2 como formato de conteúdo**, executado localmente (rsigma ou `sigma.matching`) sobre exports
  e convertido para a plataforma só onde o backend é confiável. Para SecOps, a saída YARA-L do backend AttackIQ pode
  servir de rascunho revisável [HIPÓTESE].
- **OCSF = alternativa 3 só como vocabulário e formato de troca** (por exemplo, achados do harness como OCSF Detection
  Finding 2004, como o rsigma faz), nunca como representação única da evidência.
- **Fonte customizada:** entra como `local_export` no registro, com parser e envelope (§3.2) e as mesmas funções de
  entidade sobre o DuckDB. Isso trata "log do operador" e "plataforma nova" pelo mesmo caminho.

Trade-offs que ficam abertos para a fase de arquitetura: (a) manter N funções × M plataformas contra deixar o LLM
escrever query nativa livre (mais expressivo, menos verificável); (b) quanto do registro é medido automaticamente
contra declarado; (c) onde fica o validador de campo (schema UDM do backend AttackIQ; schema Datadog?); (d) licenças
GPL/AGPL (Chainsaw, Hayabusa, DeTT&CT) se algo for embarcado em vez de chamado como CLI.

---

## 4. Limitações desta investigação

1. **Nada foi executado.** Compatibilidade pySigma 2.x × `pySigma-backend-secops` (`^1.0.0`), o efeito de `read_only`
   do MCP da MotherDuck sobre `read_text`, o desempenho do rsigma e do DuckDB em logs reais, e a perda real do mapa
   UDM↔OCSF ficam **UNVERIFIED**, como hipóteses a testar.
2. **UDM, ASIM (em parte) e Datadog são documentação**, rotulados [DOC]. A doc do UDM foi lida em dois trechos de uma
   página de 321 mil caracteres. O schema do registro de archive do Datadog e os limites da Logs API **não** foram
   encontrados nas páginas lidas.
3. **Só metadados (sem leitura de código):** Polars, jq, jaq, evtx (omerbenamram), Plaso, Apache Arrow e Parquet,
   `tenzir/mcp`, Mappings Explorer. **Não lido:** TaHiTI (metodologia da comunidade financeira holandesa), por falta
   de tempo; fica pendente.
4. **Artigos lidos só pelo abstract** (LILAC, LogParser-LLM, 2604.25846, 2603.18196, ExCyTIn, AuditBench, 2605.24421).
   Os números citados são os dos abstracts.
5. **Leitura parcial de código grande:** o motor de avaliação do rsigma, o operador `sigma` do Tenzir (3.856 linhas),
   o `hunt` do Chainsaw e as regras do Hayabusa e do Zircolite não foram lidos a fundo.
6. **Crosswalks ECS↔OCSF e ASIM↔OCSF não encontrados** numa busca curta. Isso não prova que não existam.
7. **Versões do ATT&CK:** v20 (2026-10-13) consta de fonte externa; li o schema do `attack-data-model`, não o bundle
   STIX v20, e não verifiquei se o MCP `mitreattack` do harness expõe Analytics e Log Sources.
8. **Clones usados** (`scratchpad/clones/`, `--depth 1`): `ocsf_ocsf-schema` `5f58932` (2026-11-20); `elastic_ecs`
   `153ecde` (2026-11-24); `OTRF_OSSEM-DM` `9f9373d`; `OTRF_OSSEM-CDM` `459a1d6`; `OTRF_OSSEM-DD` `d0e449c9`;
   `rabobank-cdc_DeTTECT` `ef3ce27` (2026-11-05); `center-for-threat-informed-defense_sensor-mappings-to-attack`
   `17617f0`; `..._security-stack-mappings` (arquivado); `WithSecureLabs_chainsaw` `76a4d6f` (2026-11-15);
   `Yamato-Security_hayabusa` `6886fc6` (2026-11-27); `wagga40_Zircolite` `bdf8d89` (2026-11-23); `logpai_Drain3`
   `0fb6d6e` (2025-02-03); `motherduckdb_mcp-server-motherduck` `181ad17` (2026-11-11); `SigmaHQ_pySigma` `2b8f7ed`
   (2026-11-24); `SigmaHQ_pySigma-plugin-directory` `a220de7` (2026-10-30); `timescale_rsigma` `4525d45`
   (2026-11-27); `AttackIQ_pySigma-backend-secops` `1554248` (2025-11-28); `ocsf_examples`; `google_mcp-security`
   `7dceed2` (clone já existente no scratchpad); `refs/tenzir` `c3abc87`. Arquivos avulsos: `tenzir/library`
   `google/*` e 3 parsers ASIM, por `raw.githubusercontent.com`.
9. **Nenhum dado do projeto** (casos, IOCs, domínios) foi pesquisado na web. Os exemplos de `registry.yaml` e
   `coverage.json` são fictícios.
