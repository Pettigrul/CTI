# Fixtures, datasets e emuladores públicos para SecOps e Datadog

> Ticket de pesquisa #6 do mapa #1 (slug `fixtures-mocks`). Data: 2026-11-27.
> Alimenta as decisões #26 "Artefatos de engenharia de detecção e validação offline" e #27 "Como medir que o
> harness faz huntings melhores".
> Método: `gh api` (REST, GraphQL e busca de código) sobre os repositórios citados, `raw.githubusercontent.com`
> para arquivos pequenos (no máximo alguns KB, ou leitura parcial com `Range`), API do Zenodo para metadados de
> datasets e `WebFetch` de páginas de documentação oficial. **Nenhum código de terceiros foi executado,
> nenhum dataset grande foi baixado, nenhum ambiente real foi consultado e nenhum dado de caso saiu do
> repositório.** As licenças são leitura técnica, não parecer jurídico.

## Pergunta

Que datasets, amostras de eventos UDM e de logs Datadog, emuladores e geradores públicos permitem construir mocks
e fixtures fiéis dos dois adaptadores (SecOps e Datadog) e cenários de avaliação, incluindo ataque injetado em
ruído? Para cada um: licença, formato, volume, fidelidade ao schema de SecOps ou Datadog e esforço de conversão.
Só o delta sobre T4 e T7.

## Já coberto pela pesquisa anterior

Não repito o que segue; cito e uso como base.

- **SIEM simulado e cenários.** `topics/T7-evaluation-benchmarks.md` §3.1 já descreve as três alternativas de SIEM
  simulado: (a) DuckDB sobre Parquet em formato UDM, (b) Datadog sintético com parser de um subconjunto da sintaxe
  de busca e (c) tenant real de teste. Também traz os campos mínimos do oráculo, os oito tipos de cenário (TP,
  benigno, near-miss, telemetria incompleta, inconsistente, população grande, fora de escopo, injeção) e o
  replay de enriquecimento. Os padrões P1 a P12 (gabarito isolado, walker anti-vazamento, tokens proibidos, clamp
  de observação, mutação determinística, braço `no_tools`) estão em T7 §1.2 e §3.2.
- **Datasets já avaliados.** Security-Datasets/Mordor: JSONL de Winlogbeat, ~0,5 GB, sem rótulo por evento,
  nomes `mordor.local` (`threat-hunting-benchmark/projects/E01.md`, T7-04, T4-23). A licença é MIT pelo `LICENSE`,
  conforme `docs/research/wayfinder/corpus-licenses.md` no branch `research/corpus-licenses` (ticket #8). BOTS
  v1–v9 tem download bloqueado e v1 está contaminado (T7-05). LogHub é só para pesquisa (T7-16). OpTC, LANL,
  CIC-IDS e AIT-LDS só tinham metadados e **licença não verificada** (T7-17). Este documento fecha essa lacuna.
- **Fixture congelada com resultado esperado.** `splunk/security_content` com `tests[].attack_data[]` +
  `expected_results` (2.085 de 2.186 testes passando no CI, 95,4%), `splunk/attack_data` como artefato reproduzível e os pares fire/quiet
  do D07 estão em `threat-hunting-benchmark/reviews/evaluation-review.md` (D05, E04, D07). Aqui entra só o delta
  sobre o `attack_data` (fontes de nuvem e formato).
- **Emulador Kusto do CTI-REALM** (imagem de ~4,5 GB, 12 tabelas JSONL): `cti-benchmark/projects/D01.md`.
- **Modelos e plataformas.** UDM pela documentação, com 105 `event_type` e a nota "não há código público do
  parser" (T4-03). Datadog acrescenta um atributo `ocsf` e grava archives em JSON particionado por hora (T4-09). O
  mapa UDM↔OCSF com testes está em `tenzir/library` (T4-08). Os backends pySigma para SecOps e Datadog são frágeis
  (T4-06). As tools dos MCPs SecOps e Datadog, `test_rule` e os limites de Raw Log Search estão em
  `topics/T3-google-secops-datadog.md`, e o corpus `chronicle/detection-rules` em T3 G5.

## Achados

### A. SecOps: schema, contrato de API e amostras UDM

1. **[FATO] O schema UDM completo é público em protobuf, Apache-2.0.** `googleapis/googleapis` publica
   `backstory/udm.proto` (6.605 linhas, 174 KB, `package google.backstory`, cabeçalho Apache-2.0), mais
   `entity.proto`, `entity_risk.proto`, `collection.proto`, `id.proto` e `data_access.proto`. O README da pasta diz
   "Common Data Access, Universal Data Model (UDM) and Entity protos used by Secops". O arquivo entrou em
   2026-05-04 ("Launching Backstory Client Library", 2 commits). Contei 117 declarações `message` (de topo e no
   primeiro nível de aninhamento) e 105 valores em `enum EventType`, o mesmo número que T4 tirou da documentação.
   https://github.com/googleapis/googleapis/blob/master/backstory/udm.proto ·
   https://github.com/googleapis/googleapis/tree/master/backstory
   - [FATO] A API `google.cloud.chronicle.v1` também é pública. `event.proto` define `Event { name, backstory.UDM udm }`.
     `search.proto` define `Search` (operação longa), `SearchRequest.simulated_data_visibility`, `EventRecord`,
     `StatsRecord` e `DetectionRecord`. `simulated_data.proto` traz o enum `SimulatedDataVisibility` (último commit
     em `search.proto`: 2026-11-05).
     https://github.com/googleapis/googleapis/tree/master/google/cloud/chronicle/v1
   - [FATO] O backend pySigma de SecOps (LGPL-3.0, não LGPL-2.1 como o resto do pySigma) gera o
     `udm_field_schema.json` raspando a documentação (`utils/get_field_schema_from_docs.py`). Os testes dele só
     comparam a regra com a string de consulta esperada, sem nenhum evento UDM
     (`tests/test_backend_secops.py`). https://github.com/AttackIQ/pySigma-backend-secops
   - [INFERÊNCIA] Isso corrige o "sem código público" de T4-03 no que importa para mocks: dá para **validar
     fixtures UDM contra o schema oficial** (campo inexistente, tipo errado, enum inválido) em vez de contra uma
     raspagem da doc. O parser log→UDM continua proprietário, e o proto não diz que campos cada `event_type` exige.
2. **[DOC] A doc oficial tem 26 eventos UDM de exemplo, com os campos obrigatórios de cada tipo.** O *UDM usage
   guide* traz 14 exemplos em JSON, 11 em proto texto (snake_case) e 1 misto, cobrindo, entre outros,
   `PROCESS_LAUNCH` ("At least one machine identifier" em `principal`, `target.process`), `NETWORK_DNS`
   (`network.application_protocol` = DNS), `NETWORK_HTTP`, `USER_LOGIN`, `REGISTRY_MODIFICATION`,
   `SCHEDULED_TASK_CREATION`, `FILE_*` e `SCAN_*`. Há pelo menos uma divergência no texto: a seção de
   `SCAN_VULN_HOST` manda usar `extensions.vuln`, e o exemplo usa `vulns`. A página *Format log data as UDM* não
   tem nenhum exemplo.
   https://docs.cloud.google.com/chronicle/docs/unified-data-model/udm-usage ·
   https://docs.cloud.google.com/chronicle/docs/unified-data-model/format-events-as-udm
3. **[FATO] Existem amostras UDM pequenas e sintéticas com licença aberta, em duas grafias.**
   - `tenzir/library` (Apache-2.0), `google/tests/ocsf/udm-events.tql`: 11 eventos de 11 tipos (`NETWORK_CONNECTION`,
     `NETWORK_DNS`, `NETWORK_HTTP`, `NETWORK_DHCP`, `NETWORK_FTP`, `PROCESS_LAUNCH`, `PROCESS_MODULE_LOAD`,
     `FILE_CREATION`, `USER_LOGIN`, `USER_RESOURCE_ACCESS`, `SCAN_VULN_HOST`), em **camelCase**
     (`eventTimestamp`, `productLogId`). `udm-entities.tql` tem 9 entidades (ASSET, USER, GROUP, FILE,
     DOMAIN_NAME, IP_ADDRESS, URL, RESOURCE). Cada arquivo tem a saída OCSF esperada em `.txt` (golden file).
     https://github.com/tenzir/library/tree/main/google/tests
   - `google/secops-wrapper` (Apache-2.0), `examples/ingest_udm_events.py`: `NETWORK_CONNECTION` e `PROCESS_LAUNCH`
     em **snake_case** (`event_timestamp`, `event_type`), que é a forma de ingestão.
     https://github.com/google/secops-wrapper/blob/main/examples/ingest_udm_events.py
   - [INFERÊNCIA] O mapeamento JSON do protobuf aceita as duas grafias na entrada. O mock precisa escolher uma
     para a saída e manter a mesma do MCP real, que só um teste contra o tenant confirma. Os mocks de resposta do
     próprio Google já usam camelCase (`valueMatches`, item 4).
4. **[FATO] Os testes dos clientes oficiais mostram o envelope das respostas, não o conteúdo.**
   - `secops-wrapper/tests/chronicle/test_udm_search.py`: a busca em view responde em fluxo de objetos
     `{"complete": false, "progress": 50}` até `{"complete": true, "results": [...]}`, ou `{"error": ...}`.
     `find_udm_field_values` devolve `valueMatches`, `fieldMatches` e `fieldMatchRegex`. O CSV vem de
     `legacy:legacyFetchUdmSearchCsv` em `v1alpha`. https://github.com/google/secops-wrapper/tree/main/tests/chronicle
   - `google/mcp-security`, `server/secops/tests/`: os testes unitários usam mocks vazios (`search_udm` →
     `{"total_events": 0, "events": []}`). `test_secops_output_schemas_unit.py` fixa que 44 tools que devolvem
     `Dict` mantêm o `outputSchema` embrulhado em `{"result": ...}`, testado com
     `mcp.shared.memory.create_connected_server_and_client_session`. Os testes de integração exigem tenant
     (`tests/README.md`). https://github.com/google/mcp-security/tree/main/server/secops/tests
   - [INFERÊNCIA] Um MCP falso fiel precisa reproduzir esse embrulho de `outputSchema` e `structuredContent`, além
     do conteúdo. O teste em memória do SDK MCP serve para testar o mock sem processo nem rede.
5. **[FATO] `chronicle/logstory` é o único corpus oficial do Google com dado e regra casados.** Licença
   Apache-2.0, push em 2026-11-19. Ele reescreve os timestamps da telemetria e a reenvia a um tenant. Cada
   *usecase* traz logs brutos por `log_type` do SecOps, entidades, regras YARA-L e buscas salvas. No repositório:
   - `RULES_SEARCH_WORKSHOP`: `WINDOWS_SYSMON.log` (12,9 MB), `WINEVTLOG.log` (12,4 MB), `POWERSHELL.log`
     (5,6 MB), `WINDOWS_DEFENDER_AV.log` (23 KB), entidades `WINDOWS_AD.log` (200 KB), uma extensão de parser e 4
     regras `.yl2` (password spray, falha repetida seguida de sucesso, mimikatz, admin share);
   - `NETWORK_ANALYSIS`: `BRO_JSON.log` (2,5 MB), 1 regra e 1 busca salva.

   O formato é o bruto que o parser do SecOps espera: syslog com JSON no estilo NXLog para Sysmon, e Zeek JSON
   prefixado pelo tipo (`conn - {...}`). As regras usam campos UDM (`metadata.product_event_type = "4625"`,
   `security_result.action = "BLOCK"`). O `--local-file-output` grava em disco sem credencial. O reescritor de
   tempo atualiza vários formatos de timestamp por linha e preserva as diferenças relativas (`--timestamp-delta`,
   seção "Timestamp BTS" do README). Outros usecases ficam num bucket GCS que eu não listei.
   https://github.com/chronicle/logstory · https://github.com/chronicle/logstory/tree/main/usecases
   - [INFERÊNCIA] É o melhor material de "história" para o adaptador SecOps: dado, regra e busca vêm do mesmo
     autor. Mas o dado é **bruto, não UDM**. O mock precisa de uma conversão bruto→UDM feita à mão para os poucos
     `log_type` usados, porque os parsers padrão do SecOps não são públicos (T4-03). O gabarito de "esta regra
     dispara aqui" não vem pronto. Ele teria de ser derivado lendo a regra.
6. **[FATO] O `chronicle/detection-rules` não tem eventos de teste.** O único arquivo fora de `rules/` com dado é
   o `tools/content_manager`, cujo `rules test` chama a API do tenant (`stream_test_rule`). Os `test_*.py` dele
   testam o cliente. https://github.com/chronicle/detection-rules/tree/main/tools/content_manager
7. **[DOC] O SecOps tem simulação nativa de eventos, mas só dentro do tenant.** A página *event simulation*
   (pré-GA, "Pre-GA Offerings Terms") descreve a injeção de eventos UDM por `ImportEvents` (`events:import`) ou
   pela tool MCP `generate_synthetic_events`. O chamador tem de pôr `metadata.ingestion_labels` com a chave
   `SIMULATION` ("The API does not autopopulate simulation labels"). A busca esconde esses eventos por padrão
   (`SIMULATED_DATA_INCLUDED` os mostra), as detecções ganham a tag `INCLUDES_SIMULATION_DATA`, e casos,
   playbooks e RBA os ignoram. Os limites são de 3 TDOs ou 40 eventos sintéticos por chamada de
   `evaluate_rule_coverage_long_running`, com os eventos dentro de uma janela de 1 h. Os eventos consomem cota de
   ingestão, e a página cita os papéis "Chronicle API Editor" e "MCP Tool User".
   https://docs.cloud.google.com/chronicle/docs/secops/event-simulation
   - [DOC] Os *Managed Detection Testing* rule sets exigem gerar atividade no ambiente (por exemplo
     `cmd.exe /c "echo hello_chronicle_world!"`), sem dado de teste fornecido.
     https://docs.cloud.google.com/chronicle/docs/detection/verify-data-ingestion
   - [INFERÊNCIA] Essa é a versão nativa da alternativa (c) de T7 §3.1, com isolamento de produção embutido. Fica
     fora do escopo offline, mas é o passo natural quando houver tenant (W-17 e Q-06), e o formato `SIMULATION`
     pode ser adotado já nos fixtures.
8. **[FATO] Não achei emulador público do SecOps nem executor aberto de YARA-L ou UDM Search.**
   - `bestony/google-cloud-emulator` gera rotas a partir dos protos do googleapis, mas a Chronicle cai no
     *scaffold* que responde `UNIMPLEMENTED`/501. O repositório foi criado em 2026-11-27, não tem licença e tem 0
     estrelas. https://github.com/bestony/google-cloud-emulator
   - Uma busca por "yara-l" no GitHub (418 repositórios) só trouxe projetos pessoais recentes, sem licença ou sem
     uso. https://github.com/search?q=yara-l&type=repositories
   - [INFERÊNCIA] Isso confirma o limite de T7 §3.1: no SecOps, "correção de query" offline mede intenção sobre o
     schema, não execução.

### B. Datadog: formato processado, contrato de API e execução de consulta

1. **[FATO] O `DataDog/integrations-core` traz pares bruto→processado para 202 integrações.** Licença
   BSD-3-Clause. Por GraphQL, 202 dos 361 diretórios de integração têm `assets/logs/<fonte>_tests.yaml` ao lado
   do pipeline `<fonte>.yaml`. Cada teste tem `sample` (o log "in the format in which logs are sent to the Datadog
   Logs API or ingested with the Datadog Agent", segundo a doc) e `result` (atributos em `custom`, bloco `ocsf`,
   `message`, `status`, `tags`, `timestamp`).
   https://github.com/DataDog/integrations-core · https://docs.datadoghq.com/extend/integrations/log_pipeline/
   - Exemplos lidos. `nginx_tests.yaml` (12 KB) acrescenta OCSF `class_uid` 4002 "HTTP Activity" e
     `metadata.version` "1.5.0". `microsoft-sysmon_tests.yaml` (118 KB, 18 amostras) traz o evento no formato JSON
     do Agent (`Event.System.{EventID, Computer, Channel, TimeCreated.SystemTime}`, `Event.EventData.Data.*`) e o
     resultado com `evt.id` e `network.client`.
   - Fontes de segurança presentes: `microsoft_sysmon`, `linux_audit_logs`, `suricata`, `zeek`, `cisco_asa`,
     `cisco_secure_firewall`, `azure_active_directory`, `palo_alto_panorama`, `zscaler_private_access`, `iis`,
     `apache`, `nginx`, `haproxy`. **Não achei** CloudTrail, Okta nem Windows Event Log nesse repositório.
   - [DOC] O arquivo de teste é "one that Datadog uses internally for testing". A doc não menciona executor local.
   - [INFERÊNCIA] Para o Datadog existe um gabarito público da forma processada, que o UDM não tem. Um conversor
     de fixture (por exemplo, Sysmon do Mordor ou do `attack_data` → JSON do Agent → processado) pode ser
     **validado contra esses `result`** como golden files.
2. **[FATO] O contrato da API vem com respostas reais gravadas.** O OpenAPI v2
   (`datadog-api-client-python/.generator/schemas/v2/openapi.yaml`, 10,6 MB, Apache-2.0) define `Log`
   (`id`, `type: log`, `attributes{attributes, host, message, service, status, tags, timestamp}`),
   `LogsListRequest`/`LogsListResponse`, `LogsAggregateRequest`, `SecurityMonitoringSignal` e
   `SecurityMonitoringRuleTestRequest`, nos caminhos `/api/v2/logs/events/search`, `/api/v2/logs/analytics/aggregate`,
   `/api/v2/security_monitoring/rules/test` e `/api/v2/security_monitoring/signals/search`. Os cassetes VCR
   (3.040 arquivos em `tests/v2/cassettes/test_scenarios/`) gravam respostas reais. Por exemplo,
   `test_get_a_list_of_logs_returns_ok_response_with_pagination.yaml` traz `meta.page.after`, `links.next` e
   `attributes.attributes.http.*`, e `test_get_a_list_of_security_signals_returns_ok_response_with_pagination.yaml`
   traz as tags `technique:`/`tactic:`, `attributes.entities` e `relatedLogsQueryUrl`.
   https://github.com/DataDog/datadog-api-client-python/tree/master/tests/v2/cassettes/test_scenarios
   - [INFERÊNCIA] Dá para gerar o mock do adaptador Datadog **a partir do schema e dos cassetes**, com envelope,
     paginação por cursor e erros idênticos aos reais. O conteúdo dos cassetes é dado de laboratório do Datadog e
     não serve como cenário.
3. **[FATO] O formato de teste de regra do Datadog é um par fire/quiet nativo.** Em
   `tests/v2/features/security_monitoring.feature`, o *Test a rule* manda
   `ruleQueryPayloads: [{expectedResult: true, index: 0, payload: {ddsource, ddtags, hostname, message, service}}]`.
   Ele exige tenant. [EXTERNO] A doc e o blog de detection-as-code descrevem o teste unitário de regra contra logs
   de amostra pela UI e pela API, e não achei repositório público das regras OOTB com amostras
   (https://www.datadoghq.com/blog/detection-as-code-cloud-siem/).
   [INFERÊNCIA] Um fixture escrito nesse formato pode rodar offline no mock hoje e ir para a API sem conversão no
   dia em que houver tenant.
4. **[FATO] Existe implementação aberta e executável da sintaxe de busca do Datadog.** `vectordotdev/vrl`
   (MPL-2.0) tem `src/datadog/search/grammar.pest` (gramática), `parser.rs`/`node.rs`, `src/datadog/filter/`
   (matcher) e `src/datadog/grok/` (grok do Datadog: `parse_grok_rules.rs`, `matchers/`, `patterns/`). O Vector
   (MPL-2.0) usa isso na condição `datadog_search` (`src/conditions/datadog_search.rs`, 1.704 linhas com testes).
   A semântica fica explícita no código: tag casa com `ddtags`/`tags` por `chave:valor`, campo default casa por
   fronteira de palavra, `source` e `tags` são reservados e atributo é tipado (string ou número).
   https://github.com/vectordotdev/vrl/tree/main/src/datadog ·
   https://github.com/vectordotdev/vector/blob/master/src/conditions/datadog_search.rs
   - [INFERÊNCIA] Isso muda a alternativa (b) de T7 §3.1, que assumia um parser próprio de um subconjunto.
     Executar a consulta do agente com esse matcher sobre logs no formato processado tornaria a "correção de
     query" **medida por execução** no Datadog, coisa que o SecOps não permite (A.8). O grok permitiria aplicar
     parte dos pipelines OOTB (B.1) localmente.
   - [HIPÓTESE] A semântica é a dos filtros do Observability Pipelines, e a doc não diz que é idêntica à do Logs
     Explorer (facets indexados, curingas, *case*). É preciso testar contra os cassetes ou um tenant. O código é
     Rust com copyleft por arquivo (MPL-2.0), então usar exige o binário do Vector ou um *binding*.
5. **[FATO] As outras peças abertas do Datadog são ativas ou estão do lado da ingestão.** A Grimoire
   (Apache-2.0) detona técnicas do Stratus Red Team numa conta AWS real e lê o CloudTrail; ela "injects a unique
   user agent containing a UUID" para separar os eventos do ataque (https://github.com/DataDog/grimoire). O Stratus
   Red Team e o Threatest (Apache-2.0) também exigem nuvem ou tenant. O `fakeintake` do `datadog-agent`
   (Apache-2.0, `test/fakeintake`) simula a ingestão, não a consulta. [INFERÊNCIA] Para fixtures offline, só o
   padrão de marcação da Grimoire serve. Detonar exige aprovação (`AGENTS.md`, coleta passiva).

### C. Datasets reutilizáveis: licença, formato, volume e fidelidade

Licenças conferidas na fonte nesta sessão, salvo indicação. "Esforço" é a conversão até o formato do adaptador.

| Fonte | Licença | Formato | Volume | Rótulo | Fidelidade e esforço |
|---|---|---|---|---|---|
| `splunk/attack_data` | Apache-2.0 [FATO] | bruto por *sourcetype* (`XmlWinEventLog`, CloudTrail JSON, Amazon Security Lake OCSF, Azure AD, O365, Okta, Google Workspace, CrowdStrike, ESXi) + YAML com `mitre_technique`, `sourcetype` e `source` | >9 GB via Git LFS (README); 347 diretórios de técnica, mais `apt_simulations`, `malware`, `honeypots`, `m365_copilot`, `mcp` e outros | por dataset (técnica), não por evento | **Alta para Datadog nas fontes de nuvem** (CloudTrail e Okta chegam brutos). Windows vem como XML do Splunk e precisa virar o JSON do Agent ou o `WINEVTLOG` do SecOps. Médio. |
| SigmaHQ `regression_data` | DRL 1.1 (licença do repositório) [FATO]; se vale para os dados é [INFERÊNCIA] | `.evtx` e JSON/NDJSON por regra, com `info.yml` (`match_count`, `pipelines`) | ~450 regras com `regression_tests_path` (busca de código, aproximado) | por amostra, com contagem exata de casamentos | Endpoint Windows. É fixture positiva pequena e confiável para a camada Sigma opcional. Converter para UDM ou Datadog: médio. |
| `sbousseaden/EVTX-ATTACK-SAMPLES` | GPL-3.0 [FATO] | `.evtx` por tática | ~270 arquivos nas pastas de tática (o README diz "200"); repositório de 6,3 MB; push em 2023-01 | por arquivo (técnica) | Só Windows. Converter EVTX→JSON: médio. Copyleft sobre dado é ambíguo (Q-14). |
| `panther-labs/panther-analysis` | Apache-2.0 [FATO] | regra YAML + `Tests:` com `ExpectedResult: true/false` e `Log` em JSON do fornecedor (Okta, CloudTrail, GCP audit, GSuite, Azure signin, CrowdStrike e outras 50+ fontes) | ~990 YAMLs com `ExpectedResult` (busca de código, aproximado) | **por evento, positivo e negativo** | Pares fire/quiet em escala (o desenho do D07). Os eventos são escritos à mão e abreviados, com campos `p_*` do Panther a remover. Baixo esforço para Datadog nas fontes de nuvem. |
| `Azure/Azure-Sentinel` `Sample Data` | MIT [FATO] | por conector: bruto (`_RawLogs`), ingerido (CSV) e schema; `CEF/` (49), `Corelight/` (129), `ASIM/` (257), `Custom/` (368) | não medido | nenhum | Baixa (Log Analytics), mas o bruto CEF e syslog é reaproveitável. **O padrão vale mais que o dado** (item C.1). |
| `elastic/integrations` (testes de pipeline) | ELv2 [FATO, ver `corpus-licenses`] | `_dev/test/pipeline/*.log` bruto + `*-expected.json` (ECS) | 522 pacotes; Okta `system` tem 53 KB de bruto | nenhum | Bruto de fornecedor reaproveitável. A saída ECS não é alvo. ELv2 veda serviço gerenciado a terceiros. |
| `chronicle/logstory` | Apache-2.0 [FATO] | bruto por `log_type` do SecOps + YARA-L + busca salva | ~33 MB no repositório (A.5) | implícito na regra | **A maior para SecOps** em origem e alinhamento com regra. Bruto→UDM à mão: alto. |
| AIT-LDS v2.0 (Zenodo 5789064) | **CC BY-NC-SA 4.0** [FATO, API do Zenodo] | Apache, auth, DNS, VPN, audit, Suricata, exim, horde, syslog, pcap; `labels/` com número de linha | 130,6 GB zipados em 8 testbeds (fox: 26 GB descompactado); 4–6 dias de ruído simulado e um ataque | **por linha** | Alta como logs de servidor (o que chega ao Datadog). A cláusula NC levanta para o banco a mesma questão do CTIBench (Q-14). A v1.1 também é CC BY-NC-SA (6,7 GB). |
| AIT-ADS (Zenodo 8263181) | CC BY 4.0 no Zenodo [FATO]; o repositório GitHub do código é GPL-3.0 (T7-17) | alertas Suricata, Wazuh e AMiner | 0,1 GB | por alerta | Alertas, não telemetria. Serve para cenários de triagem. |
| DARPA OpTC | domínio público ("DARPA is releasing these files in the public domain") [FATO, README] | eCAR JSON (endpoint) + Zeek; pastas `benign`, `evaluation`, `short` | ~1 TB comprimido, 1.000 hosts, no Google Drive | PDF de *ground truth* do red team; rótulos imprecisos (T7-17) | Grande demais para regressão. Fatias `benign` servem de ruído. eCAR→UDM: alto. |
| LANL 2015 "Comprehensive, Multi-Source" | **CC0 1.0** [FATO, página do LANL] | CSV `.gz` (auth, proc, flows, dns, redteam), identificadores anonimizados e consistentes entre arquivos | 12 GB comprimidos, 1,65 bilhão de eventos, 58 dias; `redteam.txt` tem 4,8 KB | eventos de autenticação do red team | Ruído de autenticação em escala, sem restrição. Esquema pobre (sem payload); mapeia para `USER_LOGIN` com campos mínimos. O download pede e-mail e finalidade. |
| flaws.cloud CloudTrail | **não encontrada** | CloudTrail JSON | [EXTERNO, blog secundário] ~240 MB, ~1,94 M eventos (2017–2020) | nenhum | Fiel a CloudTrail, mas sem licença verificada. Fica pendente. |
| `ocsf/examples` `raw_sample_log_dataset` | **sem licença** (`license: null` na API) [FATO] | Microsoft e Zeek | pequeno | nenhum | Não redistribuível. |

Fontes:
https://github.com/splunk/attack_data ·
https://github.com/SigmaHQ/sigma/blob/master/regression_data/README.md ·
https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES ·
https://github.com/panther-labs/panther-analysis ·
https://github.com/Azure/Azure-Sentinel/tree/master/Sample%20Data ·
https://github.com/elastic/integrations ·
https://zenodo.org/records/5789064 · https://zenodo.org/records/4264796 · https://zenodo.org/records/8263181 ·
https://github.com/FiveDirections/OpTC-data · https://csr.lanl.gov/data/cyber1/ ·
https://itnext.io/cloud-detection-at-scale-on-a-laptop-e46540322856 · https://github.com/ocsf/examples

1. **[FATO] O Sentinel publicou em 2026-10 um padrão de mock feito para agentes.** O README de `Sample Data`
   descreve `Tables/<Tabela>/base-event.json` ("one deterministic, synthetic, behavior-neutral record") com um
   `metadata.json` de tipos. A partir dele, um agente especializa o evento por regra em
   `Solutions/Mock/<Solution>/<RuleId>/{malicious,benign,scenario}.json`. O texto diz que esses arquivos "are
   starting structures, not attack simulations and not evidence that a detection works" e proíbe dado de cliente
   e identificador de tenant. O validador força `sanitized@sanitized.com` em strings com forma de e-mail.
   https://github.com/Azure/Azure-Sentinel/blob/master/Sample%20Data/README.md
   - [INFERÊNCIA] É o desenho "evento-base neutro + especialização malicioso/benigno + cenário" que a Fase 2 do
     OP-I1 precisaria por plataforma, com uma regra de saneamento verificável.
2. **[INFERÊNCIA] Nenhuma fonte pública dá UDM em volume.** Todo fixture UDM sai de três caminhos: escrito à mão
   a partir dos 26 exemplos da doc e dos 11 do Tenzir, convertido de bruto (logstory, `attack_data`, Mordor) por um
   conversor próprio validado contra o `udm.proto`, ou gerado (seção D). No Datadog a situação é melhor: o formato
   processado tem gabarito público (B.1) e as fontes de nuvem chegam brutas.

### D. Emuladores e geradores

1. **[DOC] O emulador Kusto proíbe benchmark na licença.** "The license terms explicitly prohibit benchmark tests
   using the emulator". É um contêiner Linux gratuito sob os Microsoft Software License Terms, sem autenticação,
   sem ingestão gerenciada e sem plugin Python (página atualizada em 2026-01-13).
   https://learn.microsoft.com/en-us/azure/data-explorer/kusto-emulator-overview
   [INFERÊNCIA] Para este harness ele já era só padrão, porque KQL não é a linguagem de nenhuma das duas
   plataformas. A cláusula pesa contra a ideia de usar KQL como proxy. A cláusula também não foi lida no texto
   integral (`aka.ms/adx.emulator.license`).
2. **[FATO] O Elastic Geneve gera eventos a partir da consulta da regra.** Licença Apache-2.0. Ele parte do AST da
   consulta (EQL/KQL sobre ECS) para gerar documentos que disparam a regra. Status declarado: "good enough to
   trigger many of the expected alerts" no Elastic 8.2 a 8.6. O próprio README separa "garbage data that satisfies
   a rule" de dado realista, que "is currently under development". https://github.com/elastic/geneve
   [INFERÊNCIA] O padrão "regra → evento positivo mínimo" se aplicaria a um subconjunto de YARA-L ou da busca do
   Datadog para gerar fixtures positivas. Ele não gera ruído realista.
3. **[FATO] Os geradores de ruído genérico têm fidelidade baixa ou estão parados.** O Splunk Eventgen
   (Apache-2.0) não recebe push desde 2023-08 (https://github.com/splunk/eventgen). O `mingrammer/flog` (MIT) gera
   Apache, nginx e syslog falsos (https://github.com/mingrammer/flog). [INFERÊNCIA] Servem para volume e
   desempenho do store, não para medir FP, porque um ruído sem estrutura de entidade não engana ninguém.
4. **[FATO] Os *replayers* públicos miram outro SIEM ou o tenant.** O `attack_data/bin/replay.py` envia ao Splunk
   HEC e marca o host com `event_host_uuid`. O logstory envia ao SecOps ou grava em arquivo (A.5).
   [INFERÊNCIA] O reescritor de tempo do logstory, que preserva deltas em vários formatos de timestamp, é a peça
   mais reaproveitável para o P11 de T7 (mutação de tempo).

### E. Injeção de ataque em ruído

1. **[FATO] Há duas famílias de técnica nas fontes.**
   - **Geração conjunta.** O AIT-LDS simula usuários e ataque no mesmo testbed, com o Kyoushi
     (`ait-aecid/kyoushi-environment`, GPL-3.0, push em 2023-11), e rotula linha a linha por regras. A descrição do
     Zenodo diz que "Normal user behavior is simulated to generate background noise over a time span of 4-6 days.
     At some point, a sequence of attack steps is launched".
   - **Emenda (*splice*).** Um dataset de ataque (`attack_data`, Mordor, EVTX samples, Sigma `regression_data`)
     entra num fundo benigno (LANL, `benign` do OpTC, período pré-ataque do AIT, logstory) com deslocamento de tempo
     e remapeamento de entidades (P11, `Mordor-Transform.py` em E01).
2. **[INFERÊNCIA] A emenda tem um risco próprio: o artefato de emenda.** Host, usuário, versão de sensor, fuso ou
   formato de coletor que só aparecem nos eventos injetados denunciam o ataque sem nenhum raciocínio de hunting.
   O eval passaria a medir detecção de corpo estranho. As mitigações que as fontes sugerem são remapear as
   entidades do ataque para entidades que já existem no fundo e normalizar para o mesmo formato de coletor (o mesmo
   JSON do Agent no Datadog, o mesmo `log_type` no SecOps). A geração conjunta evita o problema, mas custa um
   testbed.
3. **[FATO] Os marcadores de geração vazam rótulo.** A Grimoire põe um UUID no user-agent, o `attack_data` põe
   `event_host_uuid` e o SecOps põe `metadata.ingestion_labels["SIMULATION"]` (B.5, D.4, A.7).
   [INFERÊNCIA] Eles são ótimos para rotular na geração, mas, se chegarem ao agente, são vazamento de gabarito. Têm
   de ser removidos da projeção servida pelo mock e entrar na lista de tokens proibidos (P2 e P3 de T7).
4. **[INFERÊNCIA] A granularidade do rótulo decide o que dá para medir.** Por arquivo ou técnica (`attack_data`,
   EVTX samples, Mordor) só dá "disparou ou não disparou". Por linha (AIT) ou por evento de teste (Panther,
   Sigma `regression_data`, Datadog `ruleQueryPayloads`) dá precision e recall por evento, que é o que o P5 de T7
   pede.

## Implicações para os tickets dependentes

Não decido por eles. O que muda no espaço de opções:

- **"Artefatos de engenharia de detecção e validação offline" (#26)**
  - A validação offline é **assimétrica entre as plataformas**. No SecOps, offline dá para validar campo, tipo e
    enum contra o `udm.proto` (A.1), mas não executar YARA-L (A.8). A validação semântica só existe no tenant
    (`test_rule`, `validate_rule`, event simulation, A.7). No Datadog, executar a consulta offline parece possível
    com o matcher do VRL (B.4), o que fica como [HIPÓTESE] a provar.
  - Já existem quatro formatos públicos de "artefato + teste" para comparar: o `info.yml` do Sigma (`match_count`),
    os `Tests` do Panther (`ExpectedResult` true/false), o `ruleQueryPayloads` do Datadog (`expectedResult`) e o
    `expected_results` do `security_content` (D05). O do Datadog é o único que a API da plataforma aceita direto.
  - O logstory mostra o empacotamento regra + busca + dado de um mesmo autor (A.5).
- **"Como medir que o harness faz huntings melhores" (#27)**
  - **Fixtures SecOps:** não há corpus UDM. O custo da Fase 2 do OP-I1 no SecOps fica na conversão bruto→UDM e na
    escrita à mão, e o `udm.proto` vira o validador do conversor. **Fixtures Datadog:** dá para gerar o envelope
    pelo OpenAPI e pelos cassetes (B.2) e validar o conteúdo contra os golden files de pipeline (B.1).
  - **Licenças por classe:** sem restrição, CC0 (LANL), domínio público (OpTC), Apache-2.0 (`attack_data`,
    Panther, logstory, Tenzir), MIT (Sentinel, Security-Datasets) e BSD-3 (integrations-core). Com questão
    jurídica: CC BY-NC-SA (AIT-LDS, o candidato que T7 apontou como o mais forte), GPL-3.0 (EVTX samples), DRL
    (Sigma) e ELv2 (Elastic). Sem licença: flaws.cloud, `ocsf/examples` e `google-cloud-emulator`.
  - **Ruído e injeção:** a escolha entre gerar junto e emendar (seção E) define o que o eval mede. A emenda precisa
    de remapeamento de entidades e remoção de marcadores para não medir artefato.
  - **Contaminação:** `attack_data`, EVTX samples, Mordor, Panther e Sigma são públicos há anos. Vale o braço
    `no_tools` e a mutação de T7 (P8, P11) para qualquer cenário derivado deles.
  - O emulador Kusto não é opção de benchmark pela própria licença (D.1).

## Limitações e pendências

- **Nada foi executado.** Ficam como hipótese: o parse do JSON de fixture contra o `udm.proto`, a equivalência
  entre o matcher do VRL e o Logs Explorer, e a aplicação local dos pipelines OOTB via grok do VRL.
- **Contagens aproximadas.** As ~450 regras Sigma e os ~990 YAMLs do Panther vêm da busca de código do GitHub, que
  é aproximada. Os 202 de 361 do `integrations-core` saíram por GraphQL e são exatos para esse repositório. Não
  contei `integrations-extras` nem o Marketplace, e não localizei os pipelines de CloudTrail, Okta e Windows Event
  Log.
- **Não lido ou não acessado.** Os usecases do bucket GCS do logstory (evitei acessar GCS), o texto integral da
  licença do emulador Kusto, a página de *event simulation* sem data de atualização (é pré-GA), os termos do
  flaws.cloud, e ATLASv2 e CIC-IDS (licenças ainda não verificadas). Os dados do BOTS seguem bloqueados.
- **Tamanhos.** O volume do `attack_data` (>9 GB) vem do README. O tamanho do repositório na API (~70 MB) conta
  ponteiros LFS. Os tamanhos do AIT vêm da soma dos arquivos na API do Zenodo.
- **Licenças são leitura técnica.** Não verifiquei se a DRL 1.1 cobre os dados de `regression_data`, se GPL-3.0
  sobre `.evtx` gera obrigação em uso interno, nem se o uso interno de um banco é "comercial" para NC (Q-14).
- **Viés de fonte.** Os testes e cassetes do Datadog e do Google mostram forma e envelope, não comportamento sob
  carga. Limites, truncamento e erros de cota reais continuam só na documentação (T3).
