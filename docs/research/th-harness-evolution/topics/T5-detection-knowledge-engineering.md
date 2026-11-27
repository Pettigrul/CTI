# T5 — Bases de conhecimento de detecção e o ciclo hunt → detecção (R8)

> Data: 2026-11-27 · Pesquisador R8 · Etapa Discovery & Deep Research.
> Método: inspeção estática de clones rasos em
> `/tmp/claude-1000/-home-pettigrul-projetos-CTI/4bb0407f-a5d4-43fb-9cb1-9ec2fb11a2ee/scratchpad/clones/`,
> API do GitHub (`gh api`), PyPI JSON API e páginas públicas. Nenhum código de terceiros foi
> executado. As contagens vêm de scripts próprios em `.../scratchpad/helpers/` rodados com `python3 -I`.
> Duas frentes laterais (LOL\* e CAR/CTID/SANS) foram lidas por dois sub-pesquisadores com o mesmo
> método; os achados deles estão marcados "(sub-pesquisa)" e foram integrados, não re-verificados linha a linha.
>
> **Regra de delta.** D01–D08, E01, E03, A01/A02 e E06 de
> `docs/research/threat-hunting-benchmark/projects/` (2026-10-13) continuam válidos. Aqui entra só o que
> mudou desde então e o que eles não responderam: SecOps/YARA-L, Datadog, ATT&CK v18→v20.1, LOL\*, CAR/CTID
> e a engenharia do ciclo hunt → detecção.

---

## 1. Síntese para consolidação

### 1.1 Os achados que mais importam

1. **O ATT&CK virou a ponte técnica → telemetria, mas sem queries.** `[FATO]` No `enterprise-attack.json`
   v20.1 (release de 2026-11-05) há 706 `x-mitre-detection-strategy`, 1.773 `x-mitre-analytic` e
   106 `x-mitre-data-component` ativos. Todos os 38 `x-mitre-data-source` estão deprecados, e nenhuma
   técnica ativa ainda tem `x_mitre_data_sources` ou `x_mitre_detection` (0/706). A cadeia agora é
   `attack-pattern ←detects— detection-strategy → x_mitre_analytic_refs → analytic → x_mitre_log_source_references[{data_component_ref, name, channel}]`
   e cobre 706/706 técnicas. Cada analytic traz ainda `x_mitre_mutable_elements`, os parâmetros
   ajustáveis (1.672/1.773), que são exatamente o que falta a uma query exploratória parametrizada.
   Mas o analytic é **prosa**: nenhum carrega query nem pseudocódigo.
2. **O MCP de ATT&CK do harness não enxerga essa cadeia.** `[FATO]` O `mitre-mcp` 0.4.0 (`.mcp.json` →
   `uvx mitre-mcp`) expõe 9 tools (`get_techniques`, `get_tactics`, `get_groups`, `get_software`,
   `get_techniques_by_tactic`, `get_techniques_used_by_group`, `get_mitigations`,
   `get_techniques_mitigated_by_mitigation`, `get_technique_by_id`, em `mitre_mcp/tools.py`). Nenhuma
   delas cobre detection strategy, analytic ou data component. A biblioteca embaixo já tem o que falta:
   `mitreattack-python` 6.4.1 implementa `get_detection_strategies_detecting_technique` e
   `get_analytics_by_detection_strategy` (`mitreattack/stix20/MitreAttackData.py:2055`, `:774`).
   Lacuna comprovada e barata de fechar.
3. **A deriva de versão do ATT&CK quebra o join por ID de técnica entre corpora.** `[FATO]` O v19/v20
   renomeou TA0005 para "Stealth", criou TA0112 "Defense Impairment" e revogou a família T1562 em favor
   de T1685–T1690 (149 relações `revoked-by` em técnicas, por exemplo T1562.001 → T1685). O SigmaHQ já
   migrou: 0 regras com `attack.t1562`, 196 com `attack.t1685`, 951 com `attack.stealth` e 0 com
   `attack.defense-evasion`. Elastic `rules/` ainda tem 198 arquivos com T1562 e 0 com T1685; Chronicle
   community tem 41 e 0; Splunk `detections/endpoint` mistura 92 e 114. Uma consulta "regras para T1685"
   sem tabela de redirecionamento perde quase todo o Elastic e o Chronicle.
4. **Os backends Sigma para os dois SIEMs da organização existem, mas são imaturos e não instalam junto
   com o sigma-cli atual.** `[FATO]` Pins no PyPI em 2026-11-27:

   | Pacote | Versão | Pin de pySigma |
   |---|---|---|
   | sigma-cli | 4.0.1 | `>=2.0.0,<3.0.0` |
   | pySigma-backend-secops | 1.0.0 (2025-11-28) | `>=1.0.0,<2.0.0` |
   | pySigma-backend-datadog | 0.3.1 (2025-04-16) | `>=0.11,<0.12` |

   Cada backend exige um ambiente isolado com outra geração de pySigma e sigma-cli: sigma-cli 3.1.0 para
   SecOps e 1.0.x para Datadog. O backend Datadog não mapeia campo nenhum: prefixa `@` ao nome Sigma
   (`sigma/pipelines/datadog/datadog.py`), só reescreve logsource de aws, gcp e azure, rejeita `|re` e
   rejeita agregação. O backend SecOps gera YARA-L de evento único, sem `match:` nem `outcome:`
   (`sigma/pipelines/secops/postprocessing.py`), mas traz um validador offline de campo UDM
   (`udm_field_schema.json` + `validators.py`), o ativo mais reutilizável dos dois.
5. **"Converte" ≠ "dispara" agora tem ferramenta local.** `[FATO]` O pySigma 2.1.0 (2026-11-09) trouxe
   `sigma.matching` (947 linhas em `sigma/matching/`). Ele avalia eventos JSON contra regras Sigma, com
   correlação, sem SIEM: o teste unitário de candidato pode rodar offline. O 2.0.3 trouxe *strict mode*
   opcional no mapeamento de campos. O 2.0.0 trouxe `SigmaPolicy`, com RE2 e sem template vars por padrão.
   Houve dois avisos de segurança de sandbox Jinja levando a RCE "from untrusted processing pipelines"
   (GHSA-9fcf-jhwh-gjgq, GHSA-2j5x-hjg8-c64g, corrigidos em 2.1.1/2.1.2) e três no sigma-cli 4.0.1. Pipeline
   e regra escritos por agente são entrada não confiável.
6. **Os dois SIEMs da organização têm validação e teste de regra por API, mas só online e com permissão
   de escrita.** `[FATO]` Chronicle: o `content_manager` de `chronicle/detection-rules` tem
   `rules verify` (`verifyRuleText`, sem criar regra) e `rules test` (roda a regra num intervalo sem
   persistir detecções), em `tools/content_manager/google_secops_api/rules/{verify_rule,stream_test_rule}.py`.
   `[DOC]` Datadog: `POST /api/v2/security_monitoring/rules/validation` e
   `POST /api/v2/security_monitoring/rules/test`, este com `ruleQueryPayloads[{payload, index, expectedResult}]`
   e resposta `results[]` booleana, ambos exigindo `security_monitoring_rules_write`. Não há parser
   YARA-L offline oficial.
7. **As bases técnicas já publicam agregados consultáveis: o padrão do `dorkctl` serve a todas.**
   `[FATO]` (sub-pesquisa) Todas as bases LOL\* servem um JSON agregado com HTTP 200: `loldrivers.io/api/drivers.json`
   (713, 36 MB), `lolbas-project.github.io/api/lolbas.json` (246), `gtfobins.org/api.json` (478),
   `hijacklibs.net/api/hijacklibs.json` (628), `lofl-project.github.io/api/loflcab.json` (394),
   `loobins.io/loobins.json` (82). `detection.fyi` serve `index.json` (9.719 entradas Hugo: SigmaHQ 4.196,
   Elastic 2.429, Sublime 1.419…), mas só com título e descrição, sem a lógica. Elastic, Splunk,
   Chronicle, Sigma e ATT&CK são YAML, TOML, YARA-L ou STIX em git. O precedente local
   (`.agents/skills/google-dorking/`) já faz o ciclo corpus → `build_catalog.py` → `catalog.jsonl` +
   `stats.json` → CLI com lint e plano gravado no caso, com SKILL.md de 34 linhas.
8. **O Summiting the Pyramid fornece a tabela de junção que falta entre ATT&CK e Sigma, mais um escore
   de robustez.** `[FATO]` (sub-pesquisa) `DCC/scoring_dictionary.xlsx` tem cerca de 1.919 linhas
   `Log Source, EventID, Data Component, Sigma Category/Service/Product, Field, Normalized Field Name, OCSF, Robustness Score, Precision Score`.
   É o único artefato encontrado que liga data component do ATT&CK, logsource Sigma e campo, com nível de
   robustez 1–5 por campo. Ressalva: os data components são do v19, e há um catálogo gerado por LLM
   (EXPERIMENTAL) no mesmo diretório.
9. **Nenhuma referência pública mostra o ciclo inteiro, e regra gerada por agente falha em formas
   previsíveis.** A evidência acumulada vem em sete camadas:
   - D07: três defeitos sobreviveram a 8 runs de CI verdes, porque nada executava a regra contra o fixture.
   - D08: placeholder `oaicite` do ChatGPT, cerca de 23 tags inválidas e 3 correlações que não resolvem.
   - E06: a métrica "sintática" do paper é um heurístico de 5 campos, e o juiz semântico é um LLM.
   - Defeitos estruturais nas próprias ferramentas de conversão: o backend Datadog emite `@CommandLine`
     sem mapping, e o backend SecOps gera o nome da regra YARA-L com `title.lower().replace(" ", "_")`,
     sem sanitizar hífen ou parênteses.
   - A deriva de taxonomia do item 3.
   - A promoção de status do SigmaHQ por idade (`experimental` → `test` após 300 dias sem mudança), com o
     workflow hoje comentado (`.github/workflows/sigma-rule-promoter.yml`).
   - A análise anterior de Splunk (D05): é o único corpus com gate de replay; os outros validam forma.

### 1.2 Padrões reutilizáveis (independentes de produto)

- **P1 · Compilar, não colar.** Corpus externo → script de build determinístico → artefato local
  versionado (JSONL, SQLite ou DuckDB) + `stats.json` com `source_commit`, `fetched_at` e contagens
  descartadas → CLI ou tool com consultas estreitas que devolvem poucas linhas com `url` citável. É o
  padrão `dorkctl` generalizado. `[INFERÊNCIA]`
- **P2 · Tabela de redirecionamento de técnicas.** Gerada das relações `revoked-by` do STIX e aplicada na
  ingestão de todo corpus: guarde o ID original e o canônico. O Elastic já faz isso
  (`detection_rules/etc/attack-technique-redirects.json`), mas o arquivo é de jan/2026 e não tem as
  revogações do v19/v20 (T1089 → T1562.001 lá; o v20 aponta T1089 → T1685). `[FATO]` + `[INFERÊNCIA]`
- **P3 · Grafo de cobertura técnica → analytic → data component → logsource → campo → regra.** Arestas
  vindas de fontes com dono (ATT&CK, `mitre_components` dos data sources Splunk, `scoring_dictionary`
  do STP, `tests/logsource.json` do Sigma, `udm_field_schema.json`), cada aresta com a fonte e a versão.
  `[INFERÊNCIA]`
- **P4 · Parâmetro tipado vem do `x_mitre_mutable_elements`.** O analytic diz quais knobs existem
  (`TimeWindow`, `ParentProcessName`, `ScriptBlockLengthThreshold`…). O hunt registra o valor usado e o
  candidato a detecção herda o knob como parâmetro explícito. `[INFERÊNCIA]`
- **P5 · Gate de validade em camadas, do barato ao caro, com zero tipado.** Na ordem: YAML com detector
  de chave duplicada (D07); `sigma check` / pySigma validators; strict field mapping contra o catálogo de
  campos do alvo; `sigma.matching` sobre fixtures positivos e negativos; `verify`/`validation` na API do
  SIEM; `test` com dados reais numa janela; FP rate em baseline. Cada etapa grava o resultado no
  candidato. `[INFERÊNCIA]`
- **P6 · Candidato a detecção como artefato do caso, não como regra.** Estado próprio
  (`hunt-query` → `candidate` → `tested` → `review` → `staged` → `production` → `retired`) e um
  "manifesto de candidato" com proveniência (caso, evidências E-xxxx, hipótese), fidelidade declarada,
  parâmetros, fixtures, resultado de cada gate e revisor humano. O harness só produz até `review`. A
  promoção acontece no repositório de detection-as-code da organização. `[REC. PRELIMINAR]`
- **P7 · Escore de robustez determinístico.** Nível STP da regra = mínimo entre os campos que restringem o
  seletor. Serve para ordenar candidatos e para recusar candidato de nível 1 (hash, IP) como "detecção
  comportamental". `[INFERÊNCIA]` sobre o método de `docs/levels/quicklevels.rst` do STP.

### 1.3 Lacunas comprovadas do harness atual

- `[FATO]` Não há caminho técnica → analytic → data source: o `mitre-mcp` não expõe os objetos v18+ (item 2).
- `[FATO]` Não há corpus de detecção local nem catálogo de campos de SIEM. O único catálogo compilado é o
  de dorks (`.agents/skills/google-dorking/data/catalog.jsonl`, 2,6 MB).
- `[FATO]` Não há artefato "candidato a detecção" no modelo de caso (`templates/case/` tem `case.md`,
  `evidence-log.md`, `iocs.csv` e `relatorio.md`) nem regra de engajamento sobre promoção.
- `[FATO]` `scripts/policy.json` não cobre nenhuma tool com poder de escrita em SIEM. Hoje isso é
  consistente, porque não há integração. Mas o teste Datadog exige `security_monitoring_rules_write`, e o
  `content_manager` Chronicle pede `chronicle.rules.verifyRuleText`/`create`/`update` (README do
  `content_manager`). Credencial de teste é credencial de escrita.

### 1.4 Oportunidades (todas com trade-off; nenhuma é decisão)

- `[OPORTUNIDADE]` **Skill `detection-knowledge`** com `data/` compilado (ATT&CK v20.1 detection layer +
  índices de Sigma, Elastic, Splunk e Chronicle + LOL\*) e um CLI `detctl` no molde do `dorkctl`
  (`analytics-for T…`, `rules-for T… --platform`, `fields --logsource`, `lol <binário>`, `robustness <regra>`).
  Ganho: resposta determinística, citável e barata em token. Custo: build e atualização periódica,
  licenças mistas (DRL 1.1, ELv2, Apache, GPL-3.0) e tamanho (o JSON do ATT&CK tem 55 MB, o do LOLDrivers 36 MB).
- `[OPORTUNIDADE]` **Trocar ou complementar o `mitre-mcp`** por uma tool local sobre `mitreattack-python`
  6.4.1 ou sobre o índice compilado. Trade-off: mais um componente versus um MCP de terceiro que não
  acompanhou o v18.
- `[OPORTUNIDADE]` **Validador offline de candidato**, com `pySigma` 2.1.x + `sigma.matching` + catálogo
  de campos, num ambiente isolado. Conversão SecOps e Datadog em ambientes separados, por causa dos pins
  (item 4). Trade-off: três ambientes Python para manter. Alternativa: rsigma (Rust, MCP próprio, delega
  ao sigma-cli o que não é nativo), ainda sem uso verificado.
- `[OPORTUNIDADE]` **Escrever YARA-L e Datadog direto, com Sigma como intermediário opcional.** O corpus
  Chronicle (410 regras community) e o OOTB do Datadog são exemplos melhores do que a saída dos backends
  Sigma. Trade-off: sem portabilidade, e validação só online.
- `[REC. PRELIMINAR]` Qualquer integração que chame `verify`/`test`/`validation` deve entrar em
  `scripts/policy.json` com aprovação explícita e conta de serviço restrita, e criar ou habilitar regra
  deve ficar fora do harness.

---

## 2. Entradas de catálogo

### T5-01 — MITRE ATT&CK STIX data (camada de detecção v18 → v20.1)
- Corpus (dados STIX 2.1) · https://github.com/mitre-attack/attack-stix-data · ok · licença ATT&CK
  Terms of Use (a API reporta NOASSERTION) · último push 2026-11-05 (release v20.1; v20.0 em 2026-10-13,
  v19.2 em 2026-08-05)
- Finalidade: fonte canônica de técnicas, grupos e software e, desde o v18 (out/2025), das detection
  strategies, analytics e data components.
- Maturidade: alta para o modelo de objetos, média para o conteúdo dos analytics (prosa, com alguns
  erros de dados).
- Funcionalidades verificadas (`enterprise-attack/enterprise-attack.json`, 55 MB):
  - IMPLEMENTED: 706 detection strategies, 1 por técnica (máximo de 1 técnica por strategy); 1.773
    analytics, nenhum compartilhado entre strategies; distribuição de 1 a 9 analytics por strategy
    (319 com 1, 147 com 3). `[FATO]` (`helpers/attack_q.py`, `helpers/attack_consist.py`)
  - IMPLEMENTED: `x_mitre_log_source_references`, 4.209 referências e 271 nomes distintos de log source
    (topo: `WinEventLog:Sysmon` 872, `macos:unifiedlog` 542, `auditd:SYSCALL` 482, `WinEventLog:Security` 340,
    `NSM:Flow` 247, `AWS:CloudTrail` 142, `m365:unified` 90). Só cerca de 1.341 dos `channel` têm forma
    estruturada (`EventCode=…`); o resto é frase livre ("Query to suspicious domain with high entropy…").
    `[FATO]`
  - IMPLEMENTED: `x_mitre_mutable_elements` em 1.672 analytics. `[FATO]`
  - PARTIAL (qualidade): 50 analytics sem log source; 3 referências que não constam do `x_mitre_log_sources`
    do data component, uma delas semanticamente errada (AN1331: `WinEventLog:Security` `EventCode=1` para
    *Process Creation*; o EventCode 1 de criação de processo é do Sysmon). `[FATO]`
  - IMPLEMENTED: taxonomia v20 com TA0005 = Stealth e TA0112 = Defense Impairment; 149 técnicas revogadas
    com `revoked-by` (T1562.\* → T1685–T1690). `[FATO]`
- Exemplo da cadeia: T1059.001 → DET0455 "Abuse of PowerShell for Arbitrary Execution" → AN1252 (Windows)
  → `WinEventLog:Sysmon EventCode=1` (DC0032), `WinEventLog:PowerShell EventCode=4103-4106` (DC0064),
  `EventCode=400,403` (DC0034), `Sysmon EventCode=7` (DC0016); mutáveis `CommandLinePattern`,
  `ParentProcessName`, `TimeWindow`, `LoadedModuleList`, `ScriptBlockLengthThreshold`. `[FATO]`
- Arquivos relevantes: `index.json` (coleções e versões), `enterprise-attack/enterprise-attack-<versão>.json`.
- Padrões identificados: versão por arquivo; revogação explícita; parâmetros de tuning declarados no dado.
- Pontos fortes: cobertura total de técnicas; vínculo analytic → data component validado por schema (ADM).
- Limitações: nomes de log source seguem convenção estilo Splunk (`WinEventLog:Sysmon`), não a taxonomia
  Sigma nem UDM/Datadog; nenhuma query; channel muitas vezes livre.
- Aplicabilidade: base da cadeia determinística da §3.2. Deve ser compilada (P1) com tabela de redirect (P2).
- Cobertura desta análise: lido a fundo o bundle Enterprise; Mobile e ICS não analisados.

### T5-02 — ATT&CK Data Model (ADM), mitreattack-python e o `mitre-mcp` do harness
- Biblioteca (TypeScript/Zod) · https://github.com/mitre-attack/attack-data-model · ok · Apache-2.0 ·
  release v4.12.0 em 2026-11-11 · spec `ATTACK_SPEC_VERSION` = 3.3.0
- Finalidade: schema normativo dos objetos ATT&CK.
- Funcionalidades verificadas:
  - IMPLEMENTED: `src/schemas/sdo/analytic.schema.ts` com `xMitreLogSourceReferenceSchema`
    (data_component_ref + name + channel, tupla única), `xMitreMutableElementSchema` (`field`, `description`)
    e `x_mitre_platforms` com no máximo 1 plataforma. `[FATO]`
  - DEPRECAÇÃO: `src/schemas/sdo/technique.schema.ts:353` mantém `x_mitre_data_sources` opcional com
    `// TODO remove in attack spec 4.0.0`. `[FATO]`
  - `mitreattack-python` 6.4.1 (PyPI, 2026-11-18): `get_analytics`,
    `get_analytics_by_detection_strategy` e `get_detection_strategies_detecting_technique`. IMPLEMENTED.
    `[FATO]`
  - `mitre-mcp` 0.4.0 (PyPI, 2026-09-19), o MCP `mitreattack` do harness: 9 tools, nenhuma para
    detection layer. A camada de detecção é AUSENTE no MCP. `[FATO]` (`mitre_mcp/tools.py`)
- Aplicabilidade: o `mitreattack-python` basta para compilar. O ADM serve de referência de schema para
  validar o índice.
- Cobertura: schemas e superfície de tools lidos; não executado.

### T5-03 — SigmaHQ/sigma (delta de D01)
- Corpus · https://github.com/SigmaHQ/sigma · ok · DRL 1.1 · push 2026-11-25 (HEAD `876eb7b`)
- Delta desde D01 `[FATO]`:
  - Contagens: `rules/` 3.164 (era 3.154), `rules-emerging-threats/` 474, `rules-threat-hunting/` 141,
    `rules-placeholder/` 25, `deprecated/` 173, `regression_data/` 475 `info.yml` (eram 471). Continua
    sem nenhuma regra `correlation:`.
  - Taxonomia ATT&CK v20 aplicada: 951 regras com `attack.stealth`, 196 com `attack.t1685`, zero com
    `attack.defense-evasion` ou `attack.t1562`.
  - `tests/logsource.json` (versão 20251205) é um catálogo "Field name by logsource" com 32 produtos. Por
    exemplo, `windows.category.process_creation` = `CommandLine, Image, ParentImage, OriginalFileName, Hashes…`.
    D01 não o tinha destacado; é o catálogo de campos que permite validar um candidato sem SIEM.
  - `.github/workflows/sigma-rule-promoter.yml` está inteiramente comentado. O mecanismo, em
    `tests/promote_rules_status.py`, promove `experimental` → `test` em regras sem mudança há 300 dias,
    via PR com revisores. Status por idade, não por evidência.
- Aplicabilidade: corpus de referência e de few-shot. Hunts candidatos podem citar a regra SigmaHQ
  equivalente pelo `id`.
- Cobertura: contagens e workflows; o resto em D01.

### T5-04 — pySigma 2.x e sigma-cli 4.x (delta de D02/D03)
- Biblioteca e CLI · https://github.com/SigmaHQ/pySigma , https://github.com/SigmaHQ/sigma-cli · ok ·
  LGPL-2.1 · pySigma 2.1.2 (2026-11-24); sigma-cli 4.0.1 (2026-11-11)
- Delta `[FATO]`, das release notes e de `sigma/matching/`:
  - **Resolvida** a incompatibilidade de D03: sigma-cli 4.x exige `pysigma>=2.0.0,<3.0.0`.
  - **`sigma.matching`** (2.1.0): `SigmaMatcher(collection, pipeline, policy)` despacha eventos por
    logsource e suporta correlação (`correlation_matcher.py`, 380 linhas). O compilador gera uma função
    Python e a executa com `exec` e `__builtins__` restrito a `str` (`sigma/matching/compiler.py:79-83`).
    O guia (`docs/guides/matching.rst`) diz que o módulo **não** foi feito para produção e aponta o rsigma.
    IMPLEMENTED.
  - **Strict mode** opcional no mapeamento de campos (2.0.3, PR #590). Fecha parcialmente a lacuna de D02
    (o `StrictFieldMappingFailure` era opt-in). IMPLEMENTED, não testado aqui.
  - **`SigmaPolicy`** (2.0.0): RE2 por padrão, template vars e fontes externas desligadas. O sigma-cli
    4.0.0 tem perfis "Safe" (padrão) e "Trusted". IMPLEMENTED.
  - Segurança: GHSA-9fcf-jhwh-gjgq e GHSA-2j5x-hjg8-c64g (escape do sandbox Jinja levando a RCE a partir
    de pipeline não confiável); no sigma-cli 4.0.1, injeção de escape de terminal, path traversal em
    `--output-dir` e allow-list de vars não aplicada.
  - `pySigma-validators-sigmahq` 0.30.0 (2026-11-07) já pina pySigma 2.x.
  - Backends: `pySigma-backend-splunk` 3.0.1 está em pySigma 2.x; `pySigma-backend-elasticsearch` 2.1.1
    ainda pina `<2.0.0`.
- Aplicabilidade: o validador e o matcher offline são o núcleo do gate de candidato (§3.4). Os avisos de
  segurança pedem sempre a política Safe para regra ou pipeline vindos de agente.
- Cobertura: releases e módulo `matching` lidos; validadores novos não inventariados.

### T5-05 — pySigma-backend-secops (Google SecOps/Chronicle)
- Biblioteca (backend pySigma) · https://github.com/AttackIQ/pySigma-backend-secops · ok · LGPL-3.0 ·
  último commit 2025-11-28 (v1.0.0) · 8 stars · `state: devel` no plugin directory
- Finalidade: converter Sigma para busca UDM e para regra YARA-L 2.0.
- Maturidade: baixa a média. O README diz "This backend is currently in development and not yet complete",
  o badge é "pre-release", e há 1 ano sem commit.
- Funcionalidades verificadas:
  - IMPLEMENTED: formatos `default` (UDM search) e `yara_l` (`sigma/backends/secops/secops.py:59-70`).
    `[FATO]`
  - IMPLEMENTED: `metadata.event_type` inferido de categoria, produto e serviço e, como fallback, de
    `EventID`; mapeamento de campos por event type (`sigma/pipelines/secops/mappings.py`, 144 linhas; por
    exemplo `ProcessGuid` → `target.process.product_specific_process_id`). `[FATO]`
  - IMPLEMENTED: validador offline de campo e valor UDM (`sigma/pipelines/secops/validators.py`:
    `is_valid_udm_field`, `is_valid_udm_field_value`) sobre `udm_field_schema.json` (Nouns, Enums,
    Subtypes, TopLevelFields, GroupedFields), gerado da documentação por `utils/get_field_schema_from_docs.py`.
    `[FATO]`
  - PARTIAL: o YARA-L gerado é template de evento único `$event1`, com `conditions: $event1`, sem
    `match:`, `outcome:` ou correlação. O nome da regra vem de `rule.title.lower().replace(" ", "_")` e
    os campos de `meta` vêm sem escapar aspas (`postprocessing.py`). Títulos SigmaHQ com hífen ou
    parênteses geram nome de regra suspeito de inválido. `[FATO]` código; `[HIPÓTESE]` invalidade a
    testar com `verifyRuleText`.
  - Regex por padrão: `contains` vira `/.*valor.*/ nocase`. `[DOC]` (exemplo do README)
  - Pin `pysigma>=1.0.0,<2.0.0`, incompatível com sigma-cli 4.x. `[FATO]`
  - Testes: 79 funções em `tests/` (28 backend, 30 de validação UDM). `[FATO]`
- Padrões: catálogo de campos do alvo como JSON versionado e validação de campo antes de enviar.
- Pontos fortes: o único caminho Sigma → YARA-L disponível; validação UDM offline.
- Limitações: sem correlação, sem `match`, regex onde o UDM tem operadores mais baratos, parado há um ano.
- Aplicabilidade: usar a saída UDM search como **query exploratória** e o `udm_field_schema.json` como
  validador de qualquer YARA-L. Não usar a saída `yara_l` como regra operacional.
- Cobertura: lido a fundo (backend, pipelines, postprocessing, validators); não executado.

### T5-06 — pySigma-backend-datadog
- Biblioteca · https://github.com/SigmaHQ/pySigma-backend-datadog (oficial; fork de
  `DataDog/pysigma-backend-datadog`, que tem banner "This repository is deprecated") · ok · LGPL-3.0 ·
  último commit 2026-09-05 (metadados do PyPI); release 0.3.1 de 2025-04-16 · 7 stars
- Funcionalidades verificadas:
  - IMPLEMENTED: saídas `default` (Datadog log query) e `siem_rule` (JSON `type: log_detection`,
    `detectionMethod: threshold`, `keepAlive: 3600`; `sigma/backends/datadog/datadog.py:171-229`). `[FATO]`
  - AUSENTE: mapeamento de campos. `DatadogFieldMappingTransformation({})` prefixa `@` a todo campo
    (`sigma/pipelines/datadog/datadog.py`). O README avisa que o usuário deve reescrever cada campo.
    `[FATO]`
  - PARTIAL: o logsource só é reescrito para aws (cloudtrail), gcp e azure. `[FATO]` O blog da Datadog
    diz que só essas três famílias de regras do Sigma são suportadas. `[EXTERNO]`
  - Recusa `|re` e qualquer agregação (`RuleFailureTransformation`). `[FATO]`
  - Pin `pysigma>=0.11,<0.12`; 19 funções de teste. `[FATO]`
- Aplicabilidade: quase nula para endpoint. Útil só como gerador do envelope JSON de regra; a lógica e os
  campos precisam vir de um mapeamento próprio da organização.
- Cobertura: lido a fundo; não executado.

### T5-07 — chronicle/detection-rules (YARA-L community + `content_manager`)
- Corpus + ferramenta de detection-as-code · https://github.com/chronicle/detection-rules · ok ·
  Apache-2.0 · último commit 2026-11-19 (exportação Copybara, "No public description") · 530 stars
- Finalidade: regras YARA-L de exemplo e CLI de CI/CD para o SecOps.
- Maturidade: corpus média (é "jumping off point", segundo `STYLE_GUIDE.md`); ferramenta alta para gestão
  (testada com mocks).
- Funcionalidades verificadas `[FATO]`:
  - 410 `.yaral` em `rules/community/` (microsoft 156, sap 62, aws 55, threat_intel 31, github 26,
    workspace 24, gcp 24, okta 19…) e 538 em `rules/_deprecated/`.
  - O `meta` é texto livre `chave = "valor"`, sem schema: `severity` 409/410, `rule_id` 346, `data_source`
    342, `type` 338, `platform` 257, `tactic` 180, `technique` só 179/410 (44%).
  - `outcome:` em 410/410 e `match:` em 342/410. Ou seja, o corpus usa agregação e janela, que o backend
    Sigma não gera.
  - `rules/community/reference_lists/` existe e 45 regras referenciam `%lista`.
  - Não há CI público em `.github/` (só templates de issue e PR) nem fixtures de teste para regras.
  - `tools/content_manager/` (Python ≥ 3.10) faz: `rules get|verify|verify-all|update|test`, data tables,
    reference lists, rule exclusions (`findingsRefinements`) e saved searches. O estado vive em
    `rule_config.yaml` (`enabled`, `alerting`, `archived`, `run_frequency: LIVE`, `type: SINGLE_EVENT`,
    `revision_id`). Workflows prontos em `content_manager/etc/github_actions_workflow_files/`
    ("Pull Latest Content", "Run Tests", "Update Remote Content"). A autenticação recomendada é ADC ou
    Workload Identity Federation.
  - `rules test` roda a regra sobre um intervalo "without persisting results" (README do content_manager).
- Padrões: estado da regra separado do texto da regra; `verify` como gate sem efeito colateral; pull do
  remoto para detectar deriva.
- Limitações: ATT&CK nos metadados é parcial e preso ao v18 (41 com T1562, 0 com T1685); não há teste
  com dado sintético; `verify` e `test` exigem tenant e credencial.
- Aplicabilidade: o melhor exemplo de YARA-L idiomático para few-shot e o modelo de DaC para o SecOps
  da organização. As permissões de `verify` e `test` precisam entrar na política.
- Cobertura: árvore, README e estrutura do content_manager lidos; código das chamadas lido por nome de arquivo.

### T5-08 — Datadog Cloud SIEM: regras OOTB, API de validação e teste, Terraform
- Documentação de produto + API · https://docs.datadoghq.com/security/default_rules/ · ok · proprietário
- Funcionalidades:
  - DOCUMENTED ONLY: página "OOTB Rules" com mais de 1.000 regras (Cloud SIEM log detection e signal
    correlation, AAP, CSM…), importadas automaticamente na conta. Não há repositório público de regras
    nem export documentado na página. `[DOC]`
  - DOCUMENTED ONLY: `POST /api/v2/security_monitoring/rules/validation` (valida sem criar) e
    `POST /api/v2/security_monitoring/rules/test` com `rule` + `ruleQueryPayloads[{payload, index, expectedResult}]`,
    respondendo `results[]` booleano na mesma ordem; existe também `/rules/{rule_id}/test`. Exigem
    `security_monitoring_rules_write`. `[DOC]`
    (https://docs.datadoghq.com/api/latest/security-monitoring/test-a-rule.md)
  - Terraform `DataDog/datadog` 4.32.0 (2026-11-25) no registry. `[FATO]` versão; o recurso
    `datadog_security_monitoring_rule` não foi lido aqui. `[DOC]`
- Aplicabilidade: o `rules/test` com payloads é o unit test nativo que o Chronicle não tem (lá o teste é
  retroativo sobre dados reais). Os dois se complementam no gate (§3.3).
- Cobertura: só documentação; nenhum endpoint chamado.

### T5-09 — elastic/detection-rules: `rules/` e CLI (delta de D04, que cobriu só `hunting/`)
- Corpus + DaC · https://github.com/elastic/detection-rules · ok · ELv2 · push 2026-11-27
- Funcionalidades verificadas `[FATO]`:
  - `rules/` tem 2.387 TOML e `rules_building_block/` 131. `maturity`: 2.385 "production" e 133
    "deprecated". O estado "development" não aparece no `main`.
  - Tipos: eql 1.041, query 545, esql 390, new_terms 261, machine_learning 109, threshold 32,
    threat_match 9.
  - CLI `detection_rules/main.py`: `create-rule`, `validate-rule`, `validate-all`, `rule-search` (busca
    KQL ou EQL **sobre os metadados das regras**, `:738`), `test`, `view-rule`, `export-rules-from-repo`,
    `import-rules-to-repo`. `devtools.py` tem `build-release`, `check-version-lock`,
    `update-lock-versions`, `kibana-diff`, `unstage-incompatible-rules`.
  - Validação offline de campo: `rule_validators.py` (KQLValidator `:219`, EQLValidator `:424`,
    ESQLValidator `:961`) rejeita "Unknown field" contra ECS + schemas de integração empacotados em
    `detection_rules/etc/` (`ecs_schemas`, `integration-schemas.json.gz`, `beats_schemas`,
    `endpoint_schemas`). `remote_validation.py` valida contra stack real.
  - `etc/` traz `attack-v20.1.0.json.gz` e `attack-v18.1.0.json.gz`, `attack-crosswalk.json` e
    `attack-technique-redirects.json` (jan/2026, sem revogações v19+). Mesmo assim, 198 regras usam
    T1562 e nenhuma usa T1685.
  - `version.lock.json` + `check-version-lock` controlam a versão de cada regra entre releases.
  - `docs-dev/custom-rules-management.md` (224 linhas) e `detections-as-code.md`: DaC para regras próprias.
- Padrões: validação de campo contra schema versionado do alvo (o equivalente Elastic do
  `udm_field_schema.json`); version lock; busca estruturada sobre metadados.
- Aplicabilidade: corpus de referência por técnica (115 regras com T1059.001). Não roda nos SIEMs da
  organização: ES|QL e EQL não convertem para YARA-L.
- Cobertura: contagens e CLI; o código de teste não foi lido.

### T5-10 — splunk/security_content + contentctl (delta de D05)
- Corpus + DaC · https://github.com/splunk/security_content (branch `develop`) · ok · Apache-2.0 ·
  push 2026-11-27 · contentctl 5.6.3 (2026-11-04)
- Delta `[FATO]`:
  - `detections/` 2.229 (eram 2.186), `stories/` 376, `data_sources/` 328 (eram 319), `macros/` 268,
    `baselines/` 41, `removed/` 397.
  - Em `detections/endpoint/`, 1.515 de 1.541 têm `tests:` com `attack_data` (URL do dataset + source +
    sourcetype, `test_type: unit`).
  - `data_sources/*.yml` tem `mitre_components` em 248/328. São 93 nomes distintos; 82 casam com data
    components ativos do v20.1 e 11 não (por exemplo "Configuration Modification", "Pod Metadata",
    "Cluster Metadata"). 844 de 884 referências são válidas (`helpers/splunk_mc.py`). `field_mappings`
    aparece em só 16. Cada data source traz `source`, `sourcetype`, `separator`, `separator_value` e
    `fields[]`. Por exemplo, `sysmon_eventid_1.yml` liga Process Creation a
    `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`, EventID 1.
- Achado novo: o `name`/`channel` dos log sources ATT&CK (`WinEventLog:Sysmon` + `EventCode=1`) e o
  `source`/`separator_value` dos data sources Splunk seguem a mesma família de convenção. Junto com
  `mitre_components`, isso dá um join quase direto ATT&CK DC → data source → campos. `[INFERÊNCIA]`
- Aplicabilidade: `data_sources/` é o melhor catálogo público de fonte → campos ligado a ATT&CK. As
  detecções SPL não traduzem para YARA-L (D05).
- Cobertura: árvore e contagens; contentctl não relido (D05).

### T5-11 — Azure Sentinel Hunting Queries (delta de D06)
- Corpus · https://github.com/Azure/Azure-Sentinel · ok · MIT · push 2026-11-27
- Delta: nenhuma reanálise; o repositório segue ativo. KQL não roda nos SIEMs da organização.
- Cobertura: só metadados. Pendente: contar o efeito da renomeação de táticas.

### T5-12 — detection.fyi
- Agregador web (site estático Hugo 0.109.0, servido pelo GitHub Pages: header `server: GitHub.com`) ·
  https://detection.fyi/ · ok · licença do site não declarada (cada regra mantém a licença de origem) ·
  `sitemap-all.xml` com `lastmod` 2026-11-27
- Funcionalidades verificadas `[FATO]`:
  - `index.json` (índice de busca Hugo) com 9.719 entradas `{body, link, section, tags, title}`: SigmaHQ
    4.196, Elastic 2.429, Sublime 1.419, mbabinski 247, joesecurity 112, loginsoft-research 68, tsale 55.
    O `body` é a descrição (mediana de cerca de 1.100 caracteres) e `tags` vem nulo. A lógica só aparece
    na página HTML de cada regra, com link "View on GitHub".
  - A home tem 12 MB de HTML. O repositório-fonte e o operador não foram identificados: a busca
    `gh search repos` não achou nada. UNVERIFIED.
- Aplicabilidade: descoberta humana e busca textual cruzando corpora. Para o harness, a fonte deve ser
  sempre o repositório de origem (licença, `id`, commit). O `index.json` serve no máximo para medir
  cobertura de outras fontes (Sublime, joesecurity). Sem dono identificado, não é fonte de verdade.
- Cobertura: home, índice e uma página de regra.

### T5-13 — OTRF ThreatHunter-Playbook e Security-Datasets (delta de A01/A02/E01)
- Metodologia/skills e dataset · ok · MIT
- Delta `[FATO]`:
  - Playbook: último commit 2025-12-30 (correções de texto, PRs #70/#72); nada desde 2026-10-13.
  - Security-Datasets: último commit de conteúdo 2023-09-20, push 2024-03-20; continua em modo de
    manutenção, como E01 já registrava.
- Aplicabilidade: os datasets Windows (JSON de eventos em zip) seguem úteis como fixtures positivos para
  `sigma.matching`, mas envelhecem (Sysmon antigo) e não têm UDM nem formato Datadog. É preciso
  normalizar antes de testar YARA-L (§3.4).
- Cobertura: commits.

### T5-14 — redcanaryco/atomic-red-team (delta de E03)
- Emulação · ok · MIT · push 2026-11-23
- Delta `[FATO]`: 353 arquivos `atomics/T*/T*.yaml` (eram 346). "Update to ATT&CK v19.1 (#3391)" em
  2026-08-13; já existem `atomics/T1685*`, `T1686*` e `T1690`; os layers do Navigator declaram v19
  (commit 2026-11-06).
- Aplicabilidade: gerador de fixture positivo, mas exige execução em sandbox aprovado, o que esbarra na
  regra de coleta passiva do `AGENTS.md`. Fica fora do harness, com o dado gerado importado como fixture.
- Cobertura: árvore e commits.

### T5-15 — LOLDrivers (sub-pesquisa)
- Corpus · https://github.com/magicsword-io/LOLDrivers · ok · Apache-2.0 · último commit 2026-10-27
- Funcionalidades `[FATO]`:
  - 713 `yaml/<UUID>.yaml` com JSON Schema draft-07 (`bin/spec/drivers.spec.json`).
  - `KnownVulnerableSamples` (2.430, com MD5/SHA1/SHA256/Authentihash/assinatura) e `Detection[{type,value}]`
    com links para `detections/` (Sigma por driver: 1.362, além de YARA, Sysmon, WDAC e ClamAV).
  - `MitreID` em 713/713, mas só 9 IDs (T1068 em 655).
  - `api/drivers.json` (36 MB, com campos que não estão no YAML) e `llms.txt`.
  - CI: `validate.yml`, `indicator-safety.yml`.
  - Qualidade: 35 entradas com `Detection` vazio; chave `CVE`/`CVEs` inconsistente; 84 amostras sem hash.
  - Cuidado: `drivers/` tem 2.252 ponteiros LFS para binários reais.
- Aplicabilidade: lookup de hash e Authentihash no enriquecimento de IOC (cti-investigation) e regra
  Sigma por driver. Nunca rodar `git lfs pull`.

### T5-16 — LOLBAS (sub-pesquisa)
- Corpus · https://github.com/LOLBAS-Project/LOLBAS · ok · GPL-3.0 · último commit 2026-11-17
- `[FATO]`:
  - 249 YAML; validador pydantic em `.github/workflows/validation.py`.
  - `Commands[{Command, Usecase, Category, Privileges, MitreID…}]` (495/495 com MitreID, 63 IDs).
  - `Detection[]` com Sigma (296; 293 apontando para SigmaHQ), Elastic 87, Splunk 48, BlockRule 24, IOC 296.
  - `api/lolbas.json` tem 246 registros e omite as 3 HonorableMentions.
- Aplicabilidade: binário → técnica → regras SigmaHQ existentes (join por URL → `id`).

### T5-17 — GTFOBins (sub-pesquisa)
- Corpus · https://github.com/GTFOBins/GTFOBins.github.io · ok · GPL-3.0 · último commit 2026-05-27
  (domínio canônico agora `gtfobins.org`)
- `[FATO]`:
  - 478 arquivos de front matter em `_gtfobins/`; linter `linter/schema.py`.
  - `functions.<fn>[{code, contexts…}]` (822 exemplos).
  - ATT&CK só por função, em `_data/functions.yml`; nenhuma detecção.
  - `api.json` e `mitre.json` (layer Navigator v18).
- Aplicabilidade: Linux e escalonamento; precisa de regra própria, porque a base não traz detecção.

### T5-18 — HijackLibs (sub-pesquisa)
- Corpus · https://github.com/wietze/HijackLibs · ok · GPL-3.0 · último commit 2026-11-17
- `[FATO]`:
  - 628 DLLs; `VulnerableExecutables` 2.407 (Sideloading 1.911); só 230 com SHA256; sem ATT&CK no YAML.
  - Três feeds Sigma gerados (`hijacklibs.net/api/sigma_feed_{image,file,signature}.yml`, tag
    `attack.T1574.001`).
  - `Name` não é chave única (`sqlite.dll` aparece duas vezes).
- Aplicabilidade: feed Sigma pronto de DLL sideloading, que exige `image_load` (Sysmon EID 7) na
  telemetria. Vale checar se a organização tem essa fonte (gate de telemetria).

### T5-19 — LOFLCAB (sub-pesquisa)
- Corpus · https://github.com/LOFL-Project/LOFLCAB · ok · GPL-3.0 · último commit 2026-03-28 (parado)
- `[FATO]`:
  - 394 entradas (cmdlets, binários, MMC, WMI); só template, sem validador.
  - `MitreAttack` em 252/470 comandos; `Detections` vazio em 336; `Toolsets: TODO` em 161.
- Aplicabilidade: baixa, pela qualidade. Fica como lista de nomes para hunt exploratório.

### T5-20 — LOOBins e LOLRMM (sub-pesquisa)
- LOOBins · https://github.com/infosecB/LOOBins · ok · GPL-3.0 · último commit 2026-11-23 (v2.0.25).
  `[FATO]`:
  - 82 binários macOS; pydantic em `src/pyloobins/models.py`.
  - Táticas já em nomes v20 (Stealth, Defense Impairment); `techniques` em 238/279 casos de uso.
  - `loobins.json` (82); `src/loobins_stix.json` desatualizado (2024-11).
- LOLRMM · https://github.com/magicsword-io/LOLRMM · ok · Apache-2.0 · último commit 2026-11-03.
  `[FATO]`:
  - 358 YAML; 550 links Sigma; ATT&CK quase ausente, com um ID inválido ("T7668").
  - `lolrmm.io/api/rmm_tools.json`.
- Aplicabilidade: RMM é relevante para fraude bancária (acesso remoto à máquina da vítima)
  `[INFERÊNCIA]`; o LOLRMM é fonte de nomes, domínios e hashes de ferramentas RMM.

### T5-21 — MITRE CAR (sub-pesquisa)
- Corpus · https://github.com/mitre-attack/car · ok · Apache-2.0 · último commit de conteúdo
  2024-02-29; `submission_date` mais recente 2022-03-14
- `[FATO]`:
  - 102 `analytics/CAR-*.yaml` com schema Yamale (`scripts/analytic_schema.yaml`); cerca de 271
    implementações (pseudocode 91, Splunk 66, LogPoint 51, EQL 12, Sigma 9) cobrindo 55 técnicas.
  - `data_model/` (13 objetos) e `sensors/` (Sysmon 10.4–13, auditd, osquery).
  - Nenhuma declaração oficial de que o v18 substitui o CAR (UNVERIFIED).
- Maturidade: congelado de fato.
- Aplicabilidade: semente histórica de pseudocódigo e do mapa objeto/ação/campo → evento; carregar uma
  vez, sem atualização.

### T5-22 — CTID Summiting the Pyramid (sub-pesquisa)
- Metodologia + dados · https://github.com/center-for-threat-informed-defense/summiting-the-pyramid ·
  ok · Apache-2.0 · push 2026-09-29 (ativo)
- `[FATO]`:
  - Níveis de robustez de analytic 1–5 × colunas de evento A/U/K (e H/P para rede), em
    `docs/levels/quicklevels.rst`.
  - `docs/analytics/ScoredAnalytics_05062025.csv`: 92 regras pontuadas, 82 delas SigmaHQ por commit.
  - `DCC/scoring_dictionary.xlsx` (cerca de 1.919 linhas de log source × EventID × data component ×
    logsource Sigma × campo × OCSF × robustez × precisão) e `DCC/mappings.xlsx`.
  - `DCC/implementation_catalog_with_attack_components.xlsx` é gerado por LLM (EXPERIMENTAL, segundo
    `DCC/implementation_pipeline/README.md`).
  - Data components do v19.
- Aplicabilidade: a tabela de junção e o escore de robustez da §3.2. Converter o xlsx em CSV no build e
  remapear para o v20.1.

### T5-23 — CTID Attack Flow (sub-pesquisa)
- Schema + corpus + ferramentas · https://github.com/center-for-threat-informed-defense/attack-flow · ok ·
  Apache-2.0 · v4.1.0 em 2026-10-14
- `[FATO]`:
  - Extensão STIX 2.1 (`stix/attack-flow-schema-2.0.0.json`); 41 `corpus/*.afb`; CLI `af validate`.
  - v4.0 trouxe geração por IA a partir de PDF, URL ou texto via LiteLLM
    (`src/attack_flow_api/providers/litellm_adapter.py`). EXPERIMENTAL.
- Aplicabilidade: relatório de ator → sequência de técnicas. O passo é probabilístico; o resultado deve
  ficar rotulado "Não verificado" até revisão. Fica fora do caminho determinístico.

### T5-24 — CTID M3TID, Sensor Mappings, Mappings Explorer, TIE (sub-pesquisa)
- M3TID: **arquivado** (2025-06-25); metodologia e planilha; DOCUMENTED ONLY. `[FATO]`
- Sensor Mappings to ATT&CK: último push 2025-06-21; CSVs por sensor (Auditd, CloudTrail, OSQuery,
  Sysmon, WinEvtx, Zeek) com `EVENT ID → ATT&CK DATA SOURCE/COMPONENT`. Usa Data Sources deprecados;
  precisa de remapeamento. `[FATO]`
- Mappings Explorer: ativo (2026-11-18); controles nativos de nuvem e NIST → técnicas; não traz queries.
  `[FATO]`
- Technique Inference Engine: ativo ("Update to ATT&CK v20.1", 2026-11-10); técnica → técnicas
  prováveis (ML). Serve para expandir o escopo de um hunt, não para decidir. `[FATO]`

### T5-25 — SANS "Hunt Evil" (sub-pesquisa)
- Pôster PDF · https://www.sans.org/posters/hunt-evil · ok · termos da SANS, sem licença aberta ·
  PDF de 1,83 MB, 2024-06-10 `[EXTERNO]`
- Aplicabilidade: DOCUMENTED ONLY. Não redistribuir. No máximo notas próprias de "Know Normal"
  (processo-pai esperado) como baseline de hunt, com link.

### T5-26 — rsigma (descoberta; não estava na lista)
- Toolkit Sigma em Rust + MCP + LSP · https://github.com/timescale/rsigma · ok · MIT · criado
  2026-02-10, v0.28.0 em 2026-11-24 · 200 stars
- Funcionalidades (presença no código verificada; nada executado):
  - Crates `rsigma-parser`, `-eval`, `-convert` (backends nativos postgres, lynxdb, fibratus e
    `sigma_cli.rs` delegando ao sigma-cli), `-lsp`, `-mcp`, `-runtime`. `[FATO]`
  - Tools MCP inferidas pelos nomes de função em `crates/rsigma-mcp/src/tools/`: `lint_rules`,
    `validate_rules`, `evaluate_events`, `convert_rules`, `get_rule_quality`, `tune_rules`, `fix_rules`,
    `list_fields`, `reverse_convert`, `author_ads`, `list_backends`. `[FATO]` existência;
    comportamento UNVERIFIED.
  - Testes de confinamento de caminho e symlink (`tools/confinement_tests.rs`); testes que rejeitam
    enricher de comando e HTTP. `[FATO]`
  - Linter com "90 checks derived from the Sigma v2.1.0 specification"; avaliação de EVTX, JSON, CEF e
    OTLP. `[DOC]` (README)
  - Skill própria em `skills/rsigma/SKILL.md` (99 linhas). `[FATO]`
- Maturidade: EXPERIMENTAL (9 meses, cadência alta, um único dono corporativo).
- Aplicabilidade: candidato a "validador e avaliador como MCP" sem três ambientes Python. Não tem
  backend SecOps ou Datadog nativo (delega ao sigma-cli e herda o conflito de pins).
- Cobertura: árvore, README e nomes de tools; o código das tools não foi lido.

### T5-27 — Precedente local: skill `google-dorking` e `dorkctl`
- Skill do harness · `.agents/skills/google-dorking/`
- `[FATO]`:
  - `SKILL.md` (34 linhas) com progressive disclosure para `references/{operators,handling,corpus}.md`.
  - `scripts/build_catalog.py` (211 linhas) compila `knowledge/dorks-corpus/` em `data/catalog.jsonl`
    (2,6 MB, registros `{broken, cat, q, score, sources, tags}`), `data/stats.json` (contagens por
    categoria, `dropped.duplicate` 12.248, `noise` 191, `broken` 779) e `data/packs.json`.
  - `scripts/dorkctl.py` (656 linhas): `lint`, `search`, `plan --case` (grava em `cases/<id>/`), `run`,
    `ingest`, `triage`.
  - `scripts/test_dorkctl.py` (331 linhas).
- Padrões: corpus bruto separado de catálogo compilado; descarte contado; consulta por CLI com
  âncora obrigatória; saída gravada no caso; teste do motor.
- Aplicabilidade: é o molde direto do P1. O que falta para detecção: versão da fonte (`source_commit`)
  no catálogo e chaves de junção entre catálogos.

---

## 3. Análise aprofundada

### 3.1 Q1 — Formato, licença, atualização, qualidade e transformação em capacidade

**Quadro das bases** (`[FATO]` nas colunas de formato, licença e atividade; a coluna "qualidade" é
`[INFERÊNCIA]` resumida das entradas):

| Base | Formato no disco | Agregado pronto | Licença | Última atividade | Qualidade para máquina |
|---|---|---|---|---|---|
| ATT&CK v20.1 | STIX 2.1 JSON (55 MB) | o próprio bundle | ToU MITRE | 2026-11-05 | alta (schema ADM); analytic em prosa |
| SigmaHQ | YAML | releases `generic`/`et` | DRL 1.1 | 2026-11-25 | alta (CI + validators + 475 regressões) |
| Elastic rules/hunting | TOML | `index.yml` (hunting) | ELv2 | 2026-11-27 | alta (validação de campo offline) |
| Splunk | YAML | — | Apache-2.0 | 2026-11-27 | alta (replay em 98% do endpoint) |
| Chronicle community | YARA-L `.yaral` | — | Apache-2.0 | 2026-11-19 | média (meta livre, sem teste público) |
| Datadog OOTB | só UI/doc | — | proprietária | contínuo | não extraível offline |
| Sentinel hunting | YAML/KQL | — | MIT | 2026-11-27 | ver D06 |
| detection.fyi | HTML + `index.json` | `index.json` (só descrição) | não declarada | 2026-11-27 | baixa como fonte (sem dono identificado) |
| LOLDrivers | YAML + JSON Schema | `api/drivers.json` | Apache-2.0 | 2026-10-27 | média-alta |
| LOLBAS | YAML + pydantic | `api/lolbas.json` | GPL-3.0 | 2026-11-17 | alta |
| GTFOBins | front matter | `api.json` | GPL-3.0 | 2026-05-27 | média (sem detecção) |
| HijackLibs | YAML + pydantic | `api/hijacklibs.json` + feeds Sigma | GPL-3.0 | 2026-11-17 | média-alta |
| LOFLCAB | YAML (template) | `api/loflcab.json` | GPL-3.0 | 2026-03-28 | baixa |
| LOOBins | YAML + pydantic | `loobins.json` | GPL-3.0 | 2026-11-23 | média |
| CAR | YAML + Yamale | `docs/car_attack/car_attack.json` | Apache-2.0 | 2024-02 | média, congelado |
| STP | RST + CSV + xlsx | CSV/xlsx | Apache-2.0 | 2026-09-29 | média (xlsx, encoding quebrado em CSVs) |
| Atomic Red Team | YAML | `atomics/Indexes/` | MIT | 2026-11-23 | alta (exige execução) |
| Security-Datasets | JSON em zip + YAML | — | MIT | 2023-09 | média, envelhecendo |

**Alternativas de transformação, comparadas com o que o harness já tem:**

| Mecanismo | Como seria | Ganho | Custo e risco | Encaixe |
|---|---|---|---|---|
| (a) Catálogo compilado + CLI (padrão `dorkctl`) | `build_*.py` gera JSONL/SQLite em `data/`; CLI com subcomandos estreitos | determinístico, testável, offline, citável; zero dependência de MCP; funciona igual nos 4 agentes | build a manter; dados grandes no repositório (ATT&CK 55 MB, LOLDrivers 36 MB) | **o mais alinhado ao harness** `[INFERÊNCIA]` |
| (b) SQLite FTS5 | mesma ideia, com busca textual e joins SQL | joins técnica × fonte × regra baratos; FTS para "procure regra que mencione X" | binário no git (ou gerado no setup); schema a versionar | complementa (a) quando houver joins |
| (c) DuckDB sobre YAML/JSON | `read_json_auto` direto nos clones, sem build | zero ETL; SQL analítico | dependência nova; YAML exige conversão; o agente escreve SQL livre (menos determinístico) | bom para análise ad hoc do operador |
| (d) `references/` com progressive disclosure | só mapas pequenos e estáveis (táticas v20, crosswalk de logsource) | nenhum código | não escala (milhares de regras); envelhece em silêncio | só para tabelas pequenas e curadas |
| (e) MCP server | `mitre-mcp` estendido, rsigma-mcp ou um MCP local próprio | tools tipadas; reaproveita os 4 agentes via `.mcp.json` | mais um processo; política em `scripts/policy.json`; o `mitre-mcp` atual já está defasado | bom para operações com estado (avaliar eventos) |
| (f) Tradução sob demanda (pySigma) | converter a regra Sigma escolhida para UDM ou Datadog na hora | não guarda saída convertida | pins incompatíveis (T5-05/06); Datadog sem mapeamento | só depois de existir pipeline de campo da organização |

`[REC. PRELIMINAR]` Para conhecimento **estático** (ATT&CK, LOL\*, metadados de regras), o padrão (a),
com (b) se os joins pesarem, repete o que já funciona no `dorkctl`. Para operações **dinâmicas** (avaliar
eventos, validar regra), um CLI isolado ou um MCP. A diferença entre os dois é o estado e as
dependências, não o conteúdo.

**O que entra no catálogo de cada base** (o mínimo para não colar documentação):
- ATT&CK: `technique(id, nome, tática v20, revogado_por)`, `strategy(DET, técnica)`,
  `analytic(AN, plataforma, descrição curta)`, `analytic_logsource(AN, DC, name, channel)`,
  `analytic_param(AN, field, description)`, `data_component(DC, nome)`.
- Corpora de regras: `rule(fonte, id nativo, caminho, commit, título, nível/severidade, status/maturidade, linguagem, técnicas_originais[], técnicas_canônicas[], logsource/índice, campos[])`,
  sem o corpo da regra (lido do clone pelo caminho quando preciso).
- LOL\*: tabela normalizada "técnica de uso" (sub-pesquisa, padrão 2):
  `source, entry_id, binary_lc, platform, function, command, privileges, attack_ids[], detection_refs[], url`.
- Catálogos de campo: `field(alvo, logsource ou event_type, campo, tipo)` para Sigma
  (`tests/logsource.json`), UDM (`udm_field_schema.json`), Splunk (`data_sources/*.yml` `fields`) e,
  quando existir, Datadog (facets da organização).

### 3.2 Q2 — Cadeia determinística TTP → analytic → fonte → query

**A cadeia hoje possível, elo a elo, com a fonte de cada aresta:**

```
TTP (ou relatório) ──[humano/LLM, rotulado]──► técnica ATT&CK (ID original)
  └─[revoked-by do STIX v20.1]──► técnica canônica (T1685…)                          (P2)
      └─[detects]──► DET (detection strategy)                                        ATT&CK
          └─[x_mitre_analytic_refs]──► AN por plataforma (+ mutable elements)        ATT&CK
              └─[x_mitre_log_source_references]──► DC + (name, channel)              ATT&CK
                  ├─[mitre_components + source/separator]──► data source + fields   Splunk data_sources/
                  ├─[Data Component ↔ Sigma Category/Service/Product ↔ Field]──► logsource Sigma + campo + robustez   STP scoring_dictionary
                  └─[EventID ↔ objeto/ação/campo]──► CAR data model / sensors       CAR (congelado)
                      └─[pipeline de campo]──► UDM (metadata.event_type + campo)    secops mappings.py + udm_field_schema.json
                                            └─► Datadog (@facet da organização)     **não existe público**
  regras e hunts existentes:  tag/threat da técnica canônica ─► SigmaHQ, Elastic, Splunk, Chronicle, LOLBAS→Sigma
```

**Exemplo T1059.001** (contagens `[FATO]` nos clones de 2026-11-27):
- ATT&CK: DET0455 → AN1252 (Windows) → DC0032 `WinEventLog:Sysmon EventCode=1`, DC0064 `WinEventLog:PowerShell 4103–4106`.
- Sigma: logsource `windows/process_creation` (campos `CommandLine`, `Image`, `ParentImage`… em
  `tests/logsource.json`) e `windows/ps_script`.
- UDM: `metadata.event_type = "PROCESS_LAUNCH"`, `target.process.command_line` (exemplo do README do
  backend SecOps).
- Regras existentes com a tag: SigmaHQ 222 (11 em `rules-threat-hunting/`), Elastic `rules/` 115 e
  `hunting/` 2, Splunk endpoint 95, Chronicle community 5.
- Parâmetros do hunt (do analytic): `CommandLinePattern`, `ParentProcessName`, `TimeWindow`.

**Onde a cadeia quebra, e o que conserta cada quebra:**

| Quebra | Evidência | Conserto determinístico | Resíduo |
|---|---|---|---|
| Relatório → técnica | não há fonte determinística; Attack Flow 4 e TIE são probabilísticos | LLM ou humano propõe, rotulado "Não verificado"; cada técnica com a citação do trecho | sempre humano/LLM |
| ID antigo → canônico | 149 revogações; Elastic e Chronicle presos ao v18 | tabela `revoked-by` no build (P2) | técnica dividida em várias (T1562 → T1685/T1686/T1690) é ambígua: guardar todas e marcar |
| Log source ATT&CK → logsource Sigma | convenções diferentes; nenhuma tabela oficial | `scoring_dictionary.xlsx` do STP + `data_sources` Splunk | data components v19 e channel em prosa; curadoria manual para o resto |
| logsource Sigma → UDM | `mappings.py` do backend SecOps cobre event types principais | usar o mapeamento como semente e validar no `udm_field_schema.json` | parser do tenant pode divergir do UDM canônico (`[HIPÓTESE]`); confirmar com busca real |
| logsource Sigma → Datadog | backend sem mapeamento | **tabela própria da organização** (facets reais dos pipelines de log) | sem fonte pública; é trabalho interno |
| Telemetria existe na organização? | nenhum corpus sabe | inventário de fontes do ambiente como dado (gate A de `08-hunting-lifecycle-assessment.md`) | lacuna de dado, não de técnica |
| Escolha entre regras candidatas | centenas por técnica | ordenar por (plataforma disponível, robustez STP, status `stable/test`, presença de teste) | juízo do analista no topo da lista |

`[INFERÊNCIA]` A parte determinística vai da técnica canônica até a lista ordenada de analytics, fontes,
campos e regras existentes. A entrada (relatório → técnica) e a saída para Datadog são as duas pontas
humanas. O harness pode deixar isso explícito com o mesmo rótulo de confiança que já exige
(Confirmado/Provável/Não verificado).

### 3.3 Q3 — Hunt → detecção

**Query exploratória versus regra operacional.** As diferenças abaixo são `[INFERÊNCIA]` consolidada de
D01, D04, D05 e D07 e das entradas acima:

| Dimensão | Query exploratória (hunt) | Regra operacional (detecção) |
|---|---|---|
| Objetivo | levantar população, raridade, contexto | disparar alerta acionável |
| Forma | agregação, `stats by`, baixa ocorrência, janela longa (Elastic hunting exige `KEEP` ou `STATS … BY`) | evento ou correlação com limiar, janela curta |
| Saída esperada | dezenas a milhares de linhas para triagem | zero na maior parte do tempo |
| Parâmetros | livres, ajustados durante o hunt | fixos e versionados (mutable elements com valor) |
| Exceções | ignoradas ou anotadas | filtros e exclusões versionados (Chronicle `findingsRefinements`, Sigma filters) |
| Custo | uma execução | contínuo (LIVE no Chronicle, scheduled no Datadog) |
| Rótulo no corpus | `rules-threat-hunting/` (Sigma, "should not be run for alerting"), `hunting/` (Elastic) | `rules/` `stable/test`, `maturity = "production"` |
| Responsável | analista do caso | dono da regra + revisor + SOC que recebe o alerta |

**Ciclo de vida proposto** (`[REC. PRELIMINAR]`, montado a partir de referências diferentes porque
nenhuma cobre tudo, como já dizia `reviews/detection-engineering-review.md` §1.4):

```
hunt-query ──(achado repetível + hipótese sustentada)──► candidate
candidate ──(gates offline: sintaxe, campos, fixtures +/−)──► tested-offline
tested-offline ──(verify/validation na API; test sobre janela real; FP em baseline)──► tested-online
tested-online ──(revisão humana: lógica, ruído, playbook de resposta)──► approved
approved ──(PR no repositório DaC da organização; content_manager / Terraform)──► staged (alerting=false)
staged ──(N dias com FP medido ≤ limiar)──► production (alerting=true)
production ──(deriva, FP, mudança de fonte, ATT&CK revogado)──► tuned | retired
```

- **Onde o harness para:** o harness gera e testa até `tested-offline` e, com aprovação, chama
  `verify`/`test` (`tested-online`). `approved`, `staged` e `production` pertencem ao processo de
  detection engineering da organização. É a separação que o `AGENTS.md` já aplica ao MISP: criar e
  publicar pede aprovação.
- **Staging nativo:** no Chronicle, regra `enabled: true` com `alerting: false` (`rule_config.yaml`). No
  Datadog, `isEnabled` existe no payload de regra `[DOC]`. O equivalente de "shadow mode" fica por
  verificar na documentação.
- **Testes, na ordem de custo:**
  1. YAML com detecção de chave duplicada. É o defeito 1 de D07, invisível a `sigma check` porque
     acontece antes do parse.
  2. `sigma check` com validators core + sigmahq, ou o lint do rsigma.
  3. Campos: strict mapping (pySigma 2.0.3) contra `tests/logsource.json` para Sigma, contra
     `udm_field_schema.json` para YARA-L e contra a lista de facets da organização para Datadog.
  4. Unitário offline: `sigma.matching` com fixture positivo (Security-Datasets, `regression_data` do
     SigmaHQ, evento real do caso anonimizado) e fixture negativo (baseline limpo, o equivalente ao
     `goodlog-tests.yml` do SigmaHQ com o `evtx-baseline`). Também a efetividade de filtro: o defeito 2
     de D07 se detecta rodando o fixture com e sem o filtro e exigindo diferença.
  5. Unitário no alvo: Datadog `rules/test` com `ruleQueryPayloads` e `expectedResult`. Para o Chronicle
     não há equivalente com payload sintético; o substituto é `rules test` sobre uma janela em que o
     evento de teste foi ingerido.
  6. Retro-execução sobre dados reais (Chronicle `rules test` numa janela de 7 a 30 dias), com contagem
     de detecções = FP rate empírico na população conhecida.
  7. Replay de ataque: Atomic ou attack_data, fora do harness e em sandbox aprovado (regra de coleta
     passiva).
- **Cálculo de FP rate em baseline:** detecções na janela de retro-execução ÷ (entidades × dias),
  contadas antes e depois de cada exclusão, com a janela e o denominador declarados. Sem denominador,
  "FP baixo" é afirmação vazia (M-14 em `08-hunting-lifecycle-assessment.md`). `[INFERÊNCIA]`
- **Detection-as-code por alvo:**

  | Alvo | Fonte da verdade | Validar | Testar | Promover | Estado |
  |---|---|---|---|---|---|
  | Splunk | YAML security_content | `contentctl validate` | `contentctl test` (replay attack_data) | build de app | D05 |
  | Elastic | TOML | `validate-rule` (campo offline) | `test` (unidade), `remote_validation` | `kibana import` / build-release | T5-09 |
  | Sigma | YAML | `sigma check` | `sigma.matching`, regression EVTX | conversão por backend | T5-03/04 |
  | Chronicle | `.yaral` + `rule_config.yaml` | `rules verify` (API) | `rules test` (API, janela) | `rules update` (cria versão, habilita e alerta pelo config) | T5-07 |
  | Datadog | JSON de regra (Terraform ou API) | `rules/validation` (API) | `rules/test` (payloads) | `terraform apply` / API | T5-08 |

**Metadados mínimos de um "candidato a detecção" produzido por hunt.** `[REC. PRELIMINAR]`, derivado
de D07 (o que funcionou lá: proveniência bidirecional, fidelidade declarada, FP rate), de D05 (testes e
data source) e do ATT&CK (mutable elements):

```yaml
candidate_id: CAND-<caso>-NNN          # estável; nunca reaproveitado
status: candidate|tested-offline|tested-online|review|handed-off|rejected
origem:
  caso: cases/<id>/                    # base de autorização herdada
  hipotese: "..."                      # do case.md
  evidencias: [E-0007, E-0012]         # evidence-log.md
  hunt_query: hunts/Q-03.yaral         # query exploratória de onde nasceu
  gerado_por: agente|humano            # e modelo/versão, se agente
attack:
  versao: "20.1"
  tecnicas: [T1685]                    # canônicas
  tecnicas_originais: [T1562.001]      # como vieram da fonte
  analytic_ref: AN1252                 # se houver
telemetria:
  data_components: [DC0032]
  fonte_org: "Sysmon via forwarder X"  # existe e é retida? (gate A)
  campos: [target.process.command_line, principal.process.file.full_path]
alvo: chronicle-yaral|datadog|sigma
parametros:                            # mutable elements com valor e motivo
  - {nome: TimeWindow, valor: 10m, origem: AN1252}
fidelidade: alta|media|baixa           # declarada, como em D07
robustez_stp: "3K"                     # calculada, não opinada
fp:
  janela: 2026-11-01/2026-11-27
  denominador: "4.200 hosts x 27 dias"
  deteccoes: 13
  exclusoes_aplicadas: [...]
testes:
  - {tipo: dup-key, resultado: pass}
  - {tipo: sigma-check, resultado: pass, ferramenta: "pySigma 2.1.2"}
  - {tipo: campos, alvo: udm_field_schema, resultado: pass}
  - {tipo: fixture-positivo, arquivo: fixtures/tp-01.json, esperado: fire, obtido: fire}
  - {tipo: fixture-negativo, arquivo: fixtures/baseline-01.json, esperado: silent, obtido: silent}
  - {tipo: filtro-efetivo, resultado: pass}
  - {tipo: api-verify, resultado: pendente-aprovacao}
lacunas: ["sem replay de ataque", "Datadog: facets não confirmados"]
revisao: {revisor: null, data: null, decisao: null}
```

**Por que uma regra gerada por agente não está pronta para produção** (evidência, não opinião):
1. **Validade de forma não prova disparo.** D07: a tradução ES|QL do carro-chefe não dispara no fixture
   positivo do próprio repositório; os 8 runs de CI eram verdes. `[FATO]` em D07 §1.
2. **O YAML engole erros antes de qualquer validador.** D07: chave `CommandLine|contains` triplicada; o
   parser fica com a última. `[FATO]` em D07.
3. **Filtro referenciado não é filtro efetivo.** D07: filtro disjunto do seletor, logo inerte. `[FATO]`
4. **Texto gerado por LLM carrega artefatos e erros de taxonomia.** D08: `:contentReference[oaicite:5]`
   nas linhas 8–9 do arquivo YARA-L, cerca de 23 tags de tática inválidas, 3 correlações que não
   resolvem, escape de regex errado em 6 de 10 regras YARA-L. `[FATO]` em D08.
5. **Métricas de "qualidade" de geração medem forma ou opinião de outro LLM.** E06: 5 checagens de
   presença de campo e juiz `gpt-oss:20b` que também é competidor. `[FATO]` em E06.
6. **A taxonomia muda debaixo da regra.** Um agente treinado antes do v19 escreve
   `attack.defense-evasion` e T1562.001, que o SigmaHQ atual não usa mais (0 ocorrências). `[FATO]`
   (T5-03) + `[INFERÊNCIA]`
7. **As ferramentas de conversão não fecham a lacuna de campo.** Datadog `@CommandLine` não existe num
   pipeline real; o YARA-L do backend SecOps não tem `match`/`outcome` e o nome da regra não é
   sanitizado. `[FATO]` (T5-05/06)
8. **FP só se mede no ambiente.** Nenhum corpus público sabe a população da organização; regra sem FP
   medido em baseline local não tem nível de alerta justificável. `[INFERÊNCIA]`
9. **Pipeline e regra são superfície de ataque.** Os avisos de RCE do pySigma 2.1.1/2.1.2 vinham de
   "untrusted processing pipelines". `[FATO]` Um agente que escreve pipeline Jinja e o executa com
   política Trusted é um vetor. `[INFERÊNCIA]`

### 3.4 Q4 — Candidatos Sigma e YARA-L: gerar, validar, converter, testar

**Geração.**
- Sigma como forma canônica do candidato tem três vantagens: validação offline madura, avaliação local
  (`sigma.matching`) e comparação com o corpus SigmaHQ. A desvantagem: a conversão para os SIEMs da
  organização é fraca (abaixo). `[INFERÊNCIA]`
- YARA-L direto é a forma em que o Chronicle realmente opera (`match`, `outcome`, reference lists,
  correlação multi-evento: 342/410 regras community usam `match:`). A validação é só online.
  `[FATO]` + `[INFERÊNCIA]`
- Datadog direto (JSON de regra) segue o mesmo raciocínio, com o unit test por payload como vantagem.
- Few-shot: buscar no catálogo compilado 2 ou 3 regras do **mesmo alvo e logsource** (Chronicle community
  para YARA-L, SigmaHQ para Sigma) em vez de documentação de linguagem. É o mesmo argumento de "não colar
  doc". `[INFERÊNCIA]`
- Prompt com a lógica pronta inflaciona o resultado (validade A de E06). Na avaliação de um gerador, a
  entrada deve ser hipótese e evidência, não "hints" de campo. `[FATO]` em E06.

**Validação sintática e semântica.**

| Checagem | Sigma | YARA-L | Datadog |
|---|---|---|---|
| Parse e sintaxe | pySigma / `sigma check` (validators core + `pySigma-validators-sigmahq` 0.30) ou `rsigma lint` `[DOC]` | **sem parser offline oficial**; `verifyRuleText` via API (`content_manager rules verify`); `yaraast` (terceiro, MIT) alega dialeto YARA-L: UNVERIFIED | `POST …/rules/validation` (API, permissão de escrita) `[DOC]` |
| Campos | strict mapping (2.0.3) + `tests/logsource.json` | `udm_field_schema.json` + `is_valid_udm_field` (backend SecOps) | sem catálogo público; facets da organização |
| Taxonomia ATT&CK | validator de tags ATT&CK do pySigma, que depende da versão do dado MITRE em cache (2.0.2: diskcache) `[INFERÊNCIA]` | `meta` livre: checagem própria contra o v20.1 | tags livres: checagem própria |
| Chave duplicada | detector próprio antes do parse | idem para `meta` | JSON: `object_pairs_hook` |

**Conversão: maturidade real dos backends para os dois alvos** (`[FATO]` código e PyPI):

| Backend | Estado no plugin directory | Último release | pySigma | Campos | Regex | Correlação/agregação | Saída de regra |
|---|---|---|---|---|---|---|---|
| secops | `devel` | 1.0.0, 2025-11-28 | 1.x | mapeamento por event type + validador UDM | sim (regex por padrão) | não | YARA-L de evento único, sem `match`/`outcome` |
| datadog | `testing` | 0.3.1, 2025-04-16 | 0.11 | nenhum (`@campo`) | rejeita `|re` | rejeita | JSON `log_detection` threshold |

Isso força uma de duas formas de operar `[INFERÊNCIA]`:
- **(i)** três ambientes isolados (pySigma 2.x para validar e avaliar; 1.x + sigma-cli 3.1.0 para SecOps;
  0.11 + sigma-cli 1.0.x para Datadog). Os dois últimos ficam congelados e sem os avisos de segurança
  corrigidos, então só podem receber regra já validada no primeiro.
- **(ii)** Sigma só como especificação e teste. A regra final em YARA-L ou Datadog é escrita direto
  (agente ou humano), a partir de exemplos idiomáticos, e validada nas APIs.

Os backends ainda têm um papel em (ii): o backend SecOps como gerador de **busca UDM exploratória** e os
dois como "primeiro rascunho".

**Teste de candidato, por alvo:**
- **Sigma:** `sigma.matching` com eventos JSON normalizados para os nomes de campo Sigma (Security-Datasets
  e `regression_data` do SigmaHQ servem como positivos; o evento do próprio caso também, se a base de
  autorização permitir). A correlação também é avaliada (`SigmaCorrelationRuleMatcher`). O SigmaHQ
  mostra o modelo de duas bandas: positivos com `match_count` esperado (`tests/regression_tests_runner.py`)
  e negativos em baseline limpo com lista de FPs conhecidos (`.github/workflows/goodlog-tests.yml`,
  `known-FPs.csv`). `[FATO]`
- **YARA-L:** não há avaliador offline. As opções: `content_manager rules test` sobre janela real
  (online, permissão), ou testar o **Sigma gêmeo** offline e aceitar que a equivalência Sigma↔YARA-L é
  uma premissa a verificar online. `[INFERÊNCIA]` Ingerir eventos sintéticos num tenant de teste é a
  única forma de unit test real; depende de existir tenant não produtivo. `[HIPÓTESE]`
- **Datadog:** `rules/test` com `ruleQueryPayloads` (positivo `expectedResult: true`, negativo `false`),
  com payloads no formato de log real da organização. `[DOC]`
- **Paridade entre formas:** o defeito 3 de D07 (uma tradução entre cinco que não dispara) se pega rodando
  **o mesmo fixture** contra cada forma do candidato e exigindo o mesmo resultado. No harness: fixture
  Sigma offline e o mesmo fixture, normalizado para UDM ou Datadog, nas APIs de teste. `[INFERÊNCIA]`

---

## 4. Limitações desta investigação

- Nada foi executado: nem pySigma, nem backends, nem APIs de Chronicle ou Datadog. Todas as conclusões
  sobre comportamento de conversão (por exemplo, a invalidade do nome de regra YARA-L gerado) são leitura
  de código e ficam como `[HIPÓTESE]` até um teste.
- Datadog: só documentação. O recurso Terraform `datadog_security_monitoring_rule`, o comportamento de
  `rules/test` sobre logs indexados e a existência de "shadow mode" não foram verificados.
- Chronicle: curated detections (as gerenciadas pela Google) não são públicas e não foram avaliadas. O
  `content_manager` foi lido pela estrutura e pelo README, não chamada a chamada.
- detection.fyi: operador e repositório-fonte não identificados.
- LOL\*, CAR, STP, Attack Flow, M3TID e SANS foram lidos por sub-pesquisadores. Integrei as contagens
  deles sem recontar. O conteúdo dos `.xlsx` do STP (`scoring_dictionary`, `mappings`) foi lido por eles
  com helper próprio; a qualidade linha a linha não foi auditada.
- O mapeamento de data components v19 (STP) para v20.1 não foi verificado: pode haver IDs que mudaram.
- Azure Sentinel (D06) e contentctl (D05) não foram relidos. O delta deles se limita a contagens e
  atividade.
- rsigma: só árvore, README e nomes de função das tools MCP; o comportamento das tools não foi lido.
- Não analisei os MCPs de SecOps (`google_secops-wrapper`, `google_mcp-security` aparecem clonados no
  scratchpad por outra frente); a integração com SIEM pertence a outro tema.
- Contagens por `grep` em TOML e YAML (por exemplo, técnicas por corpus) podem incluir menções em texto
  livre (`references`, `description`). Os números servem como ordem de grandeza, não como contagem exata
  de mapeamento.
