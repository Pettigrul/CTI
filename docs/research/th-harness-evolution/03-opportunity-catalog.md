# 03 — Capability Opportunity Catalog

Inventário de oportunidades de evolução. **Não é backlog**: não há ordem de implementação nem decisão. A complexidade é estimativa grosseira (**B** horas a dias, **M** dias a semanas, **A** semanas ou mais, com componente novo para manter). O impacto investigativo também é estimado: **alto**, **médio** ou **baixo**.

Cada oportunidade cita as frentes que a sustentam. A sigla `Lx` refere-se às lacunas de `00-current-state.md` §5, e `H-x` aos itens de `docs/ROADMAP.md`.

**Condicionantes.** Algumas oportunidades valem com qualquer resposta às questões abertas. Outras dependem de como o banco responder às questões Q-01 a Q-04 de `05-open-questions.md`: acesso ao SIEM, papéis, egress de dados para o LLM e onde os logs moram. Essas estão marcadas **[depende de Q-xx]**.

---

## A. Fundamento de evidência e estado do caso (independe de SIEM)

### OP-A1 — Verificador de grounding no `cases.py check`
- **Problema:** os 3 relatórios de hunt citam zero `E-NNNN`, embora 195/195 hashes confiram (T6 §1.1.1). O critério de `concluido` ("cada afirmação aponta para uma evidência") é declarado e não verificado (L11).
- **Como:** toda afirmação rotulada no relatório cita `E-NNNN` ou URL; o ID existe no ledger; o SHA-256 confere com o artefato; a seção de lacunas não é placeholder.
- **Referências:** SHERLOCK `dossier.py:74` (achado cita `query_id` executado, R1 P3); T6 §3.3.6 (~100 linhas de stdlib); T7 Fase 0; R2 P8.
- **Benefício:** fecha a regra mais importante do `AGENTS.md` com código. Mede o grounding estrutural de todo caso real, não só dos casos-ouro.
- **Alternativas:** (a) checagem só de existência de ID; (b) ID + hash; (c) (b) + extração de afirmações atômicas por LLM, julgadas por humano por amostragem.
- **Dependências:** OP-A2 (vocabulário para reconhecer "afirmação rotulada").
- **Complexidade:** B. **Impacto:** alto.
- **Riscos:** falso senso de segurança (checa referência, não suporte semântico). Atrito com casos `legado` (aplicar só a casos novos).
- **Relação:** estende `cases.py check`.
- **Em aberto:** granularidade da "afirmação" (frase, linha de tabela, achado).

### OP-A2 — Vocabulário único de confiança, veredito e resultado
- **Problema:** há três escalas de confiança (L9). A base vendorizada trata o vazio como achado confirmado, contra o `AGENTS.md` (T2 §1.1.8), e esse é exatamente o modo de falha medido em três estudos (T2 §1.1.2).
- **Como:** um arquivo único (por exemplo `templates/case/vocab.json`), lido pelo `check` e citado pelas skills, com um override local documentado para a regra 8 de `anti-hallucination.md`.
- **Referências:** T6 §1.4; T2 O4 (faixas numéricas ICD 203 / STIX Apêndice A; compressão dos extremos em pt-BR, R5-22); ATH FACT/INFERENCE/HYPOTHESIS (R5-14).
- **Alternativas:** 3 rótulos atuais + faixa numérica; 5 rótulos do vendor; Admiralty (fonte × informação) por evidência.
- **Complexidade:** B. **Impacto:** médio sozinho, alto como pré-requisito de A1, A3 e F1.
- **Riscos:** atrito com a base vendorizada; rigidez.

### OP-A3 — Modelo de resultado tipado (execução × epistêmico)
- **Problema:** fora do `dorkctl`, nada distingue "zero", "falha", "fonte ausente", "não varrido" e "refutado" (L5). Há 21 causas documentadas de zero que não são ausência nas duas plataformas (T3 §3.6, Z1–Z21), e nenhum MCP examinado tipa o zero (T3 §1.1.4).
- **Como:** dois eixos. *Execução*: `ok`, `parcial(motivo)`, `erro`, `timeout`, `não executada`. *Epistêmico*: `observado`, `observável_não_observado`, `não_observável`, `não_verificado`. O `check` recusa a afirmação negativa sem cobertura medida.
- **Referências:** T2 Q4 (4 modelos, o de dois eixos com 10 regras de transição); T4 §1.4 (4 valores); Vigil `data_starved` e lacuna tipada (R1 P6, P9); Hecate COUNT-FIRST (R1 P1); adversarygraph `no_matches`/`telemetry_gap`/`query_failure` (R3-05, só ideia); T6 P8/P9 (`unscored` ≠ 0; `not_tested`).
- **Alternativas:** enum único de 6 estados (mais simples, mistura eixos); dois eixos (mais expressivo); três eixos com cobertura temporal separada.
- **Dependências:** OP-A2; OP-C1 para medir "observável".
- **Complexidade:** M. **Impacto:** **alto**. É a resposta à falha empírica dominante.
- **Riscos:** um hunt rápido vira trabalho de inventário; o campo vira preenchimento cosmético se só a presença for verificada.
- **Relação:** generaliza `zero_results_inconclusive` do `dorkctl`.
- **Nota:** nenhum padrão de intercâmbio (STIX, OCSF, MISP) resolve isto (R5-21). É construção própria.

### OP-A4 — Ledger estruturado com query record
- **Problema:** o `evidence-log.md` tem "Consulta" em texto livre, sem plataforma, janela, parâmetros, contagem, status ou custo, e não pode ser reexecutado (L4). Observado e interpretado não se separam.
- **Como:** um `ledger.jsonl` append-only, com tipos de registro distintos: `query` (plataforma, dialeto, texto efetivo, janela, parâmetros, contagem total, truncado, status, custo, `parent` para a árvore de pivôs), `observation`, `claim`, `note`. Correção por linha nova (`supersedes`). Artefato endereçado por conteúdo (`raw/sha256/<hash>`). O `evidence-log.md` vira vista gerada.
- **Referências:** T6 P2–P6 (STIX observed-data/sighting/note/opinion, Timesketch `SearchHistory`, IRIS registro de execução, osint vendorizado com *retraction rows*); R2 P8 (auto-captura de proveniência na camada de tool); T3 P4 (eco da query efetiva NL→UDM).
- **Alternativas:** (a) manter o Markdown e acrescentar colunas; (b) JSONL + vista gerada; (c) SQLite por caso.
- **Dependências:** OP-A6; afeta `dorkctl` e skills.
- **Complexidade:** M. **Impacto:** alto (reprodutibilidade, auditoria, base para eval).
- **Riscos:** o JSONL é pior para leitura humana direta (mitigação: vista gerada); migração de casos.
- **Em aberto:** quem escreve o ledger, o agente ou a tool (a auto-captura reduz a dependência do modelo).

### OP-A5 — Hipótese como objeto, com ledger de hipóteses
- **Problema:** a hipótese é um parágrafo (L3). Não há critérios estruturados, hipóteses secundárias, estado nem veredito por hipótese. Nenhuma das 12 referências de R2 modela hipótese como objeto.
- **Como:** registros `hypothesis{id, enunciado, H0 benigna, confirma_se, refuta_se, fontes_necessárias, estado, veredito, escopo_testado, janela, válido_até, pai}`. O ledger liga cada query a uma hipótese. Separar a hipótese portátil do *hunt-run* no ambiente (o "V" do MITRE).
- **Referências:** defending-code `dnr-hunt` (ledger), Vigil `book.ts` e H0 de taxa-base (R1 P4, P5); ATH (3 explicações concorrentes, R5-14); TaHiTI §4.3 (hipótese de ausência é intestável); T1 P3, P7 (desfecho com prazo de validade).
- **Alternativas:** seção tabular no `case.md`; arquivo `hipoteses.md`; registro no ledger.
- **Complexidade:** M. **Impacto:** alto.
- **Riscos:** formalismo excessivo para hunts curtos.
- **Em aberto:** como representar a reformulação de hipótese (GATE C → T2), que não tem referência (T2 §1.1.1).

### OP-A6 — Correções no `dorkctl`
- **Problema:** `E-NNNN` é numerado contando linhas (inseguro com dois escritores); `raw/<qid>.json` é gravado com `O_TRUNC`; as falhas não entram no ledger (T6 §1.1.8).
- **Complexidade:** B. **Impacto:** baixo isolado; é pré-requisito de A4.

### OP-A7 — Descritor de hunt em facetas
- **Problema:** `tipo: hunt` cobre o hunt externo por dork e o futuro hunt em telemetria (L12). Das 17 "modalidades" pedidas, só 3 têm método próprio; as outras são gatilho, escopo, técnica, modo temporal, nível de indicador ou triagem (T1 §1.1.1).
- **Como:** frontmatter com facetas fechadas: `gatilho`, `raciocínio` (hipótese / exploratório / modelo), `nível` (IOC↔TTP), `escopo`, `técnica`, `modo_temporal` (ad hoc / retro / agendado), `superfície` (telemetria interna / canal do cliente / externa).
- **Referências:** T1 §3.1 (taxonomia), P1.
- **Complexidade:** B. **Impacto:** médio (permite medir o programa de hunting; evita misturar métricas).
- **Riscos:** preenchimento cosmético.

---

## B. Acesso a telemetria

### OP-B1 — Análise local de logs fornecidos pelo operador ("files first")
- **Problema:** o pedido inclui logs exportados sem integração ativa. Hoje não há nenhuma ferramenta de log (L1).
- **Como:** um store por caso (DuckDB ou Parquet em `cases/<id>/work/`), com os brutos imutáveis em `raw/`, sandbox (`enable_external_access=false`, `allowed_directories`), tool de query com teto e `truncated`, ponteiro estável por evento (`ev_ref` = hash ou arquivo + offset), `get_event(ev_ref)` devolvendo o bruto como dado não confiável, e perfilamento automático (formato, schema, timestamps, lacunas temporais).
- **Referências:** T4 §1.4, P1, P7, P8; MotherDuck MCP (`max_rows`, `truncated`); Zircolite `row_id`; Chainsaw `analyse gaps`; rsigma e `sigma.matching` para avaliar Sigma localmente; Drain3 para texto livre; R1 [REC. PRELIMINAR] ("files first, integrations later").
- **Alternativas:** DuckDB (SQL, sem servidor); Polars (dataframe); rsigma (Sigma direto sobre JSON, syslog, CEF, EVTX); Timesketch (plataforma pesada); Chainsaw/Hayabusa (só EVTX, GPL/AGPL).
- **Dependências:** OP-A3, OP-A4; política de dados (OP-J6).
- **Complexidade:** M. **Impacto:** **alto**. É o único caminho que não depende de credencial nova e serve de base para o SIEM simulado do eval (OP-I1).
- **Riscos:** dependência binária nova; dados sensíveis num arquivo a mais do caso, que vai para o git (T8 L-11).

### OP-B2 — Acesso ao Google SecOps **[depende de Q-01, Q-02, Q-03]**
- **Alternativas** (T3 §1.4):
  - (a) MCP remoto oficial: 70 tools com *Tool Annotations*, IAM e audit nativo. Faltam stats, retrohunt, `test_rule` e busca em raw logs. A documentação pede papéis de admin, e um papel custom só de leitura ainda precisa ser provado.
  - (b) MCP local `google/mcp-security`: **não serve como está**. Não tem read-only nem anotações, tem `delete_feed`, `create_rule_exclusion`, `ingest_udm_events`, o tenant vem nos argumentos, e o padrão aponta para um tenant de terceiro (T3 §1.1.2, T8 §1.1.5).
  - (c) Wrapper próprio pequeno sobre o SDK `secops`, com `:validateQuery`, que nenhum MCP expõe.
  - (d) Híbrido: remoto para exploração e wrapper para a execução que vira evidência.
- **Referências:** T3 G1–G6; SHERLOCK `secops.py`, `guardrails/udm.py` (R1-02); T8 R11-05 (Viewer ≠ só leitura).
- **Complexidade:** M (a) a A (c, d). **Impacto:** alto.
- **Riscos:** v1alpha da API; ADC no posto do analista; custo de cota do SOC (2.000 queries/h).

### OP-B3 — Acesso ao Datadog **[depende de Q-01, Q-02, Q-03]**
- **Alternativas:**
  - (a) MCP remoto oficial: 478 tools, "MCP Write Access" desligado por padrão, `mcp_read` separado de `mcp_write`, Audit Trail por chamada. `execute_code` vem no toolset `core` e pede decisão explícita.
  - (b) Wrapper sobre a API v2 de Logs, no molde de `dd_logs.sh` (R3-12), tratando `meta.status` e os warnings.
  - (c) MCPs comunitários: descartam `meta` e escondem `timeout` (T3 §1.1.4). Não servem para evidência.
- **Referências:** T3 D1–D6, §3.3; T8 R11-06 (app key sem escopo herda o usuário).
- **Complexidade:** M. **Impacto:** alto.
- **Em aberto:** `page.limit` real (1000 × 5000); se o `execute_code` respeita as *restriction queries*.

### OP-B4 — Gateway (ou wrapper) de query com contrato
- **Problema:** um agente consultando SIEM precisa de validação, teto, contagem, tipagem de resultado, proveniência, orçamento e minimização. Nada disso existe no harness, e o guard atual não expressa limite numérico nem orçamento (T3 §1.1.10).
- **Como:** validar → estimar → COUNT-FIRST → executar com teto → tipar (OP-A3) → gravar no ledger (OP-A4) → minimizar ou pseudonimizar → envelopar. No teto, devolver só agregados.
- **Referências:** R1 P1, P2, P12, P13 (Hecate, SHERLOCK); R2 P1, P6, P7, P8; T3 P1, P2, P6; T8 P2, P6, P7, P9 (SHERLOCK `budgets.py`, `audit.py`, `anonymizer.py`); contrato de 9 elementos de `threat-hunting-benchmark/reviews/telemetry-review.md` §7.
- **Alternativas:** gateway único para as duas plataformas e para arquivos locais; wrapper por plataforma; só regras no hook (insuficiente para teto e tipagem).
- **Complexidade:** A. **Impacto:** **alto**. É o lugar onde "o LLM propõe, o código dispõe, conta e registra" vale para telemetria.
- **Riscos:** menos expressividade que o MCP de fornecedor; duas linguagens de query para manter.
- **Relação:** é o equivalente, para SIEM, do `dorkctl run`.

### OP-B5 — Plano de hunt tipado compilado por código
- **Problema:** quando o LLM escreve a query, ela pode trazer injeção vinda do texto da hipótese (advisory, ticket) e nomes de campo errados.
- **Como:** o modelo preenche um `hunt-plan` com campos de vocabulário fechado (do registro de telemetria) e operadores fechados, e um compilador gera UDM Search, YARA-L ou a sintaxe Datadog. Um teste falha se o schema ganhar campo de texto livre.
- **Referências:** AiSOC `HuntPlan` + `check_hunt_agent_boundary.py`, huntbot, OpenCTI NLQ (R2 P2).
- **Alternativas:** LLM escreve e o validador confere (mais expressivo, menos seguro); híbrido (compilado por padrão, livre com aprovação).
- **Complexidade:** M–A. **Impacto:** médio–alto.
- **Riscos:** limita hunts exploratórios; o compilador precisa acompanhar as duas linguagens.

### OP-B6 — Probe de cobertura e guarda de população de campo
- **Como:** antes de aceitar zero, rodar uma contagem barata da fonte na janela (stats por `metadata.log_type` e `event_type`; aggregate por `source` no Datadog) e da população do campo filtrado. Abaixo do limiar: `campo não populado`, não `ausente`.
- **Referências:** CrowdSentinels `schema_resources.py` (limiar de 2%, R2 P1); T3 P2.
- **Complexidade:** B–M (dentro de B4). **Impacto:** alto.

---

## C. Conhecimento de telemetria

### OP-C1 — Registro de telemetria machine-readable
- **Problema:** o agente não tem como saber o que é observável antes de concluir (L2).
- **Como:** `telemetry/registry.yaml` com chave ATT&CK `(name, channel)` (v18+). Cada entrada traz plataforma, onde consultar (`log_type`, índice, `source`), campos de fato populados, retenção, latência, cobertura de ativos e identidades, e os 5 eixos DeTT&CT com `medido_em` e método. Mais um `cases/<id>/coverage.json` por caso.
- **Referências:** T4 §1.1.4, §1.1.10, P4–P6; DeTT&CT (Rabobank); SecOps *ingestion metrics*; CTID Sensor Mappings; Summiting the Pyramid `scoring_dictionary` (T5-22).
- **Alternativas:** declarado à mão (DeTT&CT); medido por query periódica; híbrido.
- **Dependências:** Q-04 (quem mantém; onde estão os logs).
- **Complexidade:** M (estrutura) + custo contínuo de manutenção. **Impacto:** alto.
- **Riscos:** vira inventário declarado e desatualizado se ninguém medir.
- **Nota:** nenhuma referência liga o inventário à execução de query. É o espaço em que o harness pode passar as referências (T4 §1.1.10).

### OP-C2 — References por fonte de log, mantidas pela organização
- **Problema:** o hunting em SecOps falha mais por "o parser deste `log_type` não preenche o campo" do que por sintaxe (T3 P5).
- **Como:** uma reference por fonte (campos preenchidos, `event_type` gerados, peculiaridades), gerada do inventário real quando possível. "Texto omitido não é evidência."
- **Referências:** SHERLOCK `generate_knowledge.py`, Hecate `hunting_knowledge.py` (R1 P15); Splunk `data_sources/*.yml` (D05); `ddsql_schema_search_unstructured_fields` (T3 §1.1.7).
- **Complexidade:** M, mais manutenção. **Impacto:** alto.

### OP-C3 — Skill de hunting em SIEM e logs
- **Como:** árvore de decisão (hipótese/TTP, retro-IOC, prevalência, outlier), tabela de capacidade (SecOps / Datadog / arquivo local, com fallback), taxonomia do zero, limites por plataforma, armadilhas de agregação (unnesting no YARA-L; `group_by` exige facet), *rationalizations to reject*, roteamento negativo na description.
- **Referências:** `google/skills secops-hunt` e `secops-detection-engineering` (R3-09, Apache-2.0, a melhor skill encontrada); `dd-logs`, `dd-audit` (R3-11); R3 "Anatomia de uma skill de hunting" (16 elementos); T3 O4.
- **Alternativas:** (a) vendorizar `google/skills` como se fez com `osint-agent-skills`; (b) escrever skill própria inspirada nela; (c) uma skill por plataforma × uma skill com references por plataforma.
- **Complexidade:** M. **Impacto:** alto.
- **Riscos:** a skill do Google traz afirmações datadas (M-Trends, avisos CISA) e um bloco de atribuição de uso via `CLOUDSDK_METRICS_REQUEST_ATTRIBUTION` que o banco pode não querer; o validador YARA-L não tem teste.

---

## D. Conhecimento de detecção e ATT&CK

### OP-D1 — Camada de detecção do ATT&CK v18+ acessível
- **Problema:** o `mitre-mcp` 0.4.0 não expõe Detection Strategies, Analytics nem Data Components. A ponte técnica → telemetria → query parametrizada existe na fonte e o harness não a alcança (T5 §1.1.1, §1.1.2).
- **Alternativas:** tool local sobre `mitreattack-python` 6.4.1 (`get_detection_strategies_detecting_technique`, `get_analytics_by_detection_strategy`); índice compilado (OP-D2); contribuir para o `mitre-mcp`.
- **Complexidade:** B–M. **Impacto:** alto.
- **Riscos:** o bundle STIX tem 55 MB.

### OP-D2 — Catálogo de detecção compilado (`detctl`, no molde do `dorkctl`)
- **Como:** build determinístico de ATT&CK v20.1, Sigma, Chronicle community, Elastic, Splunk, LOL\* (JSON agregados) e Summiting the Pyramid → `catalog.jsonl` + `stats.json` com `source_commit` → CLI com consultas estreitas (`analytics-for T…`, `rules-for T… --platform`, `fields --logsource`, `lol <binário>`, `robustness`). Inclui a **tabela de redirecionamento de técnicas** gerada de `revoked-by` (T1562 → T1685–T1690).
- **Referências:** T5 P1–P4, P7; precedente local `google-dorking`.
- **Complexidade:** M. **Impacto:** alto (resposta determinística, citável, barata em tokens).
- **Riscos:** licenças mistas (DRL 1.1, ELv2, Apache, GPL-3.0); atualização periódica; sem a tabela de redirecionamento, a busca pelo ID novo perde quase todo o Elastic e o Chronicle.

### OP-D3 — Biblioteca de hunts verificadas do banco
- **Como:** `knowledge/hunts/<plataforma>/<tema>.md` com cabeçalho greppable (fonte, campos, MITRE, janela, validado em, `cd_ready`, `status: current/stale/retired`), manifesto gerado e conferido pelo `doctor`, dedup semântico e varredura de injeção antes de reusar como contexto. Regra: procurar antes de escrever.
- **Referências:** security-investigator (R2 P4); HEARTH (T1 P11); separar artefato publicável de achado (R2 P15).
- **Complexidade:** B (estrutura) + crescimento orgânico. **Impacto:** médio–alto ao longo do tempo.

---

## E. Metodologia e integração CTI↔TH

### OP-E1 — Abstract → backlog → caso (TaHiTI)
- **Como:** a hipótese nasce como *abstract* barato (data, hipótese, gatilho, referência, prioridade) num `backlog/`, revisto periodicamente, e só vira caso quando é selecionada (`cases.py new --from-abstract`).
- **Referências:** TaHiTI v1.0 §4.2, Anexo A (T1 P2).
- **Complexidade:** B–M. **Impacto:** alto para a integração CTI → TH.
- **Riscos:** virar cemitério de ideias (o TaHiTI avisa que o backlog precisa de revisão).

### OP-E2 — Reintroduzir requisitos de inteligência (PIR/SIR/EEI)
- **Problema:** os PIRs saíram com a pipeline (T1 §1.1.8). A única âncora hoje é a base de autorização, que é escopo legal, não requisito.
- **Referências:** FIRST CTI SIG (R4-12).
- **Alternativas:** arquivo de PIRs neste repositório; consumir os PIRs de `../CTI-pipeline`; PIR só no backlog.
- **Complexidade:** B. **Impacto:** médio–alto (priorização rastreável).

### OP-E3 — PEAK para o hunt individual, MITRE "V" para requisitos
- **Como:** Prepare/Execute/Act; ABLE (Actor opcional, Behavior, Location, Evidence com data component ATT&CK) como seção obrigatória; entregáveis do PEAK como checklist de saída (incidente, documentação, detecção, gaps, novas ideias, readout); filtro por ator que **prioriza e não descarta** TTP.
- **Referências:** T1 P3, P4, P6, P9; HEARTH `PEAK-Template.md` (MIT).
- **Complexidade:** B. **Impacto:** alto.

### OP-E4 — Separar a superfície do hunt
- **Problema:** grande parte da CTI bancária BR (Grandoreiro, Maverick, PixPirate) descreve ameaça ao **cliente**. "Hunt de Grandoreiro" sem a superfície é mal especificado (T1 §1.1.7).
- **Como:** faceta `superfície` (OP-A7) e uma matriz ameaça × superfície (T1 §3.3.3).
- **Dependências:** Q-04 (onde moram os logs do canal digital; hipótese: Datadog/APM).
- **Complexidade:** B. **Impacto:** médio–alto.

### OP-E5 — Fluxo TH → CTI com desfecho datado e handover tipado
- **Como:** o desfecho registra escopo, janela, fontes, data e `válido_até`, e nunca vira "o ator X não está aqui". Sighting no MISP só para positivo validado. Handover tipado para IR, DE, CTI, gestão de vulnerabilidades e monitoramento, com destino e dono.
- **Referências:** TaHiTI §4.3.2, §4.4.2 (T1 P7, P8); OpenCTI `x_opencti_negative` (R2-07); T6 P13.
- **Riscos:** usar o sighting "falso positivo" do MISP para dizer "não observado" seria semanticamente errado (T1 §1.4).
- **Complexidade:** B–M. **Impacto:** alto.

### OP-E6 — Memória entre casos sem viés
- **Problema:** um IOC, ator ou hipótese testada num caso só reaparece se o analista lembrar (L6).
- **Como:** índice de entidades, hipóteses testadas (com escopo e validade) e baselines, gerado dos ledgers dos casos e consultado por tool. O passado entra como "visto em X, com escopo Y, em data Z", nunca como fato atual.
- **Referências:** ATHF LOCK/Keep (R5-13); HEARTH; T1 P7; T8 L-10 (memória envenenada entre casos).
- **Alternativas:** índice gerado dos casos; MISP como único registro; OpenCTI.
- **Complexidade:** M. **Impacto:** médio–alto.
- **Riscos:** contaminação entre casos (TLP diferentes); injeção persistida.

---

## F. Raciocínio e controle de qualidade investigativa

### OP-F1 — Três regras epistêmicas em código
- **Como:** (a) vazio ≠ benigno; (b) veredito sem nenhum pivô executado vira `abstain`; (c) `confirmado` exige fonte fora do corpus investigado (telemetria sozinha chega no máximo a `suspeito`).
- **Referências:** T2 O5; ATH `no_probe_rule.py`, `benign_guard.py`; ATHF `verdicts.py`; ALERT-BENCH (98,6%); Vigil `unmetPredicates` (≥2 sistemas-fonte, valor atestado pelo sensor).
- **Complexidade:** B–M. **Impacto:** **alto**, com base empírica forte.
- **Dependências:** OP-A2, OP-A3, OP-A4.

### OP-F2 — Revisor independente com visão só de evidência
- **Como:** o investigador grava a tese (`thesis{veredito, evidence_ids, confiança}`) antes da revisão. Um contexto novo recebe só o ledger e a tese, sem o raciocínio, e produz objeções tipadas. Ônus de prova assimétrico: descartar como benigno exige evidência afirmativa ou cobertura completa.
- **Referências:** AIDA (F1 0,958 × 0,744, R5-01); Huang et al. (autocorreção intrínseca degrada, R5-12); ALERT-BENCH (Self-Refine corrigiu 16 e quebrou 79); SHERLOCK análise final sem tools; Vigil `critic`.
- **Alternativas:** subagente no mesmo runtime; outro modelo; humano.
- **Complexidade:** M. **Impacto:** alto.
- **Riscos:** custo (o AIDA usou ~34k tokens por alerta); vira teatro se o revisor receber o raciocínio. É a **única especialização de agente com ganho medido** encontrada.

### OP-F3 — Critério de parada epistêmico
- **Como:** parar quando nenhuma hipótese ainda puder ser movida ou após N rodadas sem entidade nova. O que fica abaixo do piso vira backlog. O orçamento é teto de segurança, não alvo.
- **Referências:** defending-code (2 rodadas sem entidade nova); Vigil `termination.ts`; R5-02 e R5-03 (mais rodadas não melhoram).
- **Complexidade:** B (regra na skill) a M (contado em código). **Impacto:** médio.

### OP-F4 — Motor analítico determinístico
- **Como:** funções e tools para stacking/raridade, baseline, beaconing (Bowley + MAD, à moda do RITA), impossible travel, sequência e first-seen, rodando sobre o store local (OP-B1). No SIEM, usar as funções nativas (`window.*`, `geo_distance`, entity graph no YARA-L; New Value, Anomaly, Impossible Travel e Sequence no Datadog). O LLM escolhe a técnica e interpreta o resultado.
- **Referências:** T2 Q2, P12, P13; RITA v5 (R5-17); huntagent `unavailable(ctx)` (R5-16).
- **Riscos:** duas implementações da mesma analítica (local e SIEM) podem divergir.
- **Complexidade:** M–A. **Impacto:** alto.

### OP-F5 — Técnicas estruturadas além da atribuição
- **Como:** ACH como **artefato verificável** (matriz com evidência citada e diagnosticidade calculada), Key Assumptions Check, Indicators & Signposts e gradação Admiralty por evidência, e não só para atribuição.
- **Referências:** T2 §1.1.7; Dhami et al. 2019 (o ritual não basta; o ganho vem do artefato).
- **Complexidade:** B–M. **Impacto:** médio.

---

## G. Relatórios e artefatos

### OP-G1 — Estado estruturado + vistas
- **Problema:** o template é só de IOC e foi abandonado em todos os hunts (T6 §1.1.2). Os 21 tipos de output pedidos se reduzem a **5 artefatos de estado e 4 vistas** (T6 §3.2).
- **Como:** um template de hunt e um de enriquecimento, com seções condicionais por faceta. O resumo executivo é uma projeção do estado, sem nada novo (Zeltser). Seção "não investigado" obrigatória (DFIQ `not_covered`). O gerador pode recusar uma seção, com motivo (PEAK-Assistant).
- **Referências:** T6 P1, P7, P10, P11; Timesketch, Elastic (Markdown de TOML), DeTT&CT.
- **Complexidade:** M. **Impacto:** alto (para auditor, gestor e reuso).
- **Riscos:** um template genérico demais volta a ser ignorado.

### OP-G2 — Vistas geradas
- **Como:** camada do ATT&CK Navigator (`unscored` ≠ 0), grafo de entidades em Mermaid, timeline, matriz fonte × técnica e tabela de vereditos por hipótese, todas geradas do ledger e do `iocs.csv`.
- **Referências:** T6 §1.1.9; Attack Flow CLI; DeTT&CT `navigator_layer.py`; `graph-schema.json` vendorizado.
- **Complexidade:** M. **Impacto:** médio.
- **Riscos:** camada que sugere cobertura inexistente (mitigação: `unscored` ≠ 0).

---

## H. Engenharia de detecção

### OP-H1 — Candidato a detecção como artefato do caso
- **Como:** estados `hunt-query → candidate → tested → review → staged → production → retired`, e o harness só vai até `review`. O manifesto do candidato traz proveniência (caso, `E-xxxx`, hipótese), fidelidade, parâmetros (herdados de `x_mitre_mutable_elements`), fixtures positivos e negativos, o resultado de cada gate, robustez STP e revisor humano. Gate em camadas, do barato ao caro: YAML → `sigma check` → mapeamento estrito de campos → `sigma.matching` sobre fixtures → `verify`/`validation` na API → `test` → FP em baseline.
- **Referências:** T5 P5, P6, P7; ADEF gates, `cd_ready` (R2 P13); D07 (três defeitos sobreviveram a 8 runs verdes); bugs que compilam em `chronicle/detection-rules` (T3 §1.1.9).
- **Alternativas:** Sigma como intermediário (backends frágeis: Datadog arquivado, SecOps preso ao pySigma 1.x); YARA-L e Datadog direto (sem portabilidade, validação só online).
- **Dependências:** `verify`/`test` exigem permissão de **escrita** nos dois SIEMs (T5 §1.1.6). A política de escrita está em Q-06.
- **Complexidade:** M–A. **Impacto:** médio–alto.

---

## I. Avaliação

### OP-I1 — Evaluation harness próprio, em fases
- **Fase 0 (= OP-A1):** gate de caso. Mede o grounding estrutural de todo caso.
- **Fase 1:** replay de enriquecimento com MCP falso, a partir de respostas gravadas de casos concluídos, no molde do `Stub` do `test_dorkctl.py`. Fecha o H-5 (3–5 casos-ouro).
- **Fase 2:** SIEM simulado em DuckDB sobre Parquet, com visões UDM-like e Datadog-like e tools com as assinaturas reais do MCP SecOps. Cenários de ataque, benignos, sósia benigno, telemetria incompleta (`blind`), injeção e dados inconsistentes.
- **Transversais:**
  - isolamento do gabarito em código (SOCBench: walker `GroundTruthLeak`, tokens proibidos, clamp de observação);
  - mutação determinística de nomes, IPs e tempo;
  - braço `no_tools` como controle de contaminação;
  - veredito de 4 valores (PASS / FAIL / NOT-ATTEMPTED / NOT-SCORED);
  - manifesto de reprodutibilidade (SHA de skills, policy, `.mcp.json`, cenário, modelo, CLI);
  - métrica-manchete "ataque fechado como benigno" (Vigil);
  - custo em nível fixo de gasto;
  - runner neutro para os 4 agentes.
- **Referências:** T7 inteiro; Vigil `eval/` (R1-04); Hecate `model-quality-v2.yaml`; ATH holdout pré-registrado.
- **Riscos:** os fixtures vêm de casos TLP:AMBER e **nunca vão para SaaS de eval**; o LLM-as-judge é pouco confiável em correção factual (T7 §1.1.9), então nenhum LLM deve ficar no caminho da medição, inclusive na anotação (ExCyTIn); a fidelidade do SIEM simulado é limitada (YARA-L não roda em DuckDB).
- **Complexidade:** B (F0), M (F1), A (F2). **Impacto:** alto. É o que permite medir ganho real em vez de impressão.

### OP-I2 — Eval de ativação de skills
- **Como:** `evals/cases.jsonl` com `expect_skill`, `also_acceptable` e `trap_for` entre `cti-investigation`, `dork-threat-hunt`, `osint-investigation` e as skills novas.
- **Referências:** secskills (R3-03).
- **Complexidade:** B. **Impacto:** médio. Mede forma sem um modelo "B"; a medição viva exige rodadas manuais.

### OP-I3 — Teste de coerência skill ↔ inventário MCP
- **Como:** cruzar os nomes `servidor.tool` citados nas skills com o `tools/list` real (junto com H-3).
- **Referências:** R3 §1.3.
- **Complexidade:** B. **Impacto:** baixo–médio.

---

## J. Segurança e governança

### OP-J1 — Fechar o gate para tools que não são MCP
- **Problema:** Bash, WebFetch e WebSearch ficam fora do gate nos 4 agentes, e o hook do Claude **falha aberto** (sem `onFailure: "block"`) (T8 L-1, L-2).
- **Como:** matcher `Bash|WebFetch|WebSearch|mcp__.*`, `onFailure: "block"` e o `guard.py` passando a decidir sobre rede e leitura de segredos. Combinar com o sandbox do Claude Code (`network.allowedDomains`, `failIfUnavailable`, `sandbox.credentials`), porque a análise de shell por regex é contornável.
- **Complexidade:** B–M. **Impacto em segurança:** alto.
- **Riscos:** o sandbox não cobre MCP nem hooks; quebra ferramentas que ignoram proxy.

### OP-J2 — Credenciais por servidor e supply chain de MCP
- **Como:** cada servidor recebe só as próprias chaves (`with-env.sh` exporta hoje o `.env` inteiro); versões fixas em `npx`/`uvx`; hash do manifesto `tools/list` (rug pull, tool poisoning).
- **Referências:** T8 L-3, P10; Invariant Labs.
- **Complexidade:** M (o pi e o agy não expandem `${VAR}`). **Impacto em segurança:** alto.

### OP-J3 — Allowlist e limites numéricos na política
- **Problema:** o `guard.py` deixa passar por padrão; um servidor com 70 ou 478 tools que ganha tools novas a cada release passa sem filtro. O `require_args` não limita janela, teto nem chamadas (T3 §1.1.10).
- **Como:** allowlist gerada das *Tool Annotations* (`Read Only Hint`) para servidores de SIEM; limites numéricos e orçamento por caso na política.
- **Riscos:** a anotação é declarada pelo servidor e não prova comportamento.
- **Complexidade:** M. **Impacto:** alto (pré-condição de B2 e B3).

### OP-J4 — Conteúdo não confiável e egress por fase
- **Como:** envelope com nonce (`<untrusted_data id=…>`) em MCP próprio ou via PostToolUse `updatedMCPToolOutput`; quarentena (leitor sem tools que devolve JSON revalidado por código); "modo telemetria" que nega tools de saída enquanto o caso lê dado interno; agregação antes de mostrar o bruto.
- **Referências:** defending-code `untrusted.py`; SHERLOCK `web-search-security.md`; Vigil quarentena; AiSOC corpus de injeção; arXiv 2605.24421 (injeção por campo de log eficaz); H-6.
- **Limite:** nenhuma defesa estrutural impede um log de convencer o modelo de que a atividade é benigna. Isso se contém com evidência e método (OP-F1, OP-F2), não com prompt (T8 §1.1.7).
- **Complexidade:** M. **Impacto:** alto.

### OP-J5 — Credencial de SIEM só de leitura de fato **[depende de Q-02]**
- **Problema:** `roles/chronicle.viewer` inclui `logs.export`, `searchQueries.create/delete`, `dashboards.schedule` e `globalDataAccessScopes.permit`, que passa por cima do Data RBAC (T8 §1.1.4). No Datadog, uma app key sem escopo herda o usuário.
- **Como:** papel custom mínimo + Data RBAC (SecOps); service account + scopes + `mcp_write` desligado (Datadog); um script no `doctor` que lista as permissões efetivas e falha com verbo fora da lista.
- **Complexidade:** B–M (depende do time de IAM). **Impacto em segurança:** alto.

### OP-J6 — Audit de ações do agente e política de dados de SIEM
- **Problema:** não há audit próprio de tool calls; os transcripts ficam em texto claro em `~/.claude/projects/` por 30 dias; `cases/` vai para o GitHub (851 arquivos). Com SIEM, PII de cliente e colaborador passaria por esses três destinos (T8 L-6, L-11). A Resolução CMN 5.274/2025 pede trilha de auditoria fim a fim e retenção segura.
- **Como:** audit tipado (bloqueado ≠ erro), registrado antes do efeito, com hash encadeado e envio para fora do processo; regra de onde dado de SIEM pode morar (fora do git? só agregado? só `ev_ref`?).
- **Dependências:** Q-03 (egress e regulatório) e Q-05 (dado de SIEM no repositório).
- **Complexidade:** M. **Impacto:** alto (condição de entrada no banco).

### OP-J7 — Pseudonimização reversível
- **Como:** hosts, contas e IPs internos viram `HOST-001` no que vai ao modelo; a detokenização acontece na fronteira da query e a reidratação no relatório local. Fail-closed: se o detector cair, mascara.
- **Referências:** SHERLOCK `tokenization.py`, `anonymizer.py` (R1 P12, T8 P9).
- **Complexidade:** M–A. **Impacto:** alto se Q-03 exigir; reduz a capacidade de raciocínio sobre nomes.

---

## K. O que a pesquisa sugere **não** fazer (anti-oportunidades)

| Ideia | Por que não | Fonte |
|---|---|---|
| Multiplicar agentes especializados | Nenhuma divisão mostrou ganho verificável. O ganho do AIDA vem do isolamento do revisor | R2 §1.5, R5-01 |
| Autocrítica no mesmo contexto | Quebra mais acertos do que corrige | R5-01, R5-12 |
| Mais orçamento como estratégia de profundidade | Curva plana na defesa | R5-02, R5-03 |
| Schema canônico completo (OCSF ou UDM) como representação interna | O mapa UDM↔OCSF perde dados; as duas plataformas já normalizam; o harness consulta, não ingere | T4 [REC. PRELIMINAR] |
| Sigma como caminho único para SecOps e Datadog | Backend Datadog arquivado; backend SecOps preso ao pySigma 1.x | T4 §1.1.6, T5 §1.1.4 |
| Usar o MCP local do SecOps como está | Sem read-only, escrita que neutraliza detecção, tenant de terceiro por padrão | T3 §1.1.2, T8 §1.1.5 |
| Retrohunt ou `test_rule` disparados pelo agente sem aprovação | Exigem escrita; geram alertas SOAR; consomem cota do SOC | T3 §1.1.8 |
| Benchmark público como métrica de evolução | Contaminado; não mede hunting em UDM ou Datadog | T7 §1.1.1–2 |
| LLM-as-judge (ou gabarito gerado por LLM) no caminho da medição | Falhas documentadas (ExCyTIn, CTI-REALM); fraco em correção factual | T7 §1.1.3, §1.1.9 |
| Vendorizar `adversarygraph` ou `mukul975` | Licença restritiva; qualidade irregular | R3 [REC. PRELIMINAR] |
| Renomear os skills de dork como "hunting em telemetria" | São outra categoria; misturaria métricas e gates | T1 §1.5 |
| Colar documentação de ATT&CK, Sigma ou LOL\* no prompt | O padrão compilar → consultar já existe localmente e funciona | T5 P1 |
