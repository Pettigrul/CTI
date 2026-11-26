# 01 — Catálogo consolidado de capacidades

> Consolidação dos 22 relatórios da Fase 2. Deduplicação **semântica** (mesma capacidade por
> implementações diferentes é 1 entrada, com as variantes preservadas). Cada entrada: onde
> aparece, maturidade observada, e relevância para o baseline (ver `00-current-architecture.md`).
> Origem marcada [FATO]/[DOC]/[INFER] herdada dos relatórios.

Maturidade (pior caso observado entre as fontes): **Implemented / Partial / Documented Only /
Experimental / Unverified**.

> **[corr-F3 / revisão de evidências F-H1 — HIGH] Qualificador transversal.** Nenhum projeto
> externo foi EXECUTADO (decisão de segurança). Todo "Implemented" de projeto externo abaixo =
> **Implemented-source / Unverified-runtime**: código completo e caminho real por leitura estática,
> SEM prova de execução. "Implemented (baseline)" é exceção: tem arquivo:linha e, em vários casos,
> teste.

---

## A. Orquestração e harness

| ID | Capacidade | Projetos | Maturidade | Relevância ao baseline |
|---|---|---|---|---|
| CAP-01 | **Grafo de execução** (StateGraph: nós + aresta condicional + budget de retry) | B01 (LangGraph, 4 nós, validator→writer ×2), B06 (LangGraph linear + 1 supervisor) | Implemented (B01) | Baseline tem pipeline linear de fases (`run_intel.py`), não grafo. Lacuna real para investigação ramificada |
| CAP-02 | **Plano como artefato tipado de estado** vs plano como prosa do LLM | B01 (plano no state), B04 (plano é CONSTANTE do programa — `STAGES`) | Implemented | Baseline já faz a variante B04 (`FASES_COLETA`). Convergência confirma decisão |
| CAP-03 | **Separação determinístico × probabilístico imposta em CÓDIGO** ("o modelo mede, o código decide") | B04 (recomputa `passed` de `score`; menu fechado; `inspect.signature` descarta arg alucinado), B01 (plano∩allowlist) | Implemented | Baseline pratica (`asm_join` SQL + `ai_relevance` aditivo). Falta formalizar o contrato e aplicar ao campo `acao` (texto livre hoje) |
| CAP-04 | **Critérios de parada determinísticos** (cap de rounds, threshold recomputado, fail-closed, timeout wall-clock, `CancelledError` fora do `except`) | B04 (8 mecanismos), B06 (limite em código vs no prompt) | Implemented | Baseline não tem loop agêntico; relevante se adotar CAP-01 |
| CAP-05 | **Gate de aprovação humana (HITL) real** (interrupt/checkpoint) vs checkbox+feedback | B01 (ausente — só checkbox + 👍/👎), B03/C03 (draft-review, mas NÃO p/ MCP) | Partial/Documented | Baseline: ABSENT (só instrução em NL). Caso SmartRecruta: criação de evento MISP foi gate manual de fato |
| CAP-06 | **Checkpoint / durabilidade / resume** | B01 (ausente: `compile()` sem checkpointer), B04 (resume manual via `start_from`) | Partial/Absent | Baseline tem `run_id` mas estado não é retomável |
| CAP-07 | **Execução em ondas / fan-out-fan-in** (sort topológico, SKIPPED≠FAILED) | B05 (DAG em ondas — porém código morto), B01 (ReAct subgrafo) | Partial | Baseline roda fases sequenciais aditivas |

## B. Ferramentas, MCP e roteamento

| ID | Capacidade | Projetos | Maturidade | Relevância ao baseline |
|---|---|---|---|---|
| CAP-10 | **Autoridade de ferramenta aplicada em código** (interseção plano∩allowlist), não em prompt | B01 (P3), B04 (menu fechado) | Implemented | Baseline confia no modelo p/ seguir a ordem dos fluxos da skill |
| CAP-11 | **Bridge dinâmico protocolo→framework** (descoberta MCP → Pydantic/StructuredTool por request) | B01 (FastMCP→Pydantic) | Implemented | Baseline usa MCP direto no harness Claude Code; sem bridge próprio |
| CAP-12 | **Roteamento NEGATIVO** (`Do not use when:` como contrato de ativação) | A04, A06, A01, A05 (4 relatórios) | Implemented (padrão) | **Aplicação mais direta**: skill monolítica de 125 ln sem critério negativo |
| CAP-13 | **MISP MCP read-only por construção** (classe de bug "sucesso sem persistência" inalcançável) | C02 (14 tools), C04 (26), C07 (9) — **todos read-only** | Implemented | **Corrige o P0**: MCP vendorizado tem 27 tools com `delete_user`/`delete_event` |
| CAP-14 | **Governança de escrita destrutiva** (`destructiveHint`, consentimento idempotente por `request_id`, denylist de arquivo-credencial) | C01 (VirusTotal oficial) | Implemented | Baseline: escrita MISP sem gate. Padrão aplicável ao caminho de escrita separado |
| CAP-15 | **Agregador multi-fonte com falha EXPLÍCITA por fonte** + schema canônico | C06 (corrige), C05 (falha SILENCIOSA — anti-padrão), A01 (P5) | Implemented (C06) | Baseline já faz: `v_saude_fontes`, fonte vazia registrada (`run_intel.py:82`). Convergência confirma |
| CAP-16 | **Poller + cache local (SQLite/FTS)** desacoplando lookup da disponibilidade da API | C06 | Implemented | Baseline coleta sob demanda; cache local reduz rate-limit e dependência |
| CAP-17 | **Revalidação periódica do inventário de dependências externas** (endpoint vivo? deprecado? preço mudou?) | A01 (P6) | Implemented (padrão) | Baseline sofreu o modo de falha (Hybrid Analysis 410 nesta sessão). Sem mecanismo de detecção |

## C. Dados, grafo e conhecimento

| ID | Capacidade | Projetos | Maturidade | Relevância ao baseline |
|---|---|---|---|---|
| CAP-20 | **Grafo de dois níveis**: bundle STIX imutável por documento + grafo canônico cross-documento (ligados por `APPEARS_IN`) | B02 | Documented Only | **Encaixe quase exato** com `cti.events`(append) + `cti.observables`(estado) + `cti.reports`+`cti.entities` |
| CAP-21 | **Aresta tipada por epistemologia**: `OBSERVED_REL` vs `INFERRED_REL` + confiança; default `include_inferred=false`, `min_confidence=0.7` | B02, B03 | Documented Only | `cti.relationships` já tem `confidence`+`fonte` — meio caminho. Falta o TIPO e o default conservador |
| CAP-22 | **Entity resolution / MERGE idempotente + resolução de alias** | B01 (STIX→Neo4j MERGE por alias), B02 | Implemented (B01) | **Resolve o "grafo sem arestas" do baseline**: `_stix_rel` é coletado e descartado; falta o despacho + resolução STIX-ID→ID local |
| CAP-23 | **Decay de IOC por meia-vida, calculado na LEITURA; retirement condicionado a hit** (`should_retire` se `hit_count==0`; `UNDER_REVIEW` após >3 FP) | A03 (skill irmã) | Implemented | **Preenche lacuna PLANNED**: `decay_days` do baseline é config sem código |
| CAP-24 | **Dedup como MERGE, não filtro** (saída mais rica: sources/occurrences/first_seen=min/last_seen=max) | A03 (P5) | Documented | Baseline já faz dedup por hash semântico com `n_sightings`/`n_fontes`. Convergência confirma |
| CAP-25 | **Export STIX 2.1 com `object_marking_refs` (TLP) OBRIGATÓRIO no serializador** | A03 (export sem marking — anti-padrão), B02 (produz 2.1 válido), C01 | Partial | Baseline: export STIX é PLANNED; já tem campo `tlp`. Padrão: TLP como parâmetro validado |
| CAP-26 | **ATT&CK resiliente à reestruturação do upstream** (derivar tática de `kill_chain_phases`, não cravar nome) | — (baseline já faz; A02/A04/A06 cravam e quebram) | Implemented (baseline) | **Baseline À FRENTE**: `defense-evasion` não existe mais; projetos que cravam quebram em silêncio |
| CAP-27 | **Hybrid RAG real (split semântico+lexical + RRF)** | B01 (tem split, FALTA RRF), A05 (tabela+scorer) | Partial | Baseline: ABSENT (sem RAG). Só relevante se houver corpus a recuperar |

## D. Qualidade, avaliação e segurança

| ID | Capacidade | Projetos | Maturidade | Relevância ao baseline |
|---|---|---|---|---|
| CAP-30 | **Eval de TRAJETÓRIA de agente** (checkpoints sobre sequência de ToolSteps, não resposta final) | D02 (SABER, ToolStep), D01 (CTI-REALM, 5 checkpoints) | Implemented | **Categoria certa** p/ avaliar a skill que roteia ~130 tools. Baseline: zero evals |
| CAP-31 | **LLM-as-judge CALIBRADO** (medir bias/MAE/Pearson do juiz vs oráculo humano; pinar grader) | D01 (C4-Sigma r=0.87, C0 r=0.48), D02 | Implemented | Aplicável à saída `{score,justificativa,acao}` do `ai_relevance` |
| CAP-32 | **Determinístico-first no scoring** (gate determinístico antes do LLM-judge; F1/Jaccard onde dá) | D01, D02 | Implemented | Casa com a filosofia do baseline (SQL decide, LLM anota) |
| CAP-33 | **Grounding anti-alucinação** (verificar que o reportado veio de output REAL de tool; senão F1=0) | D02 (`verify_results_from_tool`), D01 | Implemented | Baseline: `motivo` determinístico cobre correlação; saída do LLM não é verificada |
| CAP-34 | **Dataset público de referência** (CTI-Bench/CTI-ATE: 60 reg, métricas recomputadas) | B06 | Implemented | Fonte de dados para a estratégia de evals. Par macro/micro-F1 detecta over-prediction |
| CAP-35 | **Validação de skill por linter em CI** (frontmatter, ordem de seções, ID MITRE) | A05, A06 | Implemented | Baseline: zero validação de skill. **MAS** valida forma, não sentido (CV-2/CV-7) |
| CAP-36 | **Integridade referencial em CI** (o import existe? o link resolve? o ID é válido na FONTE?) | A06 (ausente→48% importam módulo inexistente), A04 (P4) | Documented (lição) | Complemento obrigatório de CAP-35 — a lição do CV-7 |
| CAP-37 | **Read-after-write / contract test (`create_autospec`)** — mock prova invocação, não efeito | C02, C04 (bug mascarado por mock — ambos [FATO]) | Implemented (lição) | Baseline teve o bug (`add_attribute` sem persistir); já corrigido com round-trip |
| CAP-38 | **Redução de superfície > detector de injection** (read-only + gate humano + proveniência; detector heurístico só como tripwire de log) | C08 (prova por absurdo), C02/C03 | Implemented (lição) | Baseline: prompt injection ABSENT. Esta é a direção certa, não um filtro regex |
| CAP-39 | **Publicar o que NÃO é medido** (`not measured` explícito) | A04 (P6), B03 | Documented | Baseline sem métrica de qualidade; declarar a ausência |
| CAP-40 | **Detecção de contradição entre fornecedores** (schema que obriga agreements/contradictions/gaps com citação) | B03 | Documented | Validado na prática no caso SmartRecruta (ASN OTX × 4 fontes). Hipótese §9 da missão |

## E. Padrões de confiança/proveniência (transversais)

| ID | Capacidade | Projetos | Maturidade | Relevância ao baseline |
|---|---|---|---|---|
| CAP-50 | **Campo de confiança/modo que É LIDO por um consumidor** (vs emitido e ignorado) | baseline (`via_fallback` lido, alarma >30%); B01/B04/A02 (emitido e NUNCA lido — anti-padrão) | Implemented (baseline) | **Baseline À FRENTE** (CV-11). [corr-F3] Nuance: leitura AGREGADA por rodada (`ai_relevance.py:195-197`), não gate por decisão individual. Corolário: campo que ninguém lê simula tratamento |
| CAP-51 | **Proveniência por construção** (evidência derivada do pareamento tool_call↔ToolMessage) | B01 (P6) | Implemented | Baseline: `motivo` auditável na correlação. Falta no lado agêntico (skill não registra trajetória) |
| CAP-52 | **Confiança por concordância de métodos independentes** (regex∧LLM=High; só LLM=Medium; só regex=Low) | B02 | Documented | **Encaixe forte**: baseline tem SQL determinístico + LLM separados, sem regra de concordância entre eles |
| CAP-53 | **Tiers de confiança por classe de fonte** + "resultado vazio é inteligência" | A01 (P4/P5) | Implemented (padrão) | Baseline já faz "vazio é inteligência" (`run_intel.py:82`); falta tier por classe de fonte |

---

## Capacidades em que o BASELINE já está igual ou à frente (não reabrir)

- CAP-26 ATT&CK resiliente · CAP-50 confiança lida · CAP-15/CAP-24/CAP-53 (parcial) "vazio é sinal" + dedup como merge.
- Disciplina de LLM aditivo que nunca filtra (invariante do `ai_relevance`) — nenhum projeto externo a supera; vários a violam (B01 veredito sobre mock).

## Anti-padrões catalogados (o que NÃO fazer)

- AP-1 **Script por skill gerado em lote sem teste** (A03 809/818, A05 118/118) — CV-5.
- AP-2 **Extração de IOC por regex sem refang/validação** (A03, A05) — CV-6. Alerta direto para `ai_extract` (PLANNED).
- AP-3 **Composição de skills declarada sem mecanismo** (A04: 3 superfícies discordam) — CV-8.
- AP-4 **`except Exception` largo escondendo erro de programação** (B05: 8 meses degradado) — CV-13.
- AP-5 **Flag de honestidade não lida** (B01 `mode`, B04 `confidence`, A02 `confidence`) — CV-11.
- AP-6 **Detector de injection da categoria errada vendido como defesa** (C08) — CV-15.
- AP-7 **Métrica publicada divergente da evidência versionada** (B02 ~85% × F1 0,09-0,15) — CV-10. [corr-F3] Não reconciliado ≠ desonesto: possível diferença de protocolo de matching; tese reconciliadora em 404.
- AP-8 **Teste mockado que mascara bug de contrato** (C02, C04) — CV-16.
