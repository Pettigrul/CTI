# T6 — Relatórios, artefatos investigativos, evidência, rastreabilidade e visualização (R9)

Data: 2026-11-27 · Pesquisador R9 · Etapa: Discovery & Deep Research (não decide arquitetura)

Convenções: rótulos do briefing (`[FATO]`, `[DOC]`, `[EXTERNO]`, `[INFERÊNCIA]`, `[HIPÓTESE]`,
`[OPORTUNIDADE]`, `[REC. PRELIMINAR]`) e classes de capacidade (IMPLEMENTED, PARTIAL, DOCUMENTED
ONLY, EXPERIMENTAL, UNVERIFIED). Caminhos de repositórios externos são relativos à raiz do
repositório citado; caminhos do harness são relativos a `/home/pettigrul/projetos/CTI`. Os casos reais
foram lidos **só em estrutura e formato**: nenhum IOC, nome, domínio ou slug de caso aparece aqui. Os
três casos de hunt de 2026-11-07 são chamados H1, H2 e H3; os três casos legados, L1, L2 e L3.

---

## 1. Síntese para consolidação

### 1.1 Os achados que mais importam

1. **O harness já produz evidência íntegra, mas o relatório não a usa.** `[FATO]` Nos três casos de hunt
   (H1–H3), o `evidence-log.md` tem 209 linhas com ID único, e as 195 que têm hash SHA-256 conferem
   byte a byte com o artefato em disco (195/195, recalculei). Mas os três `relatorio.md` citam
   **zero** IDs `E-NNNN`. A cadeia evidência → afirmação existe só na cabeça de quem escreveu. A regra
   "cada afirmação aponta para uma evidência" (`AGENTS.md`, critério de `concluido`) não é verificada
   pelo `cases.py check` (`scripts/cases.py:117-166` só testa frontmatter, seções, cabeçalho do log,
   colunas do CSV e segredos). É a lacuna mais barata de fechar e a de maior efeito.
2. **O template de relatório não cabe em hunt, e os analistas já o abandonaram.** `[FATO]`
   `templates/case/relatorio.md` é um relatório de enriquecimento de IOC (tabela "IOCs analisados").
   Nenhum dos três relatórios de hunt segue as suas 5 seções; cada um inventou a sua estrutura (8, 10 e
   9 seções de nível 2). Os três, porém, convergiram sozinhos para o que a literatura pede: conclusão
   no topo, escopo, achados por classe, descartados, lacunas/limites e, em um deles, "hipóteses
   avaliadas". `[INFERÊNCIA]` Mesmo padrão de B05 na pesquisa anterior ("template drift under
   maturation", `threat-hunting-benchmark/projects/B05.md:294`): o template é que está errado.
3. **Há três vocabulários de confiança e três formatos de relatório no mesmo harness.** `[FATO]`
   `AGENTS.md` usa Confirmado/Provável/Não verificado; `osint-investigation/SKILL.md:53` usa
   Confirmed/Probable/Unverified/Inferred/Speculative; `google-dorking/references/handling.md:22-28`
   usa confirmado/provável/não verificado/descartado/pendente. Os formatos de relatório estão em
   `templates/case/relatorio.md`, `cti-investigation/SKILL.md:118-125` e `handling.md:50-55`, além dos
   7 templates vendorizados em `vendor/osint-agent-skills/templates/reports/`. Um gate programático
   precisa de um vocabulário só.
4. **O padrão profissional dominante é "estado estruturado + vistas", não "um template por tipo".**
   `[FATO]` Timesketch guarda pergunta → abordagem → buscas → conclusão com ponteiros, e a *story* é
   uma vista que embute esses objetos (`timesketch/models/sketch.py:588-966`;
   `timesketch/lib/stories/interface.py:61-99`); Zeltser deriva o brief do relatório seção a seção;
   Elastic gera Markdown de TOML; DeTT&CT gera camadas do Navigator de YAML. `[INFERÊNCIA]` Os 21
   tipos pedidos reduzem-se a 5 artefatos de estado e 4 vistas (§3.2).
5. **Os modelos maduros separam observado de interpretado no esquema, não na prosa.** `[FATO]` STIX
   2.1 separa `observed-data` (o que foi visto, com `first_observed`/`last_observed`/
   `number_observed`) de `sighting` (a afirmação "X foi visto em Y"), de `note` (texto do analista) e
   de `opinion` (concordância graduada); CASE separa `InvestigativeAction` de `ProvenanceRecord` e
   declara a proveniência de "observations ... or interpretations" (`ontology/investigation/
   investigation.ttl:191-215`); Timesketch marca `automated` em cada conclusão; IRIS guarda input e
   output de cada passo e chamada de tool de seus fluxos de IA, sem edição pela API
   (`source/app/models/ai_workflows.py:20-40`). O harness tem essa separação em um ponto só:
   `results.jsonl` (observado) versus `triage.jsonl` (interpretado) do `dorkctl`.
6. **Ninguém, em nenhuma referência lida, implementa um verificador determinístico de grounding de
   afirmações no relatório.** `[FATO]` O mais próximo é a "Rule 10. Self-audit before finalizing" de
   `vendor/osint-agent-skills/ethics/anti-hallucination.md:133-145`, que é instrução em prosa para o
   LLM (DOCUMENTED ONLY), e os casos H1–H3 mostram que ela não foi aplicada. Timesketch e IRIS ligam
   conclusões a evidências por chave estrangeira, mas não testam o texto livre. `[OPORTUNIDADE]` Um
   checker de integridade referencial (toda afirmação rotulada cita um ID que existe, e o ID tem hash
   que confere) é ~100 linhas de stdlib e se encaixa no `cases.py check` (§3.3.6).
7. **"Não avaliado" precisa ser um valor distinto de "zero", e os bons formatos fazem isso.** `[FATO]`
   No ATT&CK Navigator, técnica sem `score` é *unscored* e fica sem cor, diferente de `score: 0`
   (`layers/spec/v4.5/layerformat.md`). DeTT&CT usa `-1` para "nenhuma detecção" e `0` para
   "forense/contexto" com `score_logbook` datado. DFIQ declara por abordagem `notes.covered` e
   `notes.not_covered` (`tests/test_data/dfiq/questions/Q1001.yaml`). TaHiTI diz que a ausência de
   sinais não valida hipótese de ausência (p. 23). O veredito do Threat Hunt Agent do Google SecOps
   (`Substantial Evidence` / `Evidence Found` / `Threat Not Found`, release note de 2026-08-03) não tem
   valor para "não testado" ou "sem visibilidade". `[INFERÊNCIA]` Esse é um contraexemplo útil: um
   veredito ternário que confunde ausência de ameaça com ausência de dado.
8. **O ledger atual é append-only por convenção, mas o armazenamento de artefatos não é.** `[FATO]`
   `dorkctl.py:376-381` numera `E-NNNN` contando linhas (não é seguro com dois escritores) e
   `dorkctl.py:452-457` grava `raw/<qid>.json` com `O_TRUNC`. Hoje o `completed.txt` impede reexecutar
   um `qid` já feito (`dorkctl.py:391-421`), então a sobrescrita só ocorre se esse arquivo for editado
   ou se um plano novo reutilizar IDs; nesse caso a linha antiga fica com um hash que não confere mais
   `[INFERÊNCIA]`. As falhas de execução vão para `summary["failed"]` (`dorkctl.py:440-450`), não
   para o ledger. O template
   vendorizado tinha "Retraction rows" e coluna "Notes"
   (`vendor/osint-agent-skills/templates/evidence/evidence-log.md:48-56`), que o harness não herdou.
9. **Visualização útil é gerada do estado, nunca desenhada.** `[FATO]` Attack Flow valida o JSON e
   exporta Graphviz, Mermaid e matriz (`src/attack_flow/cli.py:54-157`); DeTT&CT emite camadas do
   Navigator (`navigator_layer.py`); o osint vendorizado tem `graph-schema.json` com `confidence`
   obrigatório em nó e aresta. `[INFERÊNCIA]` Para o harness, cinco vistas cobrem quase todas as
   perguntas: grafo de entidades (Mermaid), timeline (Mermaid ou tabela), camada Navigator (JSON),
   matriz de cobertura fonte × técnica (tabela ou Vega-Lite) e tabela de vereditos por hipótese.
10. **O execution record já é recurso de produto em DFIR.** `[FATO]` IRIS (`ai_workflows.py`, develop,
    2026-10) guarda snapshot da definição, input/output por passo, argumentos/resultado/usuário por
    tool call e cada chamada de LLM; escrita fora da allowlist vira `AiSuggestion` aceita pelo analista.
    É o registro que `08-hunting-lifecycle-assessment.md:233` pedia.

### 1.2 Padrões reutilizáveis (independentes de produto)

| # | Padrão | Fonte | Como reimplementar no harness |
|---|---|---|---|
| P1 | **Estado estruturado, relatório como vista** | Timesketch, Elastic, DeTT&CT, Zeltser | `case.json`/`ledger.jsonl` como fonte; `relatorio.md` gerado ou validado contra ele |
| P2 | **Ledger append-only com correção por linha nova** | osint vendorizado (retraction rows), CASE `wasDerivedFrom` | nunca editar linha; `supersedes: E-0007` |
| P3 | **Artefato endereçado por conteúdo** | prática comum; IRIS `file_hash` | `raw/sha256/<hash>.json` em vez de `raw/<qid>.json`; o nome é o hash |
| P4 | **Query record com parâmetros e janela** | Timesketch `SearchHistory` (query_string, filter, dsl, result_count, time, parent_id) | registro por execução, com `parent` para a árvore de pivôs |
| P5 | **Observação ≠ afirmação ≠ opinião** | STIX observed-data / sighting / note / opinion | três tipos de registro distintos, nunca um campo "resumo" livre |
| P6 | **Conclusão com ponteiros e flag `automated`** | Timesketch `InvestigativeQuestionConclusion` | `finding{evidence_refs[], produced_by: agent|human, reviewed_by}` |
| P7 | **Cobertura declarada por abordagem** | DFIQ `covered`/`not_covered` | `plan.steps[].not_covered[]` obrigatório, vira seção "não investigado" |
| P8 | **Unscored ≠ 0** | Navigator, DeTT&CT | campo ausente = não avaliado; `0` só com evidência |
| P9 | **Veredito com estado de não teste** | pesquisa anterior (A04, B03), TaHiTI, contraexemplo SecOps | `supported / refuted / inconclusive / not_tested`, e `refuted` exige visibilidade comprovada |
| P10 | **Abstenção explícita do gerador** | PEAK-Assistant ("Could not create a hunt plan" + razões) | o agente pode recusar uma seção, com motivo, em vez de preenchê-la |
| P11 | **Brief derivado, não reescrito** | Zeltser (brief ← seções do report) | executivo = projeção de campos do estado; nada novo entra no executivo |
| P12 | **Escrita sugerida, aceita por humano** | IRIS `AiSuggestion` | gravação no MISP como sugestão com evidência anexa, aceita pelo analista |
| P13 | **Handover tipado** | TaHiTI (IR, monitoração, CTI, vulnerabilidades, outros), PEAK deliverables | seção de saídas com destino e dono, não "ações recomendadas" genéricas |
| P14 | **Histórico de score datado** | DeTT&CT `score_logbook` | cobertura com data e comentário, reavaliável |

### 1.3 Lacunas comprovadas do harness atual

| Lacuna | Evidência | Rótulo |
|---|---|---|
| Relatório não cita evidência | 0 `E-NNNN` em 3 relatórios de hunt; 209 linhas de ledger disponíveis | `[FATO]` |
| `check` não testa grounding | `scripts/cases.py:117-166` | `[FATO]` |
| Template só de IOC | `templates/case/relatorio.md:13-14` (tabela "IOCs analisados") | `[FATO]` |
| Sem campo de hipótese estruturada, plano, query record ou veredito por hipótese | `templates/case/case.md` tem só "Pergunta / hipótese" em prosa | `[FATO]` |
| Vocabulários de confiança divergentes | `AGENTS.md`; `osint-investigation/SKILL.md:53`; `handling.md:22-28` | `[FATO]` |
| Ledger sem ID seguro, sem cadeia, com artefato regravável | `dorkctl.py:376-381`, `:452-457` | `[FATO]` |
| Falhas fora do ledger | `dorkctl.py:440-450` | `[FATO]` |
| Casos legados fora do formato | L1–L3: 3 de 6 casos sem `evidence-log.md`; dois com `relatorio-cti.md`; um com 451 JSONs em `evidencias/` sem ledger | `[FATO]` |
| Sem vista gerada (grafo, timeline, ATT&CK) nem relatório de cobertura | nenhum gerador em `scripts/`; só o Mermaid vendorizado citado em `osint-investigation/SKILL.md:55` | `[FATO]` |

### 1.4 Oportunidades (com trade-off)

- `[OPORTUNIDADE]` **Checker de grounding no `cases.py check`** (§3.3.6). Ganho: fecha o critério de
  `concluido` que hoje é só declarado. Custo: baixo. Risco: falso senso de segurança, já que checa
  referência, não suporte semântico; mitigação: amostragem humana de "a evidência sustenta a frase".
- `[OPORTUNIDADE]` **`ledger.jsonl` ao lado do `evidence-log.md`** (o Markdown vira vista gerada).
  Ganho: query record, separação observado/interpretado, reexecução. Custo: migrar `dorkctl` e as
  skills. Trade-off: JSONL é pior para leitura humana direta; por isso o Markdown continua, gerado.
- `[OPORTUNIDADE]` **Um template de relatório de hunt, um de enriquecimento, e o resto como vistas**
  (§3.2). Ganho: menos templates, menos invenção. Risco: um template genérico demais que volte a ser
  ignorado; mitigação: seções condicionais por `tipo`.
- `[OPORTUNIDADE]` **Gerar camada ATT&CK Navigator e grafo Mermaid a partir de `iocs.csv` +
  ledger.** Ganho: vista para gestor e detection engineer sem retrabalho. Custo: médio. Risco:
  camada que sugere cobertura que não existe; mitigação: P8 (unscored ≠ 0).
- `[OPORTUNIDADE]` **Vocabulário único de confiança e de veredito em um arquivo só** (por exemplo
  `templates/case/vocab.json`), lido pelo `check` e citado pelas skills.
- `[REC. PRELIMINAR]` Antes de qualquer modelo de dados novo, fechar o item 1: fazer o relatório
  citar `E-NNNN` e o `check` recusar `concluido` com afirmação rotulada sem ID. É a mudança com
  maior razão benefício/custo que esta pesquisa encontrou, e não depende de SIEM.

---

## 2. Entradas de catálogo

### R9-01 — PEAK (Cisco Talos / ex-Splunk SURGe)
- Metodologia + repositório de hunts + assistente · https://github.com/Cisco-Talos/PEAK (`splunk/PEAK` redireciona) · ok · Apache-2.0 · push 2026-08-09, último commit em `main` 2024-02-15 (`6c8e88b5`). Companheiro: https://github.com/Cisco-Talos/PEAK-Assistant · ok · MIT · `dfabbb0` 2026-06-01.
- Finalidade: estruturar hunts em Prepare/Execute/Act com três tipos (hipótese, baseline, M-ATH).
- Maturidade: framework estável e citado; o repositório `PEAK` é um punhado de hunts M-ATH em notebooks, sem template de relatório. O PEAK-Assistant é código ativo (testes, avaliadores).
- Funcionalidades verificadas:
  - Hunts por diretório com README (`dictionary_dga_classifier/`, `similarity_comp_via_euclidean_distance/`, `hunting_cryptominers/`, `text_vectorization_of_user_agent_strings/`) — IMPLEMENTED `[FATO]`.
  - Template de relatório ou "hunt record" no repositório — **ausente** `[FATO]` (árvore completa listada).
  - Entregáveis de um hunt (blog "Key Threat Hunting Deliverables with PEAK", Sydney Marrone, 2023-08-25): Security Incidents, Hunt Documentation (o que, por que, achados, queries, resultados, screenshots, resumo executivo com hipótese provada/refutada, artigo de KB), New and Improved Detections, Gaps and Risks, Hunt Ideas (backlog contra scope creep), Stakeholder Reports and Briefings — DOCUMENTED ONLY `[DOC]`.
  - Plano de hunt gerado com seções fixas "Hypothesis", "Recommended Time Frame", "ABLE Table" (Actor, Behavior, Location, Evidence), "Data", "Hunt Procedure", e abstenção "Could not create a hunt plan" com lista de razões (`peak_assistant/planning_assistant/__init__.py:95-145`) — IMPLEMENTED `[FATO]`.
  - Avaliador de conformidade do plano a seções obrigatórias (`evaluations/hunt-plan-eval/hunt_plan_evaluator.py:57-58`, `REQUIRED_SECTIONS`) com extração de seção por LLM (`:224-270`) — IMPLEMENTED `[FATO]`.
- Arquivos relevantes: os citados acima; `evaluations/hypothesis-eval/`.
- Padrões identificados: ABLE como esqueleto do plano; abstenção como saída legítima; avaliação de conformidade de template; entregáveis como lista de destinos (P13).
- Pontos fortes: a lista de entregáveis trata "gaps and risks" e "hunt ideas" como produto, não resto.
- Limitações: nenhum formato de execução ou resultado; a conformidade do plano é checada por LLM, não por parser.
- Aplicabilidade: ABLE serve de esqueleto para `plan` (§3.3); os 6 entregáveis cobrem a seção "Saídas" do relatório de hunt. O avaliador mostra que checar seções é fácil; checar suporte é o difícil.
- Cobertura: árvore completa do PEAK lida; PEAK-Assistant lido no planejador e no avaliador de plano; ebook PEAK é *gated* e não foi lido.

### R9-02 — TaHiTI (FI-ISAC NL, setor financeiro holandês)
- Metodologia (PDF) · https://www.betaalvereniging.nl/wp-content/uploads/DEF-TaHiTI-Threat-Hunting-Methodology.pdf · ok (o espelho `nvb.nl` deu 404) · CC (declarado no documento) · Versão 1.0, 2018-12-17.
- Finalidade: hunting integrado a CTI, feito por bancos para bancos. É a referência de domínio mais próxima do harness.
- Maturidade: estável, sem revisão desde 2018; o "MaGMa for threat hunting" é planilha.
- Funcionalidades verificadas (texto extraído com `pdftotext`):
  - Três fases (Initiate, Hunt, Finalize) e seis passos: trigger, investigation abstract, define/refine, execute, document findings, update backlog / handover — DOCUMENTED ONLY `[DOC]` (pp. 19-29).
  - *Investigation abstract* com Date, Initial hypothesis, Trigger (com referência anexada), Hunt priority (p. 21); enriquecido com MITRE reference, Threat intelligence (atores, capacidade, motivação), Hunt classification, Required resources, Refined hypothesis (p. 22) — DOCUMENTED ONLY.
  - Annex A "Hunting investigation template" com campos `Date`, `Created By`, `Last execution date`, `(Initial) Hypothesis`, `Hypothesis status <Initial / refined>`, `Trigger`, `Reference`, `Priority`, `MITRE Reference`, `Possible actors`, `Possible motivations`, `Other TTPs`, `Active campaign?`, `Actor capability`, `Classification`, `Estimated resources` (p. 36) — DOCUMENTED ONLY `[DOC]`.
  - Document findings: resultados, conclusões, recomendações (prevenção, logging, casos de uso de monitoração, processo) e seção obrigatória de lições aprendidas; disseminação *need-to-know* (p. 27) `[DOC]`.
  - Update backlog: "execution data of the hunt and the follow-up", para decidir se a mesma hipótese merece novo hunt (p. 28) `[DOC]`.
  - Handover tipado para incident response, security monitoring, threat intelligence, vulnerability management e outros (pp. 28-29) `[DOC]`.
  - Testabilidade: hipótese de ausência ("attackers are removing evidence") é intestável; se os sinais não aparecem, "the hypothesis can still not be validated" (p. 23) `[DOC]`.
  - Métricas de valor: dwell time, incidentes gerados, casos de uso criados/atualizados, CTI nova, vulnerabilidades, visibilidade e fontes ganhas (p. 30) `[DOC]`.
- Padrões: abstract → investigação (o mesmo objeto amadurece); `Hypothesis status`; `Last execution date` (retenção); handover tipado.
- Pontos fortes: escrito para o setor financeiro; trata o backlog e a retenção como parte do ciclo; separa "não encontrei" de "refutei".
- Limitações: nenhum formato de execução, query ou evidência; o template só cobre a abertura do hunt.
- Aplicabilidade: alta. O Annex A é quase o frontmatter que falta no `case.md` de tipo `hunt`; `Last execution date` e "execution data" respondem à lacuna de retenção da pesquisa anterior (`08-hunting-lifecycle-assessment.md:322-325` e `:319`).
- Cobertura: lido a fundo nas seções de processo, template e métricas; seção de técnicas de análise só passada.

### R9-03 — OTRF ThreatHunter-Playbook (delta sobre A01/A02)
- Metodologia + notebooks + skills · https://github.com/OTRF/ThreatHunter-Playbook · ok · MIT · `main` em `d310f388` (2026-01-12).
- Delta desde 2026-10-13: **nenhum commit novo** em `main` `[FATO]` (HEAD continua `d310f388`, o mesmo citado em `threat-hunting-benchmark/reviews/evidence-review.md:138`). A API hoje informa `default_branch: master`, enquanto A02 e o Evidence Reviewer registraram `main` como padrão; `master` está parado em 2025-12-30. Não verifiquei se houve troca de branch padrão ou erro de registro anterior: UNVERIFIED. Branches `THP2.0` e `otrd` existem e não foram lidas.
- O que A01 já respondeu e continua válido: Execute e Report não têm implementação nem template de hunt executado (`threat-hunting-benchmark/projects/A01.md:228-234`); a distinção *Gaps* × *Assumptions* do template de data source (`A01.md:320-322`).
- O que A01 não respondeu, para esta frente: o notebook de 2017-2022 é um **relatório reprodutível** (narrativa + analytic + dataset pré-gravado), mas reproduz a *detecção* num dataset de laboratório, não a *investigação* num ambiente real `[INFERÊNCIA]`. Serve de modelo para o "detection engineering package" (§3.2), não para o relatório de hunt.
- Cobertura: delta por API; conteúdo herdado de A01/A02.

### R9-04 — Elastic detection-rules `hunting/` (delta sobre D04)
- Corpus de hunts · https://github.com/elastic/detection-rules · ok · ELv2 · push 2026-11-27.
- Delta desde 2026-10-13: um commit em `hunting/` (2026-11-03, "[Rule Tuning] Network Packet Capture v2 Support (#7132)") `[FATO]`. O dataclass `Hunt` continua com 11 campos e sem nenhum campo de execução, resultado ou desfecho (`hunting/definitions.py:20-34`) `[FATO]`.
- O que interessa a T6: o padrão TOML → Markdown gerado (`hunting/markdown.py`, prior D04) é a forma mais simples de "estado + vista" do corpus; o hunt da Elastic é uma **receita**, não um **registro** `[INFERÊNCIA]`.
- Cobertura: delta por API.

### R9-05 — The DFIR Report (estrutura de relatório)
- Publicação · https://thedfirreport.com/ · ok · proprietário · relatório mais recente na home: 2026-08-24.
- Finalidade: relatório público de intrusão, referência de formato para relatório de incidente/campanha.
- Estrutura verificada (relatório de 2026-06-29): Key Takeaways, Case Summary, Analysts, uma seção por tática ATT&CK (Initial Access → Impact), Timeline (imagem), Diamond Model (imagem), Indicators (Atomic / Computed), Detections (Network com IDs ET, Sigma com IDs, YARA), MITRE ATT&CK (lista de IDs) `[FATO]` (página lida).
- Padrões: corpo organizado por tática; indicadores separados em atômicos e calculados; detecção entregue com o relatório; autoria e revisão nomeadas.
- Limitações: timeline e Diamond Model como imagem (não reutilizáveis); confiança só em linguagem ("likely", "high-confidence match"), sem escala `[FATO]`.
- Aplicabilidade: modelo para o relatório de incidente e de campanha; a seção "Detections" é o "detection engineering package" acoplado. O harness pode fazer melhor gerando timeline e matriz a partir de dados.
- Cobertura: um relatório lido em estrutura.

### R9-06 — SANS / Lenny Zeltser (templates de relatório)
- Templates · https://zeltser.com/cyber-threat-intel-report-template e `.../media/archive/incident-response-brief-template.md` · ok (o PDF antigo de 2015 deu 404) · CC BY 4.0 · sem data no arquivo.
- **Substituto rotulado:** o material de FOR508 e um "SANS hunt report template" oficial não foram encontrados publicamente; o FOR508 é material de curso proprietário. Zeltser é instrutor sênior do SANS, mas os templates são dele, não do SANS.
- Funcionalidades verificadas `[DOC]`:
  - CTI report: Executive Summary/Key Findings, Actor Snapshot, Methodology (Collection, Analytic Techniques, Confidence and Likelihood), Activity Overview, Representative Adversary Techniques, IOCs, Defensive Implications (Defensive Measures, Detection Engineering Content, Vendor Detection Coverage), Attribution Analysis, Anticipated Activity, Strategic Analysis (opcional), Competing Hypotheses (opcional), About this Report / Report Changelog.
  - Confiança high/moderate/low conforme ICD-203, **separada** de probabilidade (escala de 7 níveis só para afirmações sobre o futuro; para o passado, "Not assessed"). Sinais de atribuição que vêm de uma fonte só não contam como suporte independente. "Collection" nomeia o que não pôde ser observado.
  - IR brief: Bottom Line, Quick Facts, What's at Stake?, Response Actions, **What We Don't Know**, More Information; cada seção derivada de uma seção nomeada do relatório completo; estado Preliminary/Final.
- Padrões: P11 (brief derivado); seções opcionais marcadas como opcionais; changelog do relatório; "What We Don't Know" como seção de primeira classe.
- Aplicabilidade: alta para o executive summary e para separar confiança de probabilidade, que o harness hoje mistura no rótulo "Provável".
- Cobertura: dois templates lidos; o template de IR completo não foi lido.

### R9-07 — Timesketch (+ DFIQ)
- Plataforma de timeline colaborativa · https://github.com/google/timesketch · ok · Apache-2.0 · commit `857504e1` 2026-11-26 · ativo.
- Funcionalidades verificadas (`timesketch/models/sketch.py`, 966 linhas):
  - `SearchHistory` com `parent_id` (árvore), `query_string`, `query_filter`, `query_dsl`, `query_result_count`, `query_time`, eventos associados e FKs para `scenario`, `facet`, `question`, `approach` (`:588-657`) — IMPLEMENTED `[FATO]`.
  - Hierarquia DFIQ `Scenario` → `Facet` (com `timeframes`, `timelines`) → `InvestigativeQuestion` → `InvestigativeQuestionApproach` → `InvestigativeQuestionConclusion` (`:659-966`) — IMPLEMENTED `[FATO]`.
  - Conclusão com `automated: Boolean` e relações com `stories`, `saved_searches`, `saved_graphs`, `saved_aggregations`, `analysis` e `events` (`:846-882`) — IMPLEMENTED `[FATO]`.
  - DFIQ: abordagem com `notes.covered`/`notes.not_covered` e `steps[{stage, type, value}]`, `dfiq_version: 1.1.0` (`tests/test_data/dfiq/questions/Q1001.yaml`) — IMPLEMENTED (formato) `[FATO]`.
  - Story como lista de blocos: texto ou componente vivo (`TsViewEventList`, `TsAggregationCompact`, `TsAggregationGroupCompact`) exportável para Markdown/HTML (`timesketch/lib/stories/interface.py:48-99`) — IMPLEMENTED `[FATO]`.
  - Label, Comment, Status, GenericAttribute como mixins em quase todo objeto (`timesketch/models/annotations.py`) — IMPLEMENTED `[FATO]`.
- Padrões: P4 (query record com árvore), P6 (conclusão com ponteiros e `automated`), P7 (covered/not_covered), relatório como vista (story que embute buscas salvas).
- Pontos fortes: o único modelo lido em que **pergunta, query, resultado e conclusão** estão ligados por chave.
- Limitações: conclusão é texto livre sem rótulo de confiança; sem hash de evidência; o elo story→conclusão não impede story com afirmação sem ponteiro `[INFERÊNCIA]`.
- Aplicabilidade: o modelo pergunta → abordagem → busca → conclusão é o esqueleto mais direto para o ledger do harness. DFIQ pode servir de vocabulário de perguntas.
- Cobertura: modelos e interface de story lidos; analyzers, API e frontend não lidos.

### R9-08 — TheHive
- Plataforma de casos · https://github.com/TheHive-Project/TheHive · **arquivado** (push 2025-07-25) · AGPL-3.0. TheHive 5 (StrangeBee) é fechado: `StrangeBee/TheHive` dá 404.
- Funcionalidades verificadas (TheHive 4, `dto/src/main/scala/org/thp/thehive/dto/v1/`):
  - Caso com `tlp`, `pap`, `status`, `summary`, `impactStatus`, `resolutionStatus` (`Case.scala:18-51`) — IMPLEMENTED `[FATO]`.
  - Observable com `dataType`, `message`, `startDate`, `ioc: Boolean`, `sighted: Boolean`, `ignoreSimilarity`, `reports: JsObject` (resultados de analyzers) (`Observable.scala:11-72`) — IMPLEMENTED `[FATO]`.
  - Procedure (TTP) com `patternId`, `tactic`, `occurDate`, `description` (`Procedure.scala`) — IMPLEMENTED `[FATO]`.
- Padrões: `ioc` e `sighted` como dois booleanos distintos (é indicador × foi visto aqui); fechamento com resolução **e** impacto separados.
- Limitações: projeto aberto arquivado; sem proveniência por afirmação; relatório fica fora do produto.
- Aplicabilidade: `ioc`/`sighted` resolvem uma ambiguidade do `iocs.csv` (indicador conhecido × observado no ambiente). Os valores de `resolutionStatus` não foram lidos no código (UNVERIFIED).
- Cobertura: DTOs v1 de Case, Observable, Procedure, Log; nada do v5.

### R9-09 — DFIR-IRIS
- Plataforma de casos DFIR · https://github.com/dfir-iris/iris-web (orquestra submódulos) + https://github.com/dfir-iris/iris-backend (develop, push 2026-11-11) · ok · LGPL-3.0 · release v2.4.29 em 2026-08-10.
- Funcionalidades verificadas (`iris-backend@develop`):
  - `CaseReceivedFile` (evidência): `file_uuid`, `file_hash`, `file_size`, `acquisition_date`, `start_date`/`end_date`, `type_id`, `chain_of_custody: JSON`, `modification_history: JSON` (`source/app/models/evidences.py:47-65`) — IMPLEMENTED `[FATO]`.
  - Fluxos de investigação com passos ordenados e obrigatórios, e progresso por alerta com `completed_by_user_id`, `completed_at`, `note` (`source/app/models/investigation_flows.py:47-133`) — IMPLEMENTED `[FATO]`.
  - Fluxos de IA (`source/app/models/ai_workflows.py`, 618 linhas, criados entre 2026-10-08 e 2026-10-23): `AiWorkflowRun` com `definition_snapshot`, `workflow_version`, `is_dry_run`, `replayed_from_step_id`, `tokens_used`, `parent_run_id`; `AiWorkflowRunStep` com `input`/`output`; `AiWorkflowToolCall` com `arguments`, `result`, `classification`, `execution_mode`, `acting_user_id`, `duration_ms`; escrita fora da allowlist vira `AiSuggestion` (`open/accepted/dismissed/expired/dry_run`); docstring: "None of these rows is editable through the API" (`:20-40`, `:220-420`) — IMPLEMENTED no código, EXPERIMENTAL (develop, sem release) `[FATO]`.
  - Relatórios por template DOCX (`source/app/templates/docx_reports/iris_report_template.docx`, `.../iris_activity_report_template.docx`; `source/app/datamgmt/reporter/`) — IMPLEMENTED `[FATO]` (conteúdo dos DOCX não lido).
- Padrões: P3/P12; execution record imutável; replay de passo; *dry run*.
- Limitações: relatório por template de documento (mesmo risco de invenção dos templates de prosa); IA ainda em develop.
- Aplicabilidade: o trio run/step/tool_call é o modelo mais completo de execution record encontrado; o `AiSuggestion` é o padrão certo para as gravações no MISP que o `AGENTS.md` já exige aprovar.
- Cobertura: modelos de evidência, fluxo e IA lidos; `cases.py`, `iocs.py`, timeline (`CasesEvent`) e reporter só localizados.

### R9-10 — STIX 2.1
- Padrão (OASIS) · https://github.com/oasis-open/cti-stix2-json-schemas · ok · BSD-3-Clause · `9af1db4` 2026-01-19.
- Funcionalidades verificadas (schemas JSON, `*` = obrigatório):
  - `report`: `name*`, `published*`, `object_refs*`, `report_types` — `[FATO]` `schemas/sdos/report.json`.
  - `grouping`: `context*`, `object_refs*` (conjunto de objetos sem afirmação de conclusão) — `[FATO]`.
  - `note`: `content*`, `object_refs*`, `abstract`, `authors` — `[FATO]`.
  - `opinion`: `opinion*` ∈ {strongly-disagree, disagree, neutral, agree, strongly-agree}, `object_refs*`, `explanation` — `[FATO]`.
  - `observed-data`: `first_observed*`, `last_observed*`, `number_observed*`, `object_refs` — `[FATO]`.
  - `sighting`: `sighting_of_ref*`, `observed_data_refs`, `where_sighted_refs`, `count`, `first_seen`, `last_seen`, `summary` — `[FATO]` `schemas/sros/sighting.json`.
  - `incident`: só `name*` e `description` no núcleo — `[FATO]`. O detalhamento está numa extensão (Incident Core) que não li: UNVERIFIED.
  - `confidence` (0-100) é propriedade comum, excluída da listagem acima `[DOC]`.
- Padrões: P5 (observação × afirmação × nota × opinião); `grouping` com `context` para "material ainda não concluído" — o análogo de um caso aberto.
- Limitações: não modela query, execução nem plano; proveniência só por `created_by_ref` e `external_references`.
- Aplicabilidade: formato de troca (MISP já fala STIX), não de trabalho. O valor para T6 é a **taxonomia** de registros.
- Cobertura: schemas dos 7 objetos pedidos lidos por script.

### R9-11 — CASE / UCO
- Ontologia (Linux Foundation) · https://github.com/casework/CASE (`8073d5a`, 2026-07-24) e https://github.com/ucoProject/UCO (push 2026-07-27) · ok · Apache-2.0.
- Funcionalidades verificadas `[FATO]`:
  - `investigation:Investigation` com `investigationForm` ∈ {case, incident, suspicious-activity}, `investigationStatus`, `focus`, `relevantAuthorization` (→ `Authorization`), `startTime`/`endTime` (`ontology/investigation/investigation.ttl:99-162`).
  - `investigation:InvestigativeAction` (subclasse de `uco-action:Action`) com `wasInformedBy` (`:164-178`); `uco-action:Action` tem `instrument`, `performer`, `object` (entrada), `result` (saída), `environment`, `location`, `startTime`, `endTime`, `actionStatus`, `error`, `subaction` (UCO `ontology/uco/action/action.ttl:35-151`).
  - `investigation:ProvenanceRecord`: "connection between an investigative action and a set of observations (items and/or actions) or interpretations that result from it", com `exhibitNumber`/`rootExhibitNumber` (`:191-215`).
  - `wasDerivedFrom` e `wasInformedBy` declarados como reimplementações de PROV-O (`:313-330`).
  - UCO `core:Assertion` ("a statement declared to be true"), `core:Annotation` (asserção sobre objetos), `core:ConfidenceFacet` (`ontology/uco/core/core.ttl:24-113`).
  - Validação por SHACL (`sh:NodeShape`, `sh:in`, severidade Info/Warning) em toda a ontologia.
- Padrões: a autorização é atributo da investigação (o harness já tem `base_autorizacao`); ação com instrumento/entrada/saída; validação declarativa.
- Limitações: RDF/SHACL é pesado para um harness de arquivos; adoção fora de forense digital é rara `[INFERÊNCIA]`.
- Aplicabilidade: usar como **dicionário de campos** do execution record (performer, instrument, object, result, startTime, endTime, error), não como formato.
- Cobertura: ontologia de investigação lida; UCO core/action/analysis lidas por grep.

### R9-12 — W3C PROV-O
- Recomendação W3C, 2013-04-30 · https://www.w3.org/TR/prov-o/ · ok.
- `[DOC]` Entity, Activity, Agent; `used`, `wasGeneratedBy`, `wasDerivedFrom`, `wasAttributedTo`, `wasAssociatedWith` (com `hadPlan` → `Plan`), `wasInformedBy`, `hadPrimarySource`, `wasQuotedFrom`, `wasRevisionOf`, `Bundle` (proveniência da proveniência), formas qualificadas (`qualifiedUsage`), `invalidatedAtTime`.
- Padrões: `Plan` separado da `Activity` que o executa (plano × execução); `hadPrimarySource` (fonte primária × agregador, essencial em CTI); `wasRevisionOf` para correções; `invalidatedAtTime` para evidência que deixou de valer (domínio que saiu do ar).
- Aplicabilidade: o vocabulário mínimo de arestas do ledger cabe em seis verbos PROV (§3.3.2). Não precisa de RDF.
- Cobertura: primeira terça parte da recomendação lida; termos confirmados.

### R9-13 — Attack Flow (MITRE CTID)
- Linguagem + ferramentas · https://github.com/center-for-threat-informed-defense/attack-flow · ok · Apache-2.0 · `5f904bb` 2026-11-16 · ativo.
- Funcionalidades verificadas `[FATO]`:
  - Schema 2.0.0 (`stix/attack-flow-schema-2.0.0.json`): `attack-flow` (`scope*` ∈ {incident, campaign, threat-actor, malware, emulation-plan, attack-tree, other}, `start_refs*`); `attack-action` (`technique_id`, `tactic_id`, `execution_start`/`execution_end`, `command_ref`, `asset_refs`, `effect_refs`); `attack-asset`; `attack-condition` (`pattern`, `on_true_refs`, `on_false_refs`); `attack-operator` (AND/OR).
  - CLI com `validate`, `graphviz`, `mermaid`, `matrix`, `doc-schema` (`src/attack_flow/cli.py:21-300`) — IMPLEMENTED.
  - 41 entradas em `corpus/`.
  - Chatbot de IA, integração D3FEND e aviso de TLP no chat adicionados em 2026-10 (commits de 2026-10-14 a 2026-10-27) — EXPERIMENTAL.
- Padrões: cadeia causal como dado validável, com três exportadores de vista.
- Limitações: sem confiança por ação no schema próprio (só a `confidence` comum do STIX); construir um flow à mão é caro.
- Aplicabilidade: vista "cadeia de eventos" para relatório de incidente e de campanha; Mermaid cabe direto no Markdown do caso.
- Cobertura: schema e CLI lidos; corpus e API não lidos.

### R9-14 — ATT&CK Navigator (formato de camada)
- Ferramenta + formato · https://github.com/mitre-attack/attack-navigator · ok · Apache-2.0 · v5.3.2 em 2026-04-21 · spec de camada v4.5.
- Funcionalidades verificadas (`layers/spec/v4.5/layerformat.md`) `[FATO]`: camada com `name*`, `domain*`, `versions{attack, navigator*, layer*}`, `techniques[]{techniqueID*, tactic, score, color, comment, enabled, metadata[], links[], showSubtechniques}`, `gradient`, `legendItems`, `metadata`, `links`. "If omitted, the technique is considered to be 'unscored'" e não recebe cor.
- Padrões: P8; `metadata` e `links` por técnica permitem apontar para evidência (`E-NNNN`) e para o relatório.
- Aplicabilidade: saída JSON trivial de gerar; uma camada por pergunta (TTPs observadas no caso; técnicas cobertas por hunt; técnicas do ator × visibilidade).
- Cobertura: spec lida; app não.

### R9-15 — DeTT&CT (Rabobank CDC)
- Ferramenta de cobertura · https://github.com/rabobank-cdc/DeTTECT · ok · GPL-3.0 · `ef3ce27` 2026-11-05 · release v2.2.0 2026-01-21. Outro banco, o que reforça a aplicabilidade.
- Funcionalidades verificadas `[FATO]`:
  - Administração de fontes de dados com qualidade em cinco dimensões (`device_completeness`, `data_field_completeness`, `timeliness`, `consistency`, `retention`) e `available_for_data_analytics` (`sample-data/data-sources-endpoints.yaml:21-28`).
  - Administração de técnicas com `detection[]` e `visibility[]` por `applicable_to`, cada um com `score_logbook[{date, score, comment, auto_generated}]` (`sample-data/techniques-administration-endpoints.yaml`).
  - Escala de detecção -1..5 (0 = "Forensics/Context", 5 = "Excellent") e de visibilidade 0..4 (`navigator_layer.py:135-249`, `constants.py:59`).
  - Geração de camadas do Navigator para visibilidade, detecção e sobreposição ator × cobertura (`navigator_layer.py`) — IMPLEMENTED.
- Padrões: P14; qualidade de dado como dimensões nomeadas; sobreposição "o que o ator faz" × "o que vemos".
- Limitações: scores manuais; nenhuma ligação com hunts executados.
- Aplicabilidade: modelo direto para o *telemetry coverage assessment* e o *detection gap assessment* quando houver SecOps/Datadog. O harness pode ligar o score ao hunt que o mediu, o que DeTT&CT não faz.
- Cobertura: amostras e gerador de camadas lidos; editor não.

### R9-16 — Splunk Enterprise Security (investigações)
- Produto (documentação) · help.splunk.com, ES 8.x · `[DOC]`.
- Notas de investigação em três tipos (gerais, de *finding*, de resposta); notas de findings incluídos sobem para a investigação; em 8.7, notas podem conter artefatos de busca SPL ("show how evidence was gathered") e artefato de timeline; timeline exportável em PDF. Não verificado em produto (UNVERIFIED).
- Padrão: a query como artefato de evidência dentro da nota.
- Cobertura: snippets de documentação via busca; páginas não lidas na íntegra.

### R9-17 — Google Security Operations (registro de hunt)
- Produto (documentação) · https://docs.cloud.google.com/chronicle/docs/secops/release-notes · `[DOC]`.
- 2026-07-26 (Preview): investigações de tipo "retrohunt" e "threat hunt"; eventos UDM e detecções anexáveis ao caso "as core evidence". 2026-08-03 (Preview, Enterprise Plus): Threat Hunt Agent converte hipótese em YARA-L 2.0, roda em telemetria histórica, cria caso, sintetiza resumo e atribui veredito `Substantial Evidence` / `Evidence Found` / `Threat Not Found`.
- Padrão e contraexemplo: hunt como tipo de caso com evidência anexada (bom); veredito sem "não testado" nem "sem visibilidade" (ruim) `[INFERÊNCIA]`.
- Aplicabilidade: T3 cobre a integração. Para T6, o caso SecOps é um destino de handover; o veredito do harness não deve herdar a escala ternária.
- Cobertura: primeiros 100 mil de 548 mil caracteres das release notes.

### R9-18 — Templates vendorizados `vendor/osint-agent-skills/` (interno)
- Conteúdo de terceiros já no repositório · `[FATO]`.
- `templates/evidence/evidence-log.md` (62 linhas): mesmo formato do harness mais coluna "Notes" e **"Retraction rows"** (`:48-56`); `chain-of-custody.md`, `source-citation.md`.
- `templates/graphs/graph-schema.json` (238 linhas): `metadata{subject, date, analyst, tool_version, confidence_summary}`, nós com `id, type, label, confidence*`, arestas com `source, target, relationship, confidence*`, `source_tool`, `evidence_url`, `timestamp`; `confidence` ∈ {Confirmed, Probable, Unverified, Inferred, Speculative}.
- `ethics/anti-hallucination.md` (153 linhas): Rule 3 (observado × inferido), Rule 4 (cite or retract), Rule 8 (falha ≠ vazio), Rule 9 (sem interpolação), Rule 10 (auto-auditoria com linha própria no evidence log) — DOCUMENTED ONLY.
- 7 templates de relatório (`templates/reports/`, 57 a 169 linhas) e 2 de plano.
- Aplicabilidade: já há no repositório a maior parte do vocabulário que falta; o problema é que nada o impõe. A aresta do `graph-schema.json` tem `evidence_url` mas não `evidence_id` `[FATO]`, o que impede o checker de integridade referencial.
- Cobertura: schema, log e regras lidos; templates de relatório só listados.

---

## 3. Análise aprofundada

### 3.0 Linha de base do harness (medida em 2026-11-27)

**Modelo declarado.** `[FATO]` `templates/case/` tem quatro arquivos: `case.md` (frontmatter de 8
campos e 6 seções em prosa: pergunta/hipótese, escopo, estado atual, próximo passo, bloqueios e
lacunas, diário), `evidence-log.md` (tabela de 7 colunas: ID, Timestamp UTC, Fonte, Consulta, Resumo,
SHA-256, Artefato), `iocs.csv` (`indicator,type,veredito,confianca,fontes,primeira_vez,tlp,comentario`)
e `relatorio.md` (5 seções: resumo executivo, IOCs analisados, achados, lacunas, ações).

**O que o `check` impõe.** `[FATO]` `scripts/cases.py:117-166`: campos obrigatórios do frontmatter;
`id` igual ao diretório; enums de `status`, `tipo` e `tlp`; caso aberto com "Próximo passo";
`concluido` com relatório que não seja o placeholder (testa a string `_2–4 frases`) e com "Estado
atual"; cabeçalho exato do evidence log; colunas `indicator,type` no CSV; varredura de segredos. Não
há teste de conteúdo do log nem de ligação entre relatório e log.

**O que os casos mostram.**

| Medida (H1/H2/H3) | Valor | Rótulo |
|---|---|---|
| Linhas no evidence log | 45 / 117 / 47 | `[FATO]` |
| Linhas com hash; hash confere com o arquivo | 45/45, 110/110, 40/40 (195/195) | `[FATO]` recalculado com `hashlib` |
| Fontes distintas no log | 1 / 8 / 8 | `[FATO]` |
| Citações `E-NNNN` no relatório | 0 / 0 / 0 | `[FATO]` |
| Ocorrências literais de "Confirmado", "Provável", "Não verificado" no relatório | 2 / 4 / 1 | `[FATO]` (contagem de string, não de afirmação rotulada) |
| Seções de nível 2 no relatório | 8 / 10 / 9; nenhuma segue o template | `[FATO]` |
| Seção de lacunas ou limites | sim nos três ("Lacunas", "Limitações", "Método e limites") | `[FATO]` |
| Separação observado × interpretado | `results.jsonl` (qid, q, backend, ts, rank, url, title, snippet) × `triage.jsonl` (url, host, path, qids, title, snippet, score, scope, reasons, status) em H2 | `[FATO]` |
| Plano registrado | `plan.json` com `queries[{id, q, sev, why, fp, pack, lint, url}]`, `rejected_by_lint`, `truncated_by_max`, `skipped_missing_anchor` | `[FATO]` |

Casos legados (L1–L3, todos `status: legado`): 3 dos 6 casos não têm `evidence-log.md`; dois usam
`relatorio-cti.md`; um guarda 451 respostas JSON por fonte e por indicador em `evidencias/raw*/`,
sem ledger nem hash `[FATO]`. A estrutura por fonte e por indicador é boa matéria-prima para um ledger
retroativo, mas os hashes teriam de ser calculados hoje, sem provar o estado de então `[INFERÊNCIA]`.

**Leitura.** `[INFERÊNCIA]` O harness é forte na **coleta** (hash, timestamp, plano com lint,
triagem separada, "zero é inconclusivo" em `google-dorking/SKILL.md:30`) e fraco na **ponte entre
coleta e conclusão**. O `plan.json` do `dorkctl` já é um *hunt plan* de máquina, mais rico que o
de várias referências (tem `why`, `fp` e o que foi rejeitado e por quê). O que falta é: hipótese
estruturada, veredito por hipótese, query record com janela, e o relatório citar o ledger.

### 3.1 Como profissionais documentam hunts

**Três famílias de documentação**, que convém não misturar:

1. **Receita de hunt** (reutilizável, sem resultado): Elastic `hunting/*.toml`, notebooks OTRF,
   Sentinel Hunting Queries, PEAK repo. Campos: hipótese/descrição, fonte de dados, query,
   ATT&CK, notas de interpretação. `[FATO]` (prior D04, A01, D06).
2. **Registro de hunt** (uma execução, com resultado): TaHiTI Annex A + "execution data",
   PEAK "Hunt Documentation", Timesketch (sketch + DFIQ + SearchHistory + conclusões), casos de
   TheHive/IRIS/SecOps com tipo "threat hunt". Campos: gatilho, hipótese e o seu estado, escopo e
   janela, dados usados, queries executadas com contagem, achados, conclusão, lacunas, saídas.
3. **Relatório publicado** (para outro público): The DFIR Report, Zeltser CTI report, IR brief.
   Campos: conclusão no topo, método e coleta, achados organizados por tática ou classe, IOCs,
   detecções, confiança, o que não se sabe, changelog.

`[INFERÊNCIA]` O harness hoje só tem um template, de família 3, para um tipo (enriquecimento). O
registro de hunt (família 2) está espalhado em `case.md` (prosa), `plan.json`, `results.jsonl`,
`triage.jsonl` e `evidence-log.md`, sem um índice que diga "a hipótese X foi testada pelas queries
Q1–Q9, com este resultado".

**O que cada referência acrescenta ao delta da pesquisa anterior.** O `evidence-review.md`
(2026-10-13) avaliou a **evidência da própria pesquisa** (se citações resolvem, se contagens
fecham), não modelos de evidência de investigação. As suas lições que se transferem para o harness:

| Lição do evidence-review | Transferência para casos |
|---|---|
| O defeito dominante é o resumo discordar da enumeração (`:25-31`) | O executive summary deve ser **calculado** da tabela de achados (contagens), não redigido |
| Registrar o grau epistêmico junto do número (`:726-730`) | Toda contagem no relatório leva método (`exato por parse` × `estimado`) |
| Nenhum censo é reproduzível sem commit e data (`:732-734`) | Toda evidência leva `retrieved_at` e versão da fonte; queries levam janela |
| Erros propagam pelos canais já correlacionados (`:761-767`) | "Duas fontes independentes" precisa de teste: duas fontes que citam o mesmo feed não são independentes (Zeltser diz o mesmo) |
| Creditar abstenções (`:748-753`) | "Não investigado" é seção valorizada, não falha |

**O que a pesquisa anterior não respondeu e esta responde:** a forma concreta do execution record
(IRIS, Timesketch), a separação observado/interpretado em esquema (STIX, CASE), a semântica de "não
avaliado" (Navigator, DeTT&CT, DFIQ) e a medição da ligação relatório → ledger nos casos reais.

### 3.2 Tipos de output

**Princípio.** `[INFERÊNCIA]` Quase todos os 21 tipos pedidos são vistas sobre cinco artefatos
estruturados. Multiplicar templates de prosa multiplica o espaço para invenção. A proposta separa
**artefatos de estado** (o que é gravado) de **vistas** (o que é renderizado para um público).

**Os cinco artefatos de estado** (o que precisa existir como dado):

| Artefato | Conteúdo mínimo | Já existe? |
|---|---|---|
| A1 Caso | pergunta, hipóteses, escopo, autorização, estado, próximo passo, diário | `case.md` (prosa) |
| A2 Plano | hipóteses → abordagens → passos/queries, com `why`, FP esperado, janela, `not_covered` | `plan.json` do `dorkctl` (parcial, só dorks) |
| A3 Ledger | execuções (query record), observações (evidência com hash), falhas | `evidence-log.md` + `results.jsonl` + `raw/` |
| A4 Interpretação | entidades/IOCs com veredito; findings com `evidence_refs`; veredito por hipótese; confiança | `iocs.csv`, `triage.jsonl` (parcial) |
| A5 Saídas | handovers tipados (SOC, IR, detecção, CTI/MISP, vuln, telemetria), backlog de ideias | "Ações recomendadas" (prosa) |

**Os 21 tipos pedidos, agrupados.** Coluna "Base" diz de que artefatos a vista sai; "Mesmo
artefato que" indica onde dois nomes são o mesmo documento com outro recorte.

| Tipo | Quando | Público | Seções mínimas | Subsidia | Base | Mesmo artefato que |
|---|---|---|---|---|---|---|
| Hunt proposal | gatilho recebido, antes de gastar tempo | líder de hunt, gestor | gatilho+ref, hipótese inicial, prioridade, ator/TTP, recursos (TaHiTI Annex A) | seleção no backlog | A1 | estado inicial do hunt plan |
| Hunt plan | hunt selecionado | hunter, detection engineer | hipótese refinada, ABLE, dados e visibilidade, janela, passos/queries, critérios de suporte e refutação, `not_covered` | execução | A2 | — |
| Hypothesis-driven report | hipótese testada | hunter, SOC, gestor | veredito por hipótese, escopo efetivamente pesquisado, achados, lacunas, saídas | detecção, IR, backlog | A1–A5 | **o relatório de hunt** |
| Intelligence-driven report | hunt disparado por CTI (relatório, IOC, ator) | CTI, hunter | o anterior + origem da intel e o que dela foi confirmado no ambiente | feedback de CTI | A1–A5 | relatório de hunt com seção de gatilho CTI |
| TTP-based report | hunt por técnica | detection engineer | o anterior + por técnica: dados, query, resultado, cobertura | detecção, cobertura | A1–A5 | relatório de hunt agrupado por técnica |
| Behavioral/anomaly report | baseline ou M-ATH | hunter, data owner | baseline (população, janela, distribuição), outliers, explicação benigna/maligna de cada outlier | detecção, tuning | A2–A4 | relatório de hunt com seção de baseline |
| IOC sweep report | lista de IOCs varrida em telemetria | SOC, IR | IOCs, fontes varridas, janela, retenção, hits/sem hit/sem visibilidade por IOC | bloqueio, IR | A3–A4 | relatório de hunt, matriz IOC × fonte |
| Retrohunt report | regra/IOC nova aplicada ao passado | SOC, detection engineer | regra, janela, retenção, hits, triagem, FP | IR, tuning | A2–A4 | IOC sweep com regra no lugar do IOC |
| Campaign report | vários casos ligados | CTI, gestor | atividade, linha do tempo, infraestrutura, TTPs, vitimologia, confiança, lacunas | CTI estratégica, MISP | vários A4 | consolidated campaign report |
| Actor report | perfil de ator | CTI, executivo | snapshot, TTPs, infraestrutura, atribuição com ACH, atividade esperada (Zeltser) | priorização de hunts | A4 + externo | — |
| Entity dossier | pivô sobre uma entidade (domínio, IP, pessoa jurídica) | CTI, analista | identificadores, histórico, relações, vereditos, fontes, lacunas | outros casos | A3–A4 filtrados por entidade | vista por entidade de qualquer caso |
| Incident report | compromisso confirmado | IR, gestor, auditor | resumo, linha do tempo, escopo, causa, impacto, contenção, IOCs, detecções, o que não se sabe | jurídico, regulatório | A1–A5 | relatório de hunt quando o hunt achou incidente; DFIR Report como modelo |
| Timeline | sempre que houver eventos datados | todos | evento, horário (UTC e fonte do horário), entidade, evidência, confiança | incidente, campanha | A3–A4 | **vista**, não documento |
| Telemetry coverage assessment | antes de hunt sobre telemetria interna; periódico | detection engineer, data owner, gestor | fonte × qualidade (5 dimensões DeTT&CT) × retenção × técnicas visíveis | hunt plan, investimento | registro de fontes | — |
| Detection gap assessment | pós-hunt ou pós-incidente | detection engineer | técnica × visibilidade × detecção × hunt que mediu; gaps priorizados | backlog de detecção | cobertura + A4 | mesmo artefato que o anterior, outra coluna |
| Hunting coverage assessment | periódico | líder de hunt, gestor | técnica × hunts executados × data × veredito | backlog de hunt | índice de casos | mesmo artefato, coluna "hunt" |
| Detection engineering package | hunt gerou lógica reutilizável | detection engineer | regra, dados, teste (dado que dispara e que não), FP, ATT&CK, evidência de origem | SIEM | A2–A4 | anexo do relatório de hunt (DFIR Report "Detections") |
| Technical evidence package | auditoria, jurídico, handover a IR | auditor, IR | manifesto de artefatos com hash, ledger, cadeia de custódia, como reexecutar | perícia, regulatório | A3 | **exportação** do ledger, não redação |
| Executive summary | todo relatório | executivo, gestor | bottom line, impacto, decisão pedida, o que não se sabe, confiança (Zeltser brief) | decisão | projeção de A4–A5 | **vista** do relatório |
| Consolidated campaign report | várias semanas/casos | CTI, executivo | o campaign report + tendência e métricas | estratégia | vários casos | campaign report |
| Intelligence feedback report | ao fechar hunt disparado por CTI | CTI, fornecedor de intel | o que a intel previu, o que se confirmou, o que não, qualidade da fonte | qualidade de feed | A4 + gatilho | seção do relatório de hunt |

**Consequência.** `[INFERÊNCIA]` Bastam **dois templates de prosa** (relatório de hunt/investigação
com seções condicionais e relatório de enriquecimento de IOC, que é o atual), **um template de
cobertura** (tabela fonte/técnica) e **quatro vistas geradas** (executive summary, timeline, pacote
técnico de evidência, camada ATT&CK). Proposal e plan são estados do mesmo A1/A2. IOC sweep e
retrohunt são o relatório de hunt com a matriz "IOC/regra × fonte". Campanha e consolidado são o
mesmo artefato em escalas diferentes.

**Formatos novos úteis** `[OPORTUNIDADE]`:

- **Matriz de varredura** (IOC ou regra × fonte × janela → `hit` / `sem hit` / `sem visibilidade` /
  `não executado`). É o núcleo verificável de sweep, retrohunt e enriquecimento; as quatro células
  impedem que "não executado" vire "limpo". `dork-exposure-audit/SKILL.md:46` já pede isso por classe
  (`achados`, `sem resultados`, `não executada`).
- **Registro de descarte** (o que foi olhado e descartado, com motivo). Os três relatórios de hunt já
  têm "Descartados" `[FATO]`; vale padronizar, porque é a evidência de que o hunt foi largo.
- **Nota de handover** (uma por destino, com dono e prazo): SOC, IR, detecção, MISP, vulnerabilidades,
  dono do dado de telemetria (TaHiTI + PEAK).
- **Ficha de hipótese no backlog** com `last_tested`, `verdict`, `visibility_at_test` (TaHiTI "execution
  data"), para saber se vale repetir.

### 3.3 Rastreabilidade machine-readable

#### 3.3.1 A cadeia pedida e onde cada elo está hoje

| Elo | Hoje no harness | Referência que resolve | Falta |
|---|---|---|---|
| hipótese | prosa em `case.md` | TaHiTI Annex A, PEAK ABLE, A01 hypothesis-template | ID, estado, critérios de suporte/refutação |
| plano | `plan.json` (dorks) | PEAK-Assistant, DFIQ approach, PROV `Plan` | ligação hipótese → passo; `not_covered` |
| ação | linha do evidence log | CASE `InvestigativeAction`, IRIS `AiWorkflowRunStep` | performer (agente/humano/tool), início/fim, erro |
| query | coluna "Consulta" | Timesketch `SearchHistory` | parâmetros, janela, limite, fonte versionada, `parent` |
| fonte | coluna "Fonte" | PROV `hadPrimarySource` | primária × agregadora |
| resultado | "Resumo" + contagem | `result_class` (pesquisa anterior) | `hits / empty / no_visibility / truncated / error / not_executed` |
| evidência | `raw/` + SHA-256 | IRIS `file_hash` + cadeia de custódia | endereçamento por conteúdo, imutabilidade |
| inferência | ausente | UCO `Assertion`, STIX `note`/`opinion` | registro próprio com `derived_from` |
| finding | prosa no relatório; `triage.jsonl` em H2 | Timesketch conclusion, STIX `sighting` | `evidence_refs[]`, confiança, `produced_by` |
| veredito | ausente por hipótese | pesquisa anterior (`08`:317) | enum com `not_tested` |
| relatório | `relatorio.md` | Zeltser, story Timesketch | citações verificáveis |

#### 3.3.2 Um modelo mínimo (para discussão, não decisão)

`[OPORTUNIDADE]` Um `ledger.jsonl` append-only por caso, com um tipo por linha e seis verbos de
ligação tirados de PROV-O. Todos os IDs são estáveis e prefixados; nenhuma linha é editada; correção
é linha nova com `supersedes`.

```json
{"kind":"hypothesis","id":"H-01","ts":"…","text":"…","refute_if":"…","support_if":"…","status":"open"}
{"kind":"plan_step","id":"P-03","ts":"…","tests":"H-01","approach":"…","source":"secops:udm","window":{"from":"…","to":"…"},"not_covered":["hosts sem agente"],"why":"…","expected_fp":"…"}
{"kind":"execution","id":"X-0007","ts":"…","informed_by":"P-03","performer":{"type":"agent","name":"…"},"instrument":"mcp:secops.udm_search@<versão>","query":{"lang":"yara-l","text":"…","params":{"user":"…"},"window":{"from":"…","to":"…"},"limit":1000},"started":"…","ended":"…","result_class":"hits","rows":42,"truncated":false,"error":null}
{"kind":"observation","id":"E-0012","ts":"…","generated_by":"X-0007","artifact":"raw/sha256/ab12….json","sha256":"ab12…","bytes":20481,"primary_source":"secops","retrieved_at":"…"}
{"kind":"inference","id":"I-0004","ts":"…","derived_from":["E-0012","E-0015"],"text":"…","method":"correlação temporal","produced_by":"agent"}
{"kind":"finding","id":"F-02","ts":"…","derived_from":["E-0012","I-0004"],"text":"…","confidence":"provavel","produced_by":"agent","reviewed_by":null}
{"kind":"verdict","id":"V-01","ts":"…","hypothesis":"H-01","value":"inconclusive","basis":["F-02"],"missing":["sem logs de proxy antes de …"]}
{"kind":"correction","id":"C-0001","ts":"…","supersedes":"F-02","reason":"…"}
```

Separação observado × interpretado: `execution` e `observation` só podem ser escritos por código
(o MCP gateway ou o `dorkctl`), nunca pelo modelo `[HIPÓTESE]` de desenho a testar; `inference`,
`finding` e `verdict` são escritos pelo modelo ou pelo humano, e **não podem** existir sem
`derived_from` apontando para IDs anteriores. É a distinção da Rule 3 do anti-hallucination
vendorizado, só que imposta pelo esquema.

Trade-offs:

- JSONL × SQLite: JSONL é diffável no git, sem dependência e lido por qualquer agente; SQLite dá
  consultas e unicidade de ID. `[INFERÊNCIA]` Para o volume de um caso (centenas de linhas), JSONL basta.
- Um arquivo × vários (`plan.json`, `results.jsonl`, `triage.jsonl` já existem): unificar exige migrar
  o `dorkctl`; manter vários exige um índice que os ligue. A segunda opção é incremental.
- O `evidence-log.md` pode virar vista gerada do ledger, preservando a leitura humana e o cabeçalho
  que o `check` espera.

#### 3.3.3 IDs estáveis e hashes

- **Numeração.** `[FATO]` Hoje `E-{used+1:04d}` conta linhas (`dorkctl.py:380`): dois escritores
  simultâneos (dois agentes, ou `dorkctl` + edição manual) colidem. Alternativas: ULID/UUIDv7 (ordenável,
  sem coordenação) com apelido curto `E-0012` atribuído na renderização; ou lock de arquivo. Trade-off:
  IDs curtos são citáveis em prosa; IDs longos são seguros. `[INFERÊNCIA]` O par (ID longo no ledger,
  apelido curto estável no Markdown) atende os dois.
- **Hash do artefato.** O hash atual é do JSON com a chave redigida (`dorkctl.py:452-457`), o que é
  correto e precisa ser dito no relatório (o `handling.md:35` já avisa para busca manual).
- **Endereçamento por conteúdo.** `raw/<qid>.json` com `O_TRUNC` (`dorkctl.py:454`) torna o
  artefato regravável; hoje só o `completed.txt` o protege. `raw/sha256/<hash>.<ext>` + o ledger apontando para o hash resolve sem custo
  `[OPORTUNIDADE]`.
- **Cadeia de hash do ledger** (`prev_hash` por linha). Detecta adulteração por quem não tem o
  processo; não impede quem tem (a pesquisa anterior já registrou isso:
  `reviews/security-review.md:1379`). Para auditoria regulatória, o selo externo (commit git assinado,
  ou cópia para armazenamento WORM) vale mais que a cadeia local `[INFERÊNCIA]`.

#### 3.3.4 Query records e reexecução

O registro mínimo para que alguém reexecute uma query e compare:
`instrument` (tool + versão do MCP), `query.lang`, `query.text`, `query.params` (valores ligados,
não concatenados), `window` absoluta (nunca "últimos 7 dias" sem âncora), `limit`, `tenant/escopo`,
`started/ended`, `rows`, `truncated`, `result_class`, hash do resultado. Timesketch guarda quase
isso, menos janela absoluta e versão (`SearchHistory`, `sketch.py:588-603`) `[FATO]`.

Limites da reexecução `[INFERÊNCIA]`:

- **Fontes de terceiros são voláteis.** VT, urlscan, Google mudam; reexecutar não reproduz, só
  re-observa. O ledger deve tratar a reexecução como nova observação, comparada à antiga, nunca como
  substituta. O `google-dorking/SKILL.md:30` já reconhece que "os resultados oscilam entre execuções
  idênticas".
- **SIEM tem retenção.** Uma query de 90 dias reexecutada daqui a 6 meses cobre outra janela. O
  registro precisa da janela absoluta e da retenção da fonte no momento da execução.
- **Reexecução é coleta.** Rodar de novo contra infraestrutura adversária fere a regra de coleta
  passiva; reexecução só contra telemetria própria ou fonte passiva.

Proposta de comando `[OPORTUNIDADE]`: `cases.py replay <caso> X-0007` reexecuta pelo mesmo
instrumento, grava `execution` nova com `replay_of: X-0007` e um diff de contagem e hash. IRIS
tem `replayed_from_step_id` e `is_dry_run` com a mesma intenção (`ai_workflows.py`) `[FATO]`.

#### 3.3.5 Execution record

A pesquisa anterior propôs `execution_record{query_id, rows, bytes, truncated, duration, cost,
scanned_scope}` (`08-hunting-lifecycle-assessment.md:233`). As referências acrescentam:

| Campo | Fonte | Por quê |
|---|---|---|
| `performer` (agente/humano/tool, com identidade) | CASE `performer`; IRIS `acting_user_id` | atribuição de responsabilidade |
| `instrument` + versão | CASE `instrument`; IRIS `definition_snapshot` | reprodutibilidade |
| `informed_by` (passo do plano) | PROV/CASE `wasInformedBy`; Timesketch `approach_id` | liga execução à hipótese |
| `parent` (pivô de onde veio) | Timesketch `parent_id` | árvore de pivôs, detecção de deriva de escopo |
| `error` e `result_class` | CASE `error`; anti-hallucination Rule 8 | falha ≠ vazio |
| `classification` da tool (leitura/escrita) | IRIS `classification`, `execution_mode` | auditoria de ações com efeito |
| `scope_check` (cabe na base de autorização?) | CASE `relevantAuthorization` | regra "escopo ancorado" do `AGENTS.md` |

`[INFERÊNCIA]` O hook `scripts/guard.py` (PreToolUse) é o ponto natural para gravar o
`execution` **antes** do efeito, como a pesquisa anterior recomendou ("invocação registrada antes do
efeito", `08`:234). Um PostToolUse gravaria `result_class` e hash. Não li `guard.py` nesta frente; a
viabilidade fica para T8.

#### 3.3.6 Claim grounding checker

**O que existe.** `[FATO]` Nenhuma referência lida implementa checagem determinística de que o
texto do relatório se apoia em evidência. Timesketch e IRIS garantem a ligação conclusão → evidência
por chave, mas a story e o relatório DOCX são texto livre. O PEAK-Assistant checa **presença de
seções** com LLM. O osint vendorizado pede auto-auditoria em prosa (Rule 10). Nos casos H1–H3, 0
citações.

**Desenho em três níveis** `[OPORTUNIDADE]`, do mais barato ao mais caro:

1. **Integridade referencial (determinístico, stdlib).** No `relatorio.md`, toda frase ou item de
   lista que contenha um rótulo de confiança (`Confirmado`, `Provável`, `Não verificado`) ou esteja
   sob as seções "Achados"/"Conclusão" precisa ter ao menos um `E-NNNN`, `F-NN` ou link. Todo ID citado
   existe no ledger. Toda evidência citada tem artefato e hash que confere. Todo `Confirmado` cita pelo
   menos uma observação (não só inferência). Erro bloqueia `concluido`. Custo: ~100 linhas no
   `cases.py check`.
2. **Regras de coerência (determinístico).** `Confirmado` com uma única fonte agregadora é rebaixado
   (Zeltser: fonte única não é suporte independente); atribuição a ator exige `ach` e duas fontes de
   `primary_source` distintas (regra do `AGENTS.md`, hoje só em prosa); veredito `refuted` exige que
   as execuções que o sustentam tenham `result_class` de visibilidade comprovada (TaHiTI p. 23);
   contagens no resumo executivo batem com a contagem de findings (lição do evidence-review, `:25-31`).
3. **Suporte semântico (probabilístico, amostral).** Um segundo modelo, ou humano, recebe a frase e a
   evidência citada e julga "sustenta / não sustenta / parcial". Não deve ser gate, porque é caro e
   falível; serve de métrica de qualidade em amostra `[INFERÊNCIA]`.

Limite fundamental: o nível 1 garante que **há** um ponteiro, não que o ponteiro **sustente** a
frase. Um agente pode citar `E-0003` em qualquer frase. `[INFERÊNCIA]` Por isso o nível 2 importa
mais que o 1 para conclusões fortes, e o nível 3 entra como avaliação (T7), não como gate.

Teste de aceitação `[HIPÓTESE]`: rodar o nível 1 sobre H1–H3 deve falhar nos três (0 citações).
Reescrever um deles com citações e medir quantas frases ficam sem evidência dá a linha de base da
"taxa de afirmação não ancorada".

### 3.4 Visualização com finalidade

Regra comum `[INFERÊNCIA]`: toda vista é **gerada** de A3/A4 por script, versionada junto do caso,
com a data e os IDs de origem na legenda; nenhuma vista mostra algo que não esteja no ledger; "não
avaliado" tem cor ou marca própria, diferente de "zero".

| Vista | Pergunta que responde | Público | Gerador reprodutível | Dado de origem | Cuidado |
|---|---|---|---|---|---|
| Grafo de entidades | o que se liga a quê, e com que confiança? | CTI, hunter | Mermaid `flowchart` (cabe no `.md`); Graphviz DOT para grafos grandes; o `graph-schema.json` vendorizado como intermediário | `iocs.csv` + arestas com `evidence_ref` | aresta sem evidência não é desenhada; estilo da aresta por confiança |
| Timeline | o que aconteceu em que ordem? | IR, gestor, auditor | Mermaid `timeline`/`gantt` ou tabela Markdown; HTML estático com Vega-Lite para muitos eventos | observações com timestamp | separar horário do evento × horário da coleta; fuso UTC; fonte do relógio |
| Matriz ATT&CK | que técnicas vimos, caçamos ou detectamos? | detection engineer, gestor | JSON de camada Navigator v4.5 com `metadata`/`links` apontando para `E-`/`F-` | findings com `technique_id` | técnica não avaliada sem `score` (unscored), nunca `0` |
| Cobertura de telemetria (DeTT&CT) | o que conseguimos ver, com que qualidade? | detection engineer, data owner, gestor | YAML estilo DeTT&CT → camada Navigator ou heatmap Vega-Lite | registro de fontes (5 dimensões) | score datado (`score_logbook`), com quem mediu |
| Cobertura de detecção e de hunting | onde há gap? | detection engineer, líder de hunt | mesma matriz com colunas visibilidade × detecção × hunt (data, veredito) | cobertura + índice de casos | um hunt `inconclusive` não conta como cobertura |
| Árvore de processos | como a execução se encadeou num host? | IR, hunter | Mermaid/Graphviz de pares pai-filho | eventos de processo (EDR/SecOps) | só com telemetria interna; truncar com aviso explícito |
| Cadeia de eventos (Attack Flow) | qual a sequência causal da intrusão? | IR, CTI, executivo | JSON Attack Flow 2.0 → `attack-flow mermaid`/`graphviz` | findings ordenados | condição (`attack-condition`) para o que é hipótese, não fato |
| Mapa de infraestrutura | que infraestrutura o adversário usa e como se sobrepõe? | CTI | grafo por ASN/registrador/certificado, Graphviz com clusters | enriquecimentos (WHOIS, DNS, certificados) | sobreposição de hospedagem compartilhada não é ligação |
| Distribuição de frequência | o que é raro? (stack counting) | hunter | tabela ou histograma Vega-Lite | resultados agregados | declarar a população e a janela |
| Comparação com baseline | isto foge do normal? | hunter, data owner | Vega-Lite com faixa de baseline | baseline + janela de teste | baseline contaminado é o risco principal |
| Heatmap | onde se concentra a atividade (hora × entidade)? | hunter, SOC | Vega-Lite `rect` | eventos agregados | escala e células vazias × sem dado |
| Indicadores de confiança e cobertura | quanto do que dizemos é confirmado? quanto foi testado? | gestor, auditor | barra empilhada ou tabela: findings por confiança; hipóteses por veredito; matriz de varredura por estado | A4 + ledger | contagens calculadas, nunca redigidas |

Formatos `[DOC]`/`[INFERÊNCIA]`: Mermaid renderiza no GitHub e em muitos visualizadores de Markdown e
não exige dependência; Graphviz exige binário `dot`; Vega-Lite é JSON declarativo que pode ir num HTML
estático com a biblioteca de CDN; a camada Navigator é JSON aberto no app web. Para um harness de
arquivos sem dependência, **Mermaid + JSON do Navigator** cobrem a maior parte com custo zero; Vega-Lite
entra quando houver telemetria interna (distribuição, baseline, heatmap).

### 3.5 Públicos

| Público | Precisa | Não precisa | Vista |
|---|---|---|---|
| Threat hunter | hipóteses, plano, queries com janela, resultados, descartes, o que ficou sem cobertura | prosa executiva | relatório de hunt completo + ledger |
| Analista de CTI | entidades, relações, confiança, fontes primárias, atribuição com ACH, feedback sobre a intel de origem | detalhe de query | dossiê por entidade, grafo, seção de feedback |
| Detection engineer | lógica reutilizável, dado que dispara e que não, FP observados, gaps de visibilidade | narrativa | pacote de detecção, matriz de cobertura |
| SOC | o que bloquear, o que monitorar, IOCs com validade, como reconhecer o FP | método | nota de handover ao SOC, IOCs |
| Auditor | autorização, escopo, quem fez o quê, cadeia de custódia, reprodutibilidade, alterações | conteúdo técnico detalhado | pacote técnico de evidência (manifesto + ledger + `check` limpo) |
| Gestor | resultado, risco, decisão pedida, esforço, cobertura ganha, gaps | detalhe | executive summary + indicadores de cobertura |
| Executivo | bottom line, impacto, decisão, o que não se sabe | todo o resto | brief (Zeltser) |

**Como servir todos sem duplicar.** `[INFERÊNCIA]` Uma fonte (A1–A5) e vistas geradas. O padrão de
Zeltser é o mais simples de copiar: cada seção do brief diz de que seção do relatório vem; nada novo
entra no brief. A versão programática disso é um `render` que projeta campos: o executive summary
recebe `verdicts`, contagem de findings por confiança, `outputs` com decisão pedida, e o campo
`missing` dos vereditos como "o que não sabemos". Se o resumo for redigido pelo modelo, o checker
compara as contagens que ele menciona com as calculadas (nível 2 de §3.3.6).

Classificação e TLP por vista `[INFERÊNCIA]`: o pacote técnico e o ledger herdam o TLP do caso; o
brief executivo pode ter TLP menor se só projetar campos agregados. O Attack Flow adicionou aviso de
TLP no chat em 2026-10 `[FATO]`, sinal de que a distribuição por vista é uma preocupação real.

### 3.6 Como impedir que templates induzam invenção

**O mecanismo do problema.** `[INFERÊNCIA]` Um template de prosa com seção obrigatória ("Severidade:
_a definir_", "Confiança geral: _a definir_", tabela "IOCs analisados") convida o modelo a preencher
o vazio. O `check` atual reforça isso: ele recusa `concluido` com o placeholder `_2–4 frases`, mas
aceita qualquer texto no lugar. A pressão é para **preencher**, não para **sustentar**.

**Regras extraídas das referências**:

1. **Opcional explícito.** Zeltser marca "Strategic Analysis (Optional)" e "Competing Hypotheses
   (Optional)". DFIQ e Navigator tornam a ausência um estado. Campo opcional fica ausente; nunca
   recebe "N/A" inventado.
2. **"Não investigado" como seção obrigatória e valorizada.** DFIQ `not_covered`; Zeltser "What We
   Don't Know"; TaHiTI (hipótese de ausência não se valida). Se a seção estiver vazia, o `check` pede
   justificativa: um hunt que cobriu tudo é raro e suspeito.
3. **Abstenção é saída válida.** PEAK-Assistant: "Could not create a hunt plan" + razões. O template
   aceita `não avaliado: <motivo>` em qualquer seção condicional.
4. **Seções condicionais por tipo e por dado.** A seção "IOCs analisados" só existe se `iocs.csv` tiver
   linhas; "Timeline" só se houver observações datadas; "Atribuição" só com ACH registrado. O
   gerador (ou o `check`) recusa seção sem dado de origem.
5. **Veredito com `not_tested` e `inconclusive` + `missing` obrigatório.** O `CHECK (verdict <>
   'inconclusive' OR missing_source IS NOT NULL)` de A04 citado na pesquisa anterior (`08`:318) vale
   igual em JSONL.
6. **Contagem calculada, nunca redigida.** Toda contagem no resumo sai do estado.
7. **Confiança separada de probabilidade.** Zeltser/ICD-203. "Provável" hoje faz as duas coisas no
   harness; uma escala para "quão bem sustentado" e outra (só quando houver previsão) para "quão
   provável" evitam que um achado mal sustentado pareça "provável".
8. **Um vocabulário só.** Os três vocabulários atuais (§1.1 item 3) precisam convergir antes de
   qualquer gate.
9. **Gate que recusa, não que avisa.** Os gates que já funcionam no harness (`check` recusando
   `concluido` sem relatório; hook bloqueando `urlscan_submit` público) são recusas. Um aviso de
   "afirmação sem evidência" seria ignorado como os templates foram.
10. **Placeholder que não parece conteúdo.** `_a definir_` em itálico passa por texto. Um marcador
    detectável por máquina (por exemplo `<!-- TODO:severidade -->`) que o `check` recusa em `concluido`
    elimina o falso preenchimento.

**Riscos dessas regras** `[INFERÊNCIA]`: rigidez demais devolve o problema do B05 (o analista
abandona o template); gate de citação pode gerar citação decorativa (ver limite em §3.3.6); seções
condicionais exigem que o dado de origem exista, o que pressupõe o ledger. A ordem que minimiza risco
é: vocabulário único → citação no relatório + checker nível 1 → seções condicionais → ledger JSONL.

---

## 4. Limitações desta investigação

- **Nada foi executado.** Timesketch, IRIS, Attack Flow, DeTT&CT e Navigator foram lidos em código e
  esquema. Comportamento em execução fica UNVERIFIED.
- **Produtos fechados por documentação.** Splunk ES, Google SecOps e TheHive 5 só por documentação
  pública (`[DOC]`); a release note do SecOps foi lida nos primeiros 100 mil de 548 mil caracteres.
- **SANS.** Não encontrei template oficial público do SANS (FOR508 é material de curso); usei Zeltser
  como **substituto rotulado**.
- **PEAK.** O ebook é *gated* e não foi lido; o repositório não tem template de relatório.
- **TaHiTI.** O link `nvb.nl` deu 404; li o PDF do espelho da Betaalvereniging, extraído com `pdftotext`.
- **OTRF.** A divergência `default_branch` (`master` hoje × `main` registrado em 2026-10-13) não foi
  esclarecida; as branches `THP2.0` e `otrd` não foram lidas.
- **IRIS.** Os fluxos de IA estão em `develop`, sem release; os templates DOCX e o modelo de timeline
  (`CasesEvent`) não foram abertos.
- **STIX Incident Core** e os valores de `resolutionStatus` do TheHive não foram lidos (UNVERIFIED).
- **Casos reais.** Medi estrutura, hashes e contagens; não avaliei se as conclusões dos relatórios
  estão certas. A contagem de rótulos de confiança é de string, não de afirmação rotulada.
- **`scripts/guard.py`** não foi lido; a viabilidade de gravar o execution record no hook fica com T8.
- **Literatura acadêmica de atribuição/citação em LLM** (avaliação de citação, verificação de
  suporte) não foi pesquisada; o nível 3 do checker (§3.3.6) não tem fonte primária aqui.
