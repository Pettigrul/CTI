# 01 — Catálogo de capacidades do corpus externo

> **Fase 3 — consolidação.** Documento **descritivo**. Não contém recomendação sobre o projeto
> que motivou a pesquisa, não ordena oportunidades e não faz gap analysis — isso é das Fases 4–5.
> **Fonte:** os 32 relatórios em `projects/` + as 3 revisões em `reviews/`. Nada foi re-pesquisado;
> nenhum projeto externo foi executado (decisão de segurança registrada em `07-research-coverage.md`).
> Onde o corpus não diz, está escrito **"não estabelecido pelo corpus"**.
> **Data:** 2026-10-13.

## Como ler este catálogo (regras vinculantes)

Estas regras vêm das revisões e **restringem o que pode ser afirmado aqui**. Elas valem para
todas as 15 seções.

| Regra | Origem | Efeito no catálogo |
|---|---|---|
| **R1 — artefato que impõe, não capacidade alegada** | `reviews/harness-architecture-review.md` §What the catalog should record | Para todo controle alegado, registra-se o `file:line` do teste/passo de CI que **falha se o controle for removido**. **Sem artefato impositor ⇒ DECLARED, nunca IMPLEMENTED.** |
| **R2 — nunca comparar entre categorias** | idem (R2) | Skill, harness, MCP server, corpus de detecção, dataset, lab, plataforma de emulação, benchmark e artigo não são comparáveis como equivalentes. Ver §Disciplina de categoria. |
| **R3 — todo superlativo carrega escopo** | idem (R3) + H8 | O corpus foi produzido por pesquisadores **emparelhados**: "o melhor" nos relatórios quase sempre significa "o melhor de dois". |
| **R4 — não ranquear por contagem de padrões** | idem (R4) + H8 | **Contagem de padrões acompanha profundidade de relatório, não qualidade do artefato** (14 padrões de um repo de 1 commit vs 6 de um repo mantido com CI). |
| **R5 — `eval: none` é constante do corpus** | idem (R5) + C2 | 0 de 11 referências do escopo de harness têm eval baseado em execução. Afirmações do tipo "a abordagem X funciona melhor" estão fora do que este corpus pode sustentar. |
| **V4 — "validação" significa quatro coisas** | `reviews/detection-engineering-review.md` F-01 | **schema** / **sintaxe-AST** / **conversão** / **comportamental contra telemetria**. Nunca achatadas numa flag só. Apenas D01 e D05 alcançam a quarta. |
| **A — irmãos não são evidência independente** | `07-research-coverage.md` §correlação intra-autor; F-06 | Concordância entre relatórios do mesmo agente é **fonte única**. Concordância que **cruza fronteira de autor** é marcada explicitamente como tal e vale mais. |
| **M-10b — silêncio ≠ ausência** | `reviews/methodology-review.md` M-10b | O briefing da Fase 2 **nunca pediu** falsificabilidade, semântica de resultado nulo nem gap-como-entregável. Em relatórios que seguem a rubrica, silêncio nessas três dimensões significa **"não perguntado"**, não "não existe". Toda afirmação negativa nessas três dimensões carrega esta ressalva, explicitamente. |

**Mapa de autoria** (de `07-research-coverage.md`, aplicado em todas as tabelas):
agente 1 = A01+A02 · 2 = A03+A04 · 3 = A05+A06 · 4 = **B01 (isolado)** · 5 = B02+B03 ·
6 = B04+C03+C04 · 7 = B05+D07 · 8 = C01+C02 · 9 = C05+C06+C07+C08 · 10 = D01+D02+D03 ·
11 = D04+D06 · 12 = D05+D08 · 13 = E01+E02 · 14 = E03+E04+E05 · 15 = **E06 (isolado)**.
**Apenas B01 e E06 são leituras isoladas.**

**Vocabulário de maturidade** (per R1): **IMPLEMENTED** = existe e há artefato impositor em
código/CI · **PARTIAL** = existe parcialmente ou o artefato impositor cobre só parte ·
**DECLARED** = alegado em doc/config/frontmatter/UI sem artefato impositor · **EXPERIMENTAL** =
declarado pelo próprio projeto como alpha/WIP/preview · **UNVERIFIED** = sem evidência de arquivo
no corpus, ou só verificável por execução (que não houve).

**Nota de cobertura.** **E02** (`simbianai/cyber_defense_benchmark` + arXiv 2604.19533) chegou
**durante** esta consolidação e está **incompleto: o relatório termina na §12 (Strengths)**; as
§13–§18 (Weaknesses, Reusable Patterns, Integration Opportunities, Risks, Evidence References,
Final Assessment) estão **pendentes, não consolidadas**. As seções 1–12 estão consolidadas aqui
(grupos 15 e §Constantes); as afirmações que E02 remete às suas próprias §13.x estão citadas pelo
resumo executivo do próprio relatório, que as enumera, e marcadas como tal. As seções 1–5 e 6–10
deste catálogo foram escritas antes de E02 existir e **não** o incorporam. **Verificação do ID:**
E02 confirma que `arXiv:2604.19533` **existe e corresponde** ao benchmark, verificado pela API
oficial do arXiv e por confirmação cruzada bidirecional (BibTeX no README ↔ link do GitHub na
página 1 do PDF). As duas revisões de `reviews/telemetry-review.md` e `reviews/security-review.md`
também chegaram depois das seções 1–5 e foram incorporadas a partir do grupo 11 e nas seções
transversais, com as emendas explícitas aos grupos 4, 5 e 14 registradas em cada lugar.

---

## 1. Hunt Planning

**Definição.** Transformar um gatilho (CTI, KEV, achado de red team, lacuna de cobertura, padrão
observado) num hunt com escopo, prioridade, janela, população-alvo e critério de encerramento,
antes de qualquer query.

| Ref | O que faz | Maturidade | Artefato impositor / evidência | Independência de autor |
|---|---|---|---|---|
| A01 | Declara o ciclo Plan → Execute → Report e **restringe o repositório à fase Plan**, pelas próprias palavras do README | DECLARED | `README.md`, `docs/intro.md` (citados em A01 §6.1) | agente 1; **a auto-restrição é corroborada por 13 outros relatórios de 11 autores** (M-01) — a convergência mais forte do corpus |
| A02 | Cadeia de 5 skills de planejamento (`hunt-research-system-and-tradecraft` → `hunt-focus-definition` → `hunt-data-source-identification` → `hunt-analytics-generation` → `hunt-blueprint-generation`); 10 de 23 sub-estágios cobertos, **todos em Plan** | DECLARED | `.github/skills/*/SKILL.md` (396 linhas, 18 MUST/MUST NOT, 26 "Do NOT"); **zero validador, zero schema, zero teste** (A02 §10) | irmão de A01 ⇒ fonte única |
| A03 | PEAK como eixo organizador (4 passos nomeados estruturam 90 de 226 linhas); tabela de 5 fontes de gatilho ranqueadas por Yield × Effort | DECLARED | `skills/threat-hunting/SKILL.md` L15 e seguintes | agente 2 |
| A04 | **O melhor contrato de planejamento do corpus**: PEAK fiel (3 fases, Knowledge transversal), ABLE como instrumento de escopo, gate de disponibilidade **e retenção** com autoridade de abortar, backlog priorizado, cadência de hunts contra blind spots | DECLARED | `threat-hunter/SKILL.md` L11,L14,L31-33; `references/peak-framework.md` — **5 dos itens de maior valor existem SÓ no reference file**, invisível a quem carrega só o `SKILL.md` | irmão de A03 ⇒ fonte única. Definição canônica do PEAK corroborada por 3 autores (agentes 2, 3, 12) |
| A05 | Template de hipótese de 8 campos + veredito trinário + disposição | DECLARED | `skills/06-threat-hunting/SKILL.md` (~347 linhas médias); nenhum instrumento | agente 3 |
| A06 | **Experimento negativo**: não existe skill de hunting; hunting é *composição* `detection-engineering → log-analysis → siem-rules` declarada em `roles/soc-analyst/SKILL.md` | DECLARED (e falha) | `roles/soc-analyst/SKILL.md`; a skill composta **não tem template de hipótese e não lista hunting entre seus gatilhos** (A06 §6) | agente 3. **Cruza fronteira com A02 P6** (agente 1) sobre falha de roteamento por decomposição — travessia real |
| D08 | PEAK reafirmado fielmente como documento, com tabelas originais de hunt-record e métricas; **zero hunts registrados** | DECLARED | repo sem `.github/`, sem config, sem tooling (D08 §F-01) | irmão de D05 ⇒ fonte única; relatório de segunda onda com custódia declarada por sub-agente |
| A04/A06 | Critério de sucesso *ex ante* ("Define success criteria before querying a single log") | DECLARED | `roles/soc-analyst/SKILL.md` (A06 §6) | único critério ex ante do corpus |

**Abordagem melhor evidenciada.** O contrato de A04 — gate de telemetria com retenção e
autoridade de abortar, ABLE para escopo, backlog priorizado, cadência deliberada contra blind
spots. Razão: é o único lugar do corpus onde uma lacuna de visibilidade **mata o hunt na fase
Prepare** em vez de a meio da execução, e é o único conjunto onde ordem de prioridade
(*CTI relevance now > ATT&CK coverage gap > asset criticality*) está escrita duas vezes em dois
arquivos. **Limites:** 3 commits em 21 minutos, 2 stars, **sem licença** (`license: null` ⇒ todos
os direitos reservados, reuso de código bloqueado), **zero instâncias** — nenhum hunt jamais
registrado, e o `hypothesis-library.md` que deveria acumular resultados **não tem campo de
outcome**; cinco dos itens mais valiosos vivem fora do `SKILL.md`. Nada aqui é imposto por
código: todo o planejamento do corpus é **prose_only** (M-10).

**O que nada no corpus faz.** (a) Nenhuma referência registra **qual gatilho produziu um hunt**;
`hunt_method` não existe como campo em nenhum dos quatro corpora de hunt (D01/D04/D05/D06), de
modo que **qualquer contagem de "hunts dirigidos a hipótese" seria fabricada** (M-14).
(b) Nenhum backlog é efetivamente persistido e atualizado. (c) Nenhum mecanismo calcula a
**população de hosts** (denominador) no planejamento — o único mecanismo existente é um controle
de segurança em C06, não um artefato de metodologia (M-11). (d) Nenhum plano carrega critério de
refutação — **com a ressalva M-10b: a rubrica da Fase 2 nunca pediu falsificabilidade, logo
silêncio aqui é "não perguntado", não "ausente no sujeito"**.

---

## 2. Threat Research

**Definição.** Produzir, antes da hipótese, o entendimento de (i) como o sistema-alvo funciona
internamente e por onde o comportamento "vaza" para telemetria, e (ii) como adversários abusam
dessa capacidade.

| Ref | O que faz | Maturidade | Artefato impositor / evidência | Independência de autor |
|---|---|---|---|---|
| A01/A02 | **Bifurcação internals × tradecraft**: passo 2 pesquisa só internals (≤5 queries Tavily, checklist de 6 seções, *"Focus on where behavior leaks, not on detections"*, proibição de ler o guia de tradecraft); passo 3 pesquisa só tradecraft (*"Focus on effects, not signatures"*, proibição espelhada) | DECLARED | `.github/skills/hunt-research-system-and-tradecraft/references/system-internals-research-guide.md` e `adversary-tradecraft-research-guide.md` | **Fonte única, incontraditada e incorroborável por construção**: `grep -i "system internals"` em todos os 30 relatórios atinge **só A01 e A02**, ambos do agente 1 (M-05) |
| A01 | Biblioteca de internals do Windows: 13 documentos substantivos, atemporais | IMPLEMENTED (conteúdo) | `docs/library/windows/**` | agente 1 |
| A01 | Prova de existência da sequência internals→observável→analytic: `Win32_Process.Create` sob `Wmiprvse.exe` → servidor DCOM → sessão de logon tipo 3 → Analytic III = join 4688 × 4624 `LogonType=3` | IMPLEMENTED (conteúdo, 2019) | `docs/hunts/windows/190810-RemoteWMIExecution/notebook.md` | agente 1 |
| A01 | Gate de síntese ("synthesis-only step"): proíbe introduzir material novo na síntese | DECLARED | `hunt-focus-definition/SKILL.md`; o próprio A01 concede: *"é honor-system; sem verificação, um modelo que precise de um fato faltante vai inventá-lo e chamar de síntese"* | agente 1 |
| A05 | Prosa de tradecraft de alta qualidade nas skills 1, 3–5 | DECLARED | `skills/*/SKILL.md` | agente 3 |
| D08 | Estudos de caso de incidentes com IA, incluindo a alegação extraordinária do "Caso 6" | DECLARED | **nenhuma URL externa foi buscada pelo autor** (D08 §Limitações item 6) | irmão de D05 ⇒ fonte única |
| C01/C02/C05 | Delegam integralmente a formulação ao modelo do cliente (*"não é função do servidor"*) | N/A por categoria | C01 §18; C02 (issue #233 pede eval); C05 §7.5 | **travessia real**: agentes 8 e 9 chegam à mesma abdicação estrutural |

**Abordagem melhor evidenciada.** A bifurcação de A01/A02 — e a razão não é popularidade: é que
o corpus contém o **modo de falha que ela previne**, em outra referência e por outro autor
(A03, agente 2: a skill de hunting abre pelo lado do atacante e suas queries de exemplo carregam
dois erros verificáveis, incluindo um predicado KQL que retorna zero linhas porque o modelo mental
do schema de `SigninLogs` está errado). **Limites, nomeados:** (i) pressupõe sistema documentado —
degrada exatamente onde hunting é mais difícil (control planes de nuvem, SaaS fechado, agentes
proprietários, tradecraft novo sem write-up); a assimetria de plataforma está no próprio A01
(13 documentos de Windows contra `docs/library/{azure,linux,macOS}/intro.md` como **stubs de
7 bytes**, nunca preenchidos, e 26/26 hunts `platform: Windows`); (ii) **não há passo de
reconvergência** — nada força as duas metades a se encontrarem num observável antes da hipótese
ser escrita, e combinado com a ausência de aresta de volta (A02 W7) a cadeia pode produzir duas
boas metades e uma hipótese que nenhuma telemetria endereça; (iii) o orçamento de ≤5 queries é
arbitrário, e A01 diz isso.

**O que nada no corpus faz.** Nenhuma referência pesquisa internals fora de Windows. Nenhuma
instrumenta a pesquisa (não há como saber se o orçamento de 5 queries é obedecido, se a ordem dos
passos é respeitada, ou se "synthesis only" é cumprido — A02 lista exatamente isso como não
verificável, e os dois `examples/` divergentes da mesma skill são **evidência direta de output
instável**).

---

## 3. Hypothesis Engineering

**Definição.** Escrever uma hipótese testável — comportamento, resultado esperado, observável
previsto, critério de refutação — mantida separada da descrição e da query, e reavaliada quando a
evidência contradiz.

| Ref | O que faz | Maturidade | Artefato impositor / evidência | Independência de autor |
|---|---|---|---|---|
| A01/A02 | Template de 4 campos; forma *"A threat actor might use [behavior] for [outcome]"*; ATT&CK **opcional** (*"Do not force a mapping if uncertain"*); cardinalidade 1 (*"Do NOT select multiple"*); **proíbe** janela, escopo de ambiente e fontes de dados no momento da hipótese | DECLARED | `hunt-focus-definition/SKILL.md`, `references/hypothesis-template.md` | agente 1. A proibição nunca é recolhida: `grep -il 'time window\|temporal'` nos 13 arquivos atinge **só a proibição**; o template de blueprint não tem campo de janela (A02 W8) |
| A04 | ABLE (Actor/Behavior/Location/Evidence) + regra de uma frase testável **com contraexemplo** (*"Check for weird cloud activity"*) | DECLARED | `threat-hunter/references/peak-framework.md`; `hypothesis-library.md` (10 hipóteses, 4 ambientes, 8/10 IDs ATT&CK corretos) | agente 2 |
| A03 | Critérios Specific / Testable / Bounded com par ruim/bom | DECLARED | `skills/threat-hunting/SKILL.md` | agente 2 ⇒ irmão de A04, fonte única |
| A05 | Template de hipótese de 8 campos | DECLARED | `skills/06-threat-hunting/SKILL.md` | agente 3 |
| **B05** | **A única hipótese falsificável do corpus** (`HUNT-0008`): nomeia duas escolhas de design do adversário, prevê que nenhuma derrota a detecção, nomeia **quatro invariantes que devem sobreviver a um rebuild**, e adiciona o critério de falha *"any rule that pins a value we observed once is worse than no rule, because it creates false confidence"* | IMPLEMENTED (como instância, n=1) | `10-hunts/*.md` §Hypothesis; o **loop fecha**: duas regras Suricata do próprio repo violaram o critério, foram invalidadas por rotação real do operador 3 dias depois e corrigidas em 2026-09-02 com a lição registrada (D07 §10.3) | agente 7; B05 e D07 são **irmãos** ⇒ a evidência é fonte única apesar de dois relatórios |
| B05 | Janela temporal **declarada com justificativa** (*"90-day lookback. ClickFix campaigns typically operate for weeks-to-months before rotating infrastructure"*) em 2 de 4 hunts | IMPLEMENTED (conteúdo) | `10-hunts/*.md` frontmatter + corpo | agente 7 |
| B03 | `suggested_techniques` documentado como *"Candidate ATT&CK technique IDs for the hunter to verify"* — a única semântica de **obrigação de verificação** do corpus; a "hipótese" é o veredito de triagem (`TriageResult` congelado), não uma hipótese de hunt | PARTIAL (fora do domínio) | `src/agents/…` (B03 §6); reavaliação é **string de prompt, não control flow** — *"o sistema não reabre a triagem"* | agente 5 |
| D01 | 140 regras em `rules-threat-hunting/` lidas corretamente como **hipóteses de hunting pré-formuladas e revisadas por pares** | IMPLEMENTED (conteúdo) | `rules-threat-hunting/**` (140 arquivos; tag `detection.threat-hunting` 140/140; 0 `critical`); **nenhum campo de schema marca uma regra como hunting** | agente 10 |
| D04 / D06 / D05 | Hipótese **fundida na descrição**, não parseável | PARTIAL | D04: `[hunt].description` em 143/143 arquivos TOML; D06: `description` 100% e nada mais; D05: `type: Hunting` é classe tipada e imposta por schema, mas a hipótese segue prosa em `description` | **travessia real tripla** (agentes 10, 11, 12) sobre quatro corpora — o achado metodológico melhor corroborado depois de M-01 |
| B01 | Ausente e **ativamente corrompida**: falha de `json.loads` faz a string `"No threat detected"` classificar **como ameaça**, porque contém "threat" | — | B01 (o próprio relatório chama de *"o pior defeito de lógica que encontrei"*) | agente 4, leitura isolada |
| B02 | Hipótese não existe como objeto no schema; `investigation_plan` é 1–2 frases livres, *"nunca estruturado, nunca testado, nunca reavaliado"* | — | B02 L499-500 | agente 5 |

**Abordagem melhor evidenciada.** Aqui o corpus separa duas coisas que não devem ser somadas
(M-13, §6.3 da revisão de metodologia): **A04 tem o melhor contrato e zero instâncias**; **B05 tem
a única instância boa e um contrato ruim** (vocabulário de desfecho só-positivo, `status: closed`
×4, nenhuma documentação de cobertura ou gap, hipótese documentada duas vezes sem schema para
nenhuma das duas). Nenhuma referência do corpus é as duas coisas. Registra-se **prescrição**
(A04) e **prova de existência** (B05), e **não se conta duas vezes**. Limites de B05: 1 star,
0 forks, 0 issues, 23 commits, 211 KB, um contribuidor, 0 releases — e a forma falsificável
aparece **depois de duas tentativas não falsificáveis** do mesmo autor (`HUNT-0005`: *"um premise,
não uma hipótese falsificável"*).

**O que nada no corpus faz.** (a) **Nenhuma referência de metodologia produz critério de
refutação** — A01 é incapaz disso por construção, porque três das quatro coisas que uma refutação
exige (janela, população, telemetria que deveria estar silenciosa) são exatamente as três que ela
proíbe, e nenhum passo posterior as recolhe. **Ressalva M-10b: a rubrica nunca perguntou sobre
falsificabilidade; portanto "nenhuma referência tem" é afirmação sobre o que foi reportado, e
todo relatório que tocou o tema o fez espontaneamente — o que eleva, não reduz, o peso dos
achados positivos.** (b) Nenhuma separa `hypothesis` de `description` e da query como campos
distintos. (c) **Nenhuma implementa caminho de reavaliação de hipótese**: 0 de 11 no escopo de
harness (H2) — B02 reexecuta o Scout com *"Look deeper for additional evidence patterns"* e nunca
reformula; B03 exige no prompt que a contradição seja anotada e nunca reabre a triagem; A02 é um
DAG unidirecional sem caminho de volta declarado. (d) Nada valida **qualidade** de hipótese: a
camada executável delega a formulação a um modelo não avaliado e diz isso (C01, C02, C05 —
travessia entre agentes 8 e 9), e a única tentativa acadêmica (E06) mede outra coisa.

**Conflito deixado aberto.** *As 26 hipóteses legadas de A01 são falsificáveis?* A01 §6.4 afirma
que são **e**, no mesmo parágrafo, que nenhuma declara critério de refutação, janela, população
ou o que contaria como evidência negativa. As duas metades são defensáveis sob definições
diferentes (falsificável *em princípio* vs *na prática*). **Nenhuma evidência adicional resolve
isto — é definicional.** Registra-se a tensão, não um lado, e A01 **não pode ser citado como
autoridade para "suas próprias hipóteses não são falsificáveis"** (M-04).

---

## 4. Telemetry Engineering

**Definição.** Saber quais fontes existem, com que schema, se estão realmente fluindo, por quanto
tempo são retidas, e tratar a lacuna descoberta como entregável tipado em vez de falha silenciosa.

| Ref | O que faz | Maturidade | Artefato impositor / evidência | Independência de autor |
|---|---|---|---|---|
| A01/A02 | `## Gaps and Assumptions` obrigatório, separando **Gaps** (categorias de telemetria que nenhum schema disponível parece representar) de **Assumptions** (inferências a partir de nomes/descrições de schema), com o aviso repetido **três vezes** de que isso *"não afirma que o dado está fluindo, completo ou retido"*; regra anti-atalho *"Do NOT search for data sources using specific table names"* | DECLARED | `hunt-data-source-identification/SKILL.md` + template; depende de `MS Sentinel.search_tables` (descoberta semântica) | agente 1. A01 sobre si: *"torna a ignorância auditável"* — e nunca sai do catálogo |
| A04 | **O único gate que pode abortar o hunt**: checkbox 4 de Prepare confirma disponibilidade **e retenção** (*"A hunt that dies on 'we don't log that' should die in Prepare, not halfway through Execute"*); cadência de hunts deliberados contra blind spots (endpoints não gerenciados, legacy/EOL, SaaS sem feed) | DECLARED | `threat-hunter/references/peak-framework.md` — **vive só no reference file** | agente 2 |
| A06 | O único mapeamento log-source → ATT&CK Data Source ID do corpus (DS0028/0029/0009/0022/0024/0025/0015/0011) | DECLARED | `skills/.../log-analysis/SKILL.md` | agente 3; relatório de segunda onda |
| D05 | **319 data sources** com `fields:`, mapeamentos CIM/OCSF, e `data_source:` **obrigatório e validado** contra enum fechado gerado do próprio repositório | IMPLEMENTED | `data_sources/**`; 11 JSON Schemas com `additionalProperties: false` + enums fechados gerados (`AllContentEnum` 3.192, `AtomicGuidEnum` 1.811, ATT&CK 858) ⇒ integridade referencial **sem banco de dados** | agente 12; **fonte única** (D08 não observa o repo Splunk independentemente — ver §4.1 da revisão de detecção) |
| D01 | `logsource` é **triplo abstrato sem binding a índice/tabela**; `logsource: {}` é schema-válido; ligação a eventos só existe fora da regra (pipelines pySigma, `tests/thor.yml` 621 linhas) | PARTIAL (por design) | `json-schema/sigma-detection-rule-schema.json`; `tests/logsource.json` (whitelist de campos, 32 produtos) | agente 10 |
| D04 | `integration` por hunt; **a invariante que governa executabilidade — "`integration` alinha com o `index`" — é imposta por checklist humano de PR, não por teste**; nada compara `integration` com o `FROM` da query | PARTIAL | `hunting/*.toml` (10 campos em 143/143); `hunting/definitions.py:49-75` | agente 11; segunda onda (interrompido durante validação de números de linha) |
| D06 | `requiredDataConnectors` em 85,7% dos arquivos; **53 arquivos declaram `requiredDataConnectors` vazio**; 207 stubs de migração sem query | PARTIAL | `Hunting Queries/**` (1.452 YAML) | agente 11 ⇒ irmão de D04, fonte única |
| E01 | Schema de metadados de procedência de telemetria: 14 chaves de topo, 13 presentes em **100% dos 113 arquivos**; `simulation.adversary_view` = transcrição literal do console do operador | IMPLEMENTED (dado) | `datasets/{atomic,compound}/_metadata/*.yaml`; derivado programaticamente | agente 13; **travessia real com A01** sobre o que datasets pré-gravados podem provar |
| E01 | **Veredito de ground truth: não há rótulo por evento.** O único campo com forma de rótulo é `"tags": ["mordorDataset"]`, presente em **2067/2067** registros — marcador de procedência, não classe | IMPLEMENTED (limitação) | análise exaustiva de um arquivo Windows (2.067 registros, 162 chaves) + checagens de ausência; issue #67 aberta há 17 meses, 0 comentários | agente 13. Base declarada = **1 dataset de 113** (E01 diz isso) |
| E03 | **Ausência estrutural**: ART não declara a telemetria esperada de cada teste, e o schema é **fechado** (`ConfigDict(extra="forbid")`) — nem seria possível adicionar o campo sem quebrar o CI | IMPLEMENTED (ausência verificada) | `atomic_red_team/models.py` (classe `StrictModel`); `.github/workflows/validate-atomics.yml` | agente 14 |
| E04 | Produz o **substrato** de telemetria (lab instrumentado multi-cloud); a instrumentação real (Sysmon, Splunk UF, AD) está **fora do repositório**, em roles Ansible Galaxy de terceiros | PARTIAL | `attack_range/splunk_export.py` (`SPLUNK_ROLE = "P4T12ICK.ludus_ar_splunk"`); `docs/source/ansible-roles.md` | agente 14 |
| C01 | Descoberta de schema como recurso de primeira classe em **dois sabores**: `search_tables` (busca semântica no catálogo do data lake) e `FetchAdvancedHuntingTablesOverview` + `…DetailedSchema` (enumeração determinística) | DECLARED `[DOC]` | documentação Microsoft (sentinel-mcp-tools-overview); **C01 é documentação, não repositório** | agente 8 |
| C04 | `list_indices`, `get_mappings`, `get_shards` — todas com `annotations(read_only_hint = true)` | IMPLEMENTED | `src/servers/elasticsearch/base_tools.rs` | agente 6 |
| C02 | **63 recursos MCP estáticos** de documentação de campo, referenciados por URI `falcon://` na descrição da tool | IMPLEMENTED | URIs `falcon://` em `falcon_mcp/modules/`; `falcon_mcp/server.py:299-330` | agente 8 |

**Abordagem melhor evidenciada.** D05: a indireção de fonte de dados (319 data sources tipados,
`data_source:` obrigatório, validado contra enum gerado do repositório) é a única no corpus em que
um apontamento para fonte inexistente é **erro de build**. A invariante generalizável, formulada
pela revisão de detecção sobre quatro corpora: **"o que é validado é o que é cumprido"** — Elastic
validou sintaxe ES|QL e `KEEP`/`STATS…BY` ⇒ zero violações nesses eixos, e não validou tipos ⇒
uma violação de tipo está atestada no próprio arquivo de teste; Sentinel não validou quase nada ⇒
163 violações de tipo, 3 GUIDs duplicados, 7 táticas inventadas, um campo com dois separadores.
**Limites de D05:** alvo único (Splunk), e o gerador que mapeia schema → `savedsearches.conf`
(`contentctl-ng==1.1.1`) é **closed-source sem licença declarada**, de modo que esse mapeamento é
grau `[DOC]` nas próprias etiquetas de D05.

**O que nada no corpus faz.** (a) **Nenhuma referência verifica telemetria contra um ambiente
real** — todos os gates de disponibilidade são afirmações de planejamento sobre um ambiente que
ninguém inspecionou. (b) **Disponibilidade de campo por fonte não é representável** em Sigma:
`OriginalFileName` existe em Sysmon e não em 4688 nativo, `tests/logsource.json` lista o campo
como legal para `process_creation` sem qualificar a fonte, e **o mecanismo para expressar a
qualificação não existe**; granularidade de EDR não é representável de forma alguma
(`product: windows` não distingue CrowdStrike/Defender/SentinelOne, e `taxonomy:` — que a spec
oferece exatamente para isso — tem **zero** uso). (c) Nada cruza telemetria **declarada** contra
telemetria **implementada**: D07 tem três de seis páginas declarando `data_sources:` que nenhuma
regra Sigma consome; D04 deixa isso a checklist humano; D06 tem 53 conectores vazios. (d) Nenhum
dataset do corpus permite medir precision/recall por evento — E01 estabelece o teto: prova-se
*"a detecção disparou / não disparou"* para a técnica declarada, nunca *"encontrou os eventos
certos e não inventou outros"*. (e) Gap-como-entregável existe em 5 referências e **nenhuma valida
a alegação de gap** — **ressalva M-10b aplicada: a rubrica nunca pediu gap-como-saída**.

---

## 5. Query Engineering

**Definição.** Converter intenção de hunt em query executável no dialeto do alvo, com correção
sintática, correção semântica, parametrização e negociação de capacidade do backend.

| Ref | O que faz | Maturidade | Artefato impositor / evidência | Independência de autor |
|---|---|---|---|---|
| D02 | **Conversão determinística**: travessia de AST escrita uma vez; tudo específico de dialeto são ~120 atributos declarativos de classe em `TextQueryBackend` (`or_token`, `contains_expression`, `re_expression`, política de quoting/escaping); template `None` ⇒ **erro tipado** de não-suportado; **33 backends**; erros estruturados (`collect_errors=True` + `SigmaValidationIssue` + `SigmaRuleLocation`) | IMPLEMENTED | `sigma/conversion/base.py`, `sigma/modifiers.py:666-700` (**33** identificadores — o numeral 32 em D01 §9.3 está errado; a lista está certa nos dois) | agente 10 |
| D02 | Validação em camadas com severidade tipada e exclusão por ID; `HIGH` tem significado documentado: *vai* causar problema, ou **a regra não casa com nada** | IMPLEMENTED | 31 validadores core + 51 SigmaHQ; `TextQueryTestBackend` valida **estabilidade de tradução**, nada mais (V4: camada de conversão, não comportamental) | agente 10 |
| D03 | CLI que delega tudo a D02; **CI não exercita nenhum backend real**; quebra de versão viva: sigma-cli 3.1.0 pina `pysigma >=1.3.0,<2.0.0` enquanto pySigma está em 2.0.1 ⇒ "o mais recente de cada" **não produz um par funcional** | PARTIAL | `pyproject.toml:5`; CI do repo | agente 10 ⇒ irmão, fonte única. **Não verificado contra o PyPI** pela revisão |
| D01 | Corpus de 4.052 regras com `id:` único; whitelist de campos por logsource; `yamllint --strict` + `sigma check --fail-on-error --fail-on-issues` em CI | IMPLEMENTED (schema+sintaxe) | `.github/workflows/sigma-validation.yml` (JSON Schema pinado na tag `v2.1.0` via `SigmaHQ/sigma-rules-validator@66a5abe3`); `tests/logsource.json` | agente 10 |
| D04 | **Parse real de AST de ES|QL, offline, em CI** — mas sob `esql.Schema({}, allow_missing=True)`: só erros de sintaxe e referências a colunas que a própria query não produz falham; **campo de índice inexistente passa**. EQL + OSQuery (30% das queries) não são parseados por nada | PARTIAL | `hunting/definitions.py:49-75` (pacote `detection-rules-esql-py`); `tests/test_hunt_data.py` (bijeção TOML↔Markdown + presença de MITRE) | agente 11 |
| D04 | Gate de análise de frequência/raridade: exige `KEEP` **ou** `STATS … BY` em queries de autoria Elastic ⇒ **155 de 172 queries ES|QL usam `STATS … BY`**, enquanto `LIMIT`, listado nas mesmas "Query Best Practices" e **não gated**, aparece em 37% | IMPLEMENTED | `hunting/definitions.py` + validador; a conclusão do próprio D04: *"O que é validado é o que é cumprido"* | agente 11 |
| D06 | **1.245 queries KQL reais, o repertório mais rico do corpus** (`join` 25%, `make-series` 4,7%, `series_decompose*` 0,6%, `externaldata` 1,0%, `mv-expand` 9,2%); **nenhum parser de KQL em lugar algum**; sem janela temporal em 68,7% das queries | PARTIAL | `Hunting Queries/**`; ausência verificada de validação | agente 11 ⇒ irmão de D04 |
| D05 | `SplString` extrai e valida macros/lookups referenciados; `EsTokenString` valida balanceamento de `$token$` e exige ≥1 token; ordem canônica de 32 campos imposta por `.yamlfieldorder` + `scripts/enforce_yaml_field_order.py` | IMPLEMENTED | `schemas/EventBasedDetection.schema.json` (336 KB), 19 campos obrigatórios | agente 12, fonte única |
| D05 | **Macro `_filter` em 2.186 de 2.186 detecções (100%)** — as macros **não existem no repositório** (`ls macros/ \| grep -c '_filter'` → 0) e são geradas no build como no-ops para o cliente redefinir: a única costura de tuning do corpus que **sobrevive ao upgrade de conteúdo** | IMPLEMENTED | medido por comando registrado em D05 §17 | agente 12 |
| D07 | **O melhor resultado negativo do corpus**: 19 traduções de plataforma escritas à mão (KQL/SPL/ES\|QL/LogScale), nomes de campo ECS/Defender/LogScale corretos — e a tradução ES\|QL da detecção-vitrine **não dispararia na fixture canônica de true-positive do próprio repo**: `process.command_line LIKE "*irm *iex*"` é dependente de ordem, o Sigma usa `CommandLine\|contains\|all` (independente de ordem), e o payload canônico é `iex(irm '…')`. Sigma, KQL, SPL e LogScale acertam; só o ES\|QL erra | IMPLEMENTED (defeito verificado) | parser próprio do pesquisador sobre `sigma/*.yml` + extração por página + fixtures `"_expect": "fire"` | agente 7; **a única travessia de autor da série D** (D07 ↔ a análise D01/D02) — e, por isso, a corroboração mais valiosa disponível |
| D07 | Outros dois defeitos que **nenhum validador do corpus pega**: `CommandLine\|contains` declarado **três vezes no mesmo mapping** (YAML mantém o último ⇒ a regra que qualquer parser vê é "msiexec + `.msi`", ~todo install de MSI do parque) e filtro morto (`filter_system_installer` exclui 3 binários disjuntos do allowlist de 10) reproduzido verbatim na tradução | IMPLEMENTED (defeito verificado) | loader próprio com detecção de chave duplicada (duas duplicatas na linha 21 de um arquivo) | agente 7 |
| C03 | **ES\|QL tratado de três formas no mesmo repositório**: (a) `execute-esql` assíncrono com orçamento de 300 s, `keep_alive` derivado, polling de 10 s e `DELETE` do job — a parte cuidadosa; (b) grafo de investigação por **interpolação de string** com escape que só troca `"` por `\"` e **não escapa barra invertida**, síncrono, sem orçamento; (c) "validação" de regra com `fetch_size: 0`, **parâmetro que não pertence à API ES\|QL**, de modo que a validação provavelmente **executa** a query. **Nenhum dos três usa os parâmetros nomeados `?param` + `params[]`** | PARTIAL / anti-padrão | `src/elastic/client/esqlClient.ts`; `esc()` em `src/elastic/service/investigateService.ts:331` e `escapeEsql()` em `src/elastic/service/attackDiscoveryService.ts:706`; `src/elastic/client/rulesClient.ts` | agente 6. A revisão de harness **não pôde adjudicar** esta camada (está fora do corpus dela) |
| C04 | Tools ES\|QL customizadas **com parâmetros nomeados** `?param` e search templates estão **na config e não na implementação**: `ElasticsearchMcp::new_with_config()` descarta `config.tools` e `config.prompts` | EXPERIMENTAL (declarado `/* WIP */`) | `elastic-mcp.json5`; issue #264 | agente 6 |
| C07 | **Parametrização de VQL correta e sistemática**: todo valor não confiável vai como variável de ambiente de query (`VQLCollectorArgs.env`) referenciada por nome com prefixo `Mcp` **para não colidir com aliases de coluna**; os poucos identificadores que precisam aparecer no texto são validados por regex ancorada | IMPLEMENTED | `velociraptor_mcp_server/client.py:20-50`; `tests/test_hardening.py` inclui `test_query_variables_never_shadow_columns` | agente 9 |
| C05 | VQL arbitrária; a única "validação" é exigir a substring `SELECT` e proibir `;` final; o filtro anti-injeção usa sintaxe SQL (`;`, `--`) em contexto VQL | DECLARED (ineficaz) | `src/megaraptor_mcp/error_handling/validators.py:validate_vql_syntax_basics`; audit interno do projeto: *"VQL Query Injection Risk … Current mitigation: None"* (`.planning/codebase/CONCERNS.md:52-84`) | agente 9 |
| C06 | **Não existe caminho de VQL crua** — não é "desabilitado por config", não existe tool; `policy.Engine.RawVQLAllowed()` retorna `false` incondicionalmente e `config.Validate()` **rejeita o startup** se `allow_raw_vql: true`; escritas usam **RPCs tipadas em protobuf**, sem construção de string de query | IMPLEMENTED | `internal/policy/policy.go`, `internal/config/validate.go`, `internal/velociraptor/grpcclient_flows.go` | agente 9 |
| C08 | **Injeção de SQL confirmada**: `"PRAGMA table_info(%s)".formatted(tableName)`; `executeOsquery(sql)` repassa a string direto a `ProcessBuilder` sem allowlist, denylist, parsing ou limite de linhas | IMPLEMENTED (defeito verificado) | `OsqueryService.java:112`; `OsqueryService.java:51-99` | agente 9 |
| C01 | Limite operacional dominante **não é de linhas, é de forma**: janela de query de **800 caracteres** e corte de streaming em **120 segundos** ⇒ KQL agentic curto e iterativo, não hunts monolíticos | DECLARED `[DOC]` | documentação (sentinel-mcp-billing) | agente 8 |
| E06 | Geração de regra Sigma por LLM (LoRA SFT sobre Mistral-7B / Phi-4); a métrica "sintática" é um heurístico próprio de 5 checagens — **sem `sigma-cli`, sem pySigma, sem spec, sem conversão para backend** | EXPERIMENTAL (artigo) | §VI do artigo; **nada liberado** (sem código, dataset, adaptadores, prompts do juiz) apesar de se autodescrever *"a reproducible pipeline"* | agente 15, **leitura isolada** |

**Abordagem melhor evidenciada.** O eixo D02 (+D03 como superfície): conversão determinística com
negociação de capacidade **antes** de gastar a conversão, erros tipados que distinguem *"a regra
está errada"* de *"o alvo não expressa isto"* (`SigmaFeatureNotSupportedByBackendError`), e
enumeração em vez de geração para escolhas finitas. O argumento mais forte a favor **vem de um
relatório cujo sujeito não usa o conversor** (D07, outro autor): quem escreveu as 19 traduções
conhecia os quatro produtos e ainda assim entregou um `LIKE` dependente de ordem, um
`http.request.method == "GET"` inventado e `TO_LOWER()` inconsistente entre suas próprias cinco
queries ES|QL — **as falhas não são ignorância das plataformas, são a ausência de um conversor
mecânico**. **Limites, enumerados:** (i) indireção logsource→índice (a mesma
`category: process_creation` resolve para Sysmon EID 1 e Security EID 4688 com nomes de campo
diferentes); (ii) logsource parcial; (iii) granularidade de EDR não representável; (iv)
modificadores e features não suportados (`near` fora da spec v2.1.0; agregação por pipe rejeitada
⇒ as 87 regras de `unsupported/` **não são convertíveis**; `utf16le` na spec e ausente da
implementação; RE2 rejeita backreference/lookaround que funcionam em Python; conversão de
correlação limitada a 4 membros de um enum fechado); (v) placeholders exigem suporte da
ferramenta, e a spec é normativa (*"If the tool isn't able to handle placeholders, it must reject
the rule"*); (vi) **nada no ecossistema testa portabilidade** — o CI de D01 exercita `golang_expr`
e THOR, o de D02 usa `TextQueryTestBackend`, o de D03 nenhum backend real, e 4 dos 33 backends
instalam de `git+https`.

**O que nada no corpus faz.** (a) **Nada estabelece que uma query convertida encontra dado num
índice real** — isso só se resolve por execução, e só D01 e D05 executam algo (V4). (b) Três
classes de defeito são **decidíveis por código e não são checadas por ninguém**: satisfiabilidade
de predicado (um `status: test` insatisfazível — `CommandLine: 'RunWizard'` AND
`CommandLine|re: '\{GUID\}'` — passa por yamllint + JSON Schema + `sigma check` + `test_logsource`
e é publicado), **efetividade** de filtro (distinta de *referência* de filtro, que `sigma check`
valida), e chaves YAML duplicadas (invisíveis a todo validador do corpus porque o loader já
colapsou a chave — custo da correção: uma regra `yamllint key-duplicates`). (c) **Parameterização
não é resolvida por nenhuma referência**: nem D04 nem D06 têm campo `parameters[]` ou convenção de
placeholder; ~4% das queries Sentinel usam um `let timeframe|lookback|starttime` nomeado e **6,5%
contêm algo que parece placeholder** (`<…>`, `TODO`, `YOUR_`) — texto que o analista precisa editar
à mão sem nada declarar que precisa ser editado. Existem **dois primitivos parciais em outras
referências**, que D04/D06 não creditam: placeholders Sigma + `|expand` (23 regras em
`rules-placeholder/`, 34 ocorrências em 25 arquivos, nomes canônicos `%Administrators%`,
`%DomainControllers%`…, com obrigação normativa sobre a ferramenta consumidora — **adoção de
0,6%, sem tipo**) e a macro `_filter` da Splunk (**100% de adoção**, costura única de tuning, sem
tipo). O enunciado honesto é: **não resolvido nos dois corpora de hunt; primitivos existem
alhures.**

---

## 6. Investigation Execution

**Definição.** Rodar a query ou a coleta contra telemetria real, sob controle de volume, tempo,
autoridade e escopo, e devolver resultado utilizável ao analista ou ao agente.

| Ref | O que faz | Maturidade | Artefato impositor / evidência | Independência de autor |
|---|---|---|---|---|
| B04 | **A única referência do escopo de harness que toca telemetria real**: 46 tools sobre cluster Elasticsearch/Kibana vivo (ES\|QL, detection engine, Cases, Attack Discovery, risk scores), com o loop agêntico vivendo **no host**, guiado por 5 `SKILL.md` procedurais | IMPLEMENTED | `src/tools/*.ts`, `src/views/*/mcp-app.html`, `scripts/build-views.js`; 43 suítes de teste + CI + harness de permissões contra cluster vivo | agente 6. **Delega a análise de contrato de tool/ES\|QL a C03**, do mesmo autor ⇒ fonte única nessa camada |
| C02 | 167 tools MCP medidas **no código** em 30 módulos (120 read-only, 47 mutantes) + 3 de núcleo; o único caminho para telemetria bruta de endpoint é `falcon_search_ngsiem` via CQL e RTR read-only por host | IMPLEMENTED | extração por parsing de `self._add_tool(` em `falcon_mcp/modules/**.py`; `falcon_mcp/server.py:299-330` | agente 8 |
| C02 | **Ausência verificada por grep negativo**: não há process tree geral de host, timeline de host nem ThreatGraph; confirmado pelos issues abertos **#568** e **#519** do próprio projeto | IMPLEMENTED (ausência) | `falcon_mcp/modules/guardian.py:1952-1960, 1982-1990` (as 25 tools "guardian" operam sobre **sessões de agente de IA (AIDR)**, não endpoints) | agente 8 |
| C07 | **Os melhores caps dos três Velociraptor**: `min(config, pedido)` → `max_row` + `timeout` **dentro do protobuf** → **cancelamento do stream** ao atingir o cap → truncagem; mais `max_output_chars` 32000 descartando **linhas inteiras** e **declarando a omissão com números** | IMPLEMENTED | `client.py:159-222`; `tests/test_hardening.py` (12 KB, nomes-como-especificação, rastreio a MCP-1..8) | agente 9 |
| C06 | Execução sob política: 20 tools read-only + 8 approval-gated; `max_rows` 500 com fallback fail-closed de 100, `boundLimit` clampando o pedido, `ClientLimit` no protobuf; `velo_preview_hunt_scope` estima escopo **antes** de criar hunt | IMPLEMENTED (um ponto UNVERIFIED) | `internal/policy/policy.go`, `internal/mcpserver/server.go`; `max_result_bytes` declarado com **ponto de aplicação não verificado** | agente 9 |
| C05 | Superfície máxima: VQL arbitrária + coleta de artefato arbitrário + hunt CRUD + quarentena de rede + 18 tools de deployment (SSH/WinRM/cloud/destroy/rotate) | IMPLEMENTED (sem contenção) | `src/megaraptor_mcp/tools/*.py`; caps **ineficazes** — `max_row` não é populado no protobuf e `"LIMIT" not in query.upper()` casa `UNLIMITED` | agente 9 |
| C03 | **Nenhum guard contra query cara ou ilimitada**: nenhum `LIMIT` imposto, nenhum allowlist de índice, nenhum teto de linhas/bytes em `execute-esql`, nenhuma validação sintática antes de executar; a cláusula de tempo do grafo **desaparece silenciosamente** quando `timeRange` não casa `^now-(\d+)([dhm])$` | PARTIAL / anti-padrão | §7.2 de C03; único limite real é tempo (300 s) + `LIMIT 3` hard-coded nas sub-queries | agente 6 |
| C01 | Execução documentada sob 800 caracteres de query e 120 s de streaming; fluxo canônico documentado de data exploration; `deploy_agent` é a única escrita documentada | DECLARED `[DOC]` | docs Microsoft; **banner de prerelease** em data exploration, triage e custom tools; **nenhuma página consultada declara data de GA** | agente 8. Contrato e documentação, **não comportamento observado** |
| C08 | Wrapper de `osqueryi` local: 11 tools, 10 canned + `executeOsquery(sql)` como escape hatch; escopo de impacto = **um host** | IMPLEMENTED | `OsqueryService.java` | agente 9 |
| D05 | **Execução agendada real**, não interativa: replay de attack data via HEC num container `splunk/splunk:latest`, roda o SPL e **asserta** `>= expected_results`; `expected_results: 0` expressa teste negativo no mesmo mecanismo; `sys.exit(1)` se `total_fail >= 1`; **2.085/2.186 = 95,4%** | IMPLEMENTED | loop de teste descrito em D05 §10.1; comandos em §17 | agente 12, fonte única |
| B02/B03 | Executam um **pipeline**, não uma query: B02 sobre um arquivo de alerta; B03 sobre um corpus JSONL de 50 linhas. Nenhum SIEM, EDR ou linguagem de query na árvore | EXPERIMENTAL | B02/B03 §8; verificado por grep de KQL/SPL/ES\|QL/VQL/Sigma | agente 5 |
| A01/A02 | **Proíbem explicitamente** a execução: *"You MUST NOT execute queries or validate results in this skill"*, *"Do NOT determine whether the behavior is suspicious or anomalous"* | DECLARED (proibição por design) | `.github/skills/hunt-analytics-generation/SKILL.md` | agente 1. **Proibição é design, não lacuna** (M-10b/§8 da revisão de metodologia: `stage_mode: forbids` ≠ `absent`) |

**Abordagem melhor evidenciada.** C07 no eixo de execução: caps aplicados **no protocolo**
(dentro de `VQLCollectorArgs`), cancelamento do stream, truncagem honesta e — o item de maior
valor por linha — **declaração numérica da omissão**, para que o modelo não conclua "só 3
detecções" a partir de uma amostra. **Limites:** `read_only` tem **default `false`**,
`.env.example` traz `SSL_VERIFY=false`, não há allowlist de artefato, não há aprovação humana e
não há auditoria estruturada (`client.py:195` loga a VQL completa **sem redação**). A distância
entre o perfil default (ALTO) e o melhor perfil possível (BAIXO) é a maior dos três e é governada
por **uma variável de ambiente**.

**O que nada no corpus faz.** (a) **Nenhuma ligação entre um artefato de hipótese e um mecanismo
de execução** — o estágio existe como transporte (C-series), como pipeline sobre fixture (B02/B03)
ou como detecção agendada (D05), nunca como "esta hipótese foi executada contra esta população
nesta janela". (b) Nenhuma execução sobrevive a restart de processo: `resume_tested` é **false em
11/11** no escopo de harness; mesmo onde há store durável (`SqliteSaver` em B03), a propriedade
headline é marcada **UNVERIFIED** pelo próprio relatório, porque os testes de HITL usam
`build_memory_checkpointer()`. (c) Pior: onde há store durável, **o contador de orçamento não vive
nele** — `ToolBroker._calls_used` é dict em memória de processo, e restart é o caminho *esperado*
do gate HITL (B03 W4). (d) Nenhuma referência reporta número de latência, de tokens ou de custo.

---

## 7. Entity Correlation

**Definição.** Resolver linhas de resultado em entidades tipadas (host, conta, processo, arquivo,
IP), ligar entidades entre fontes e no tempo, e pivotar com motivo registrado.

| Ref | O que faz | Maturidade | Artefato impositor / evidência | Independência de autor |
|---|---|---|---|---|
| D06 | **`entityMappings` — o conceito mais valioso do corpus nesta capacidade**: ligação declarativa coluna→entidade tipada, 13 tipos de entidade; converte uma tabela em objetos. **Adoção: 169 de 1.245 queries reais (13,6%)**; 1.076 queries (86,4%) não têm nem `entityMappings` nem o padrão legado `extend Account_0_Name` | PARTIAL | `Hunting Queries/**`; contagens: `entityMappings` 169, `entityMappings[].entityType` 344, `[].fieldMappings` 344 | agente 11 |
| D05 | `finding:` / `intermediate_findings:` / `threat_objects:` com invariante **imposta por schema**: o `type` ∈ {TTP, Anomaly, Correlation, Hunting} **determina** a combinação permitida. `Finding` exige **exatamente UMA** entity; `IntermediateFindings` exige `entities` com `minItems 1` e `uniqueItems`; `ThreatObject` exige `{field, type}` | IMPLEMENTED | `schemas/EventBasedDetection.schema.json`; `finding:` presente em 1.083 arquivos = TTP 1.068 + Correlation 15 — **identidade aritmética** que confirma a invariante | agente 12, **fonte única** (§4.1 da revisão de detecção: **não registrar como corroborado por D08**) |
| D05 | RBA: separa *contribuir risco* de *alertar*, com limiar por **diversidade de técnica**; `drilldown_searches` em 86,4% das detecções como mecanismo de pivot | IMPLEMENTED | D05 §9.7, §9.6 | agente 12 |
| A01 | **Modelagem do comportamento como grafo de entidades antes de qualquer query** (`User → modifies → Registry Key → triggers → Process`), herdada da linhagem OSSEM-DM; nos 26 hunts legados aparece como vocabulário de relacionamento semi-estruturado ("Process created Process", "User authenticated Host") | IMPLEMENTED (conteúdo) / DECLARED (skill) | `docs/hunts/windows/*/notebook.md`; `.github/skills/hunt-analytics-generation/references/analytic-template.md` | agente 1 |
| A01 | Joins reais nos analytics legados: 13 dos 26 hunts usam `INNER JOIN` (até 4), com chaves `TargetLogonId` / `ProcessGuid` — e **nenhum predicado temporal**: a *"time window of 1-2 seconds"* que o hunt realmente precisa vive em prosa de `Hunter Notes` | PARTIAL | `docs/hunts/windows/*/notebook.md`; A01 marca como *"lacuna real"* | agente 1 |
| E05 | **Modelo fato/relação/requisito com encadeamento emergente**: uma `Ability` declara `requirements` como relações entre fatos, seus executores declaram `parsers` que **extraem fatos** da saída; o `PlanningService` expande o produto cartesiano e **descarta** links com variáveis não resolvidas. A ability de movimento lateral só se torna executável depois que a descoberta aprendeu a aresta `(remote.host.fqdn) -[has_admin]-> (domain.user.name)` | IMPLEMENTED | verificado em código real (E05 §8.2), não em documentação | agente 14. **Categoria diferente** (plataforma de emulação, lado atacante) — R2 proíbe comparar com os corpora de detecção |
| C03 | Grafo de investigação: sub-queries ES\|QL com `LIMIT 3` hard-coded por relação de grafo, montadas por interpolação de string | PARTIAL / anti-padrão | `src/elastic/service/investigateService.ts:331`; o trade-off nomeado por B04: `LIMIT 3` é decisão de produto escondida numa string de query, logo *"o analista nunca sabe que existiam 400 hosts"* | agente 6 |
| B04 | Grafo de entidades, vereditos e seleção de alertas vivem **exclusivamente em `useState` React dentro do iframe**; grep por `localStorage\|sessionStorage\|indexedDB` em `src/` retorna vazio; a única persistência é um caso Kibana | PARTIAL | `src/views/alert-triage/components/ThreatClassifier.tsx`, `src/elastic/service/casesService.ts` | agente 6 |
| D01 | **Correlação é estruturalmente indisponível no corpus ativo**: **zero** regras `correlation:`; `timeframe:` só em `unsupported/` (47) e `deprecated/` (1); `fields:` — o campo que diria ao analista o que pivotar — **0% em `rules/`**. O conteúdo de hunting que precisa de correlação põe em prosa (a regra Okta instrui *"Correlate this event with 'admin console' login…"*) | IMPLEMENTED (ausência) | `rules*/**`; `json-schema/sigma-correlation-rules-schema.json` | agente 10 |
| C02 | Sem ThreatGraph, sem process tree de host, sem timeline de host | IMPLEMENTED (ausência) | grep negativo em `falcon_mcp/`; issues #568, #519 | agente 8 |
| B03 | Correlação **por relevância lexical, não por proximidade no tempo**; sem janela temporal; uma fonte de dados; **sem grafo de entidades** | PARTIAL | B03 §6 (L392) | agente 5 |

**Abordagem melhor evidenciada.** D05, por uma razão estrutural e não estética: a relação
`type` → forma do alerta → entidades obrigatórias é **imposta por JSON Schema com
`additionalProperties: false` e enums fechados gerados do repositório**, de modo que uma detecção
que aponte para uma entidade, story, baseline ou Atomic GUID inexistente é **erro de build**. É
integridade referencial em YAML sem banco de dados. **Limites:** alvo único; `datamodel:` não
existe como **campo** (0 de 2.186) embora `datamodel` apareça dentro do SPL de **1.106 detecções
(50,6%)** — duas afirmações diferentes sobre coisas diferentes, **ambas verdadeiras**, e a
precisão precisa ser preservada ou criará contradição aparente mais adiante.

**O que nada no corpus faz.** (a) Nenhuma referência faz **resolução de entidade entre fontes**
(mesmo host/conta visto em telemetria de endpoint e em log de nuvem). (b) Correlação temporal é a
capacidade mais ausente em relação ao que o domínio exige: Sigma não a expressa no corpus ativo,
A01 não tem predicado temporal nos 81 analytics, B03 correlaciona por léxico, D06 não tem janela
em 68,7% das queries. (c) **Pivot com motivo registrado é prescrito e nunca mecanizado** — A04
exige *"registrando cada pivot com o que o motivou"* e não oferece mecanismo; o único pivot
encadeado documentado do corpus é a cadeia de cinco passos de `HUNT-0007` (3 passos scriptados),
num repositório de 23 commits.

---

## 8. Behavioral Analytics

**Definição.** Estabelecer linha de base, medir frequência/raridade e desvio, e distinguir
anômalo de malicioso sem confundir contagem com evidência.

| Ref | O que faz | Maturidade | Artefato impositor / evidência | Independência de autor |
|---|---|---|---|---|
| D04 | **O único gate analítico imposto do corpus**: exige `KEEP` **ou** `STATS … BY` em queries de autoria Elastic, forçando análise de frequência/raridade em vez de listagem bruta; resultado medido: **155 de 172 queries ES\|QL usam `STATS … BY`**; 96,5% dos hunts têm janela explícita | IMPLEMENTED | `hunting/definitions.py:49-75` + validador em CI | agente 11 |
| D06 | Repertório KQL analítico mais rico do corpus: `make-series` 58 ocorrências (4,7%), `series_decompose*` 8 (0,6%), `externaldata` 1,0%, `mv-expand` 9,2%, `join` 25% | PARTIAL | `Hunting Queries/**`; a pasta `BehaviorAnalytics/` é **100% stub de migração** (14/14) | agente 11 ⇒ irmão de D04 |
| D05 | `Baselines` como classe de conteúdo de primeira classe (nicho), com schedule próprio (`default_baseline.yml`, 1×/dia sobre ~24h) e enum fechado `BaselineEnum` (1.030) | IMPLEMENTED | `baselines/**`; `schedules/default_baseline.yml`; `schemas/Baseline.schema.json` | agente 12 |
| D05 | RBA com limiar por **diversidade de técnica** em vez de soma de score | IMPLEMENTED | D05 §9.7 (entregável-chave do relatório) | agente 12 |
| A01 | **Analytics alternativos múltiplos por hipótese**: 81 analytics em 26 hunts (~3,1 por hunt, até 8), cobrindo deliberadamente telemetria redundante para o mesmo comportamento (Security 4688 **e** Sysmon 1) — reconhecendo que visibilidade varia por organização | IMPLEMENTED (conteúdo, congelado) | `docs/hunts/windows/*/notebook.md` | agente 1. **Único no corpus**: nenhuma outra referência produz mais de um analytic por hipótese |
| A01 | A camada de skills de 2026 limita analytics a 5 e **não tem noção de cobertura redundante** | DECLARED | `hunt-analytics-generation/SKILL.md` | agente 1 |
| A04 | Baselining antes de chamar algo anômalo (checkbox 1 de Execute) | DECLARED | `references/peak-framework.md` | agente 2. Único do corpus a exigir a ordem |
| A06 | ~6 queries KQL de qualidade alta, incluindo Haversine manual para impossible travel e correlação com `join kind=inner` + janela, parametrizadas por `let` | DECLARED (conteúdo de ensino) | `skills/secops/siem-rules/SKILL.md`; **não existe nenhum arquivo `.kql`/`.spl`/`.yml` no repo** — `git ls-files` só retorna `.md`, `.rb`, `.json`, `.yaml`, `.js`, `.sh` | agente 3; segunda onda |
| B01 | `MLTrafficClassifierAgent` (1.103 linhas) e `AIPacketAnalyzerAgent` (779 linhas, Zeek + Pinecone RAG) **nunca são adicionados como nós** do grafo, embora `ARCHITECTURE.md` desenhe um deles dentro — o que é falso. Anti-padrão registrado: **linha de base derivada da própria população sob teste** | DECLARED / anti-padrão | B01 §1, §3.2 | agente 4, leitura isolada |
| E06 | Gera regra Sigma por LLM e mede "seletividade" como **julgamento semântico de um LLM**, declaradamente *"not empirical alert selectivity measured on labeled telemetry"* | EXPERIMENTAL | artigo §VI | agente 15, isolada |

**Abordagem melhor evidenciada.** D04 — não pelo sofisticamento analítico (D06 tem repertório
maior), mas porque é o único lugar do corpus onde a disciplina analítica é **imposta**: o gate
`KEEP`-ou-`STATS…BY` produz 155/172 de conformidade, enquanto `LIMIT`, listado nas *mesmas*
"Query Best Practices" e **não gated**, aparece em 37%. O par é um experimento natural dentro de
um único repositório. **Limites:** o gate vale só para queries de autoria `Elastic`; não diz nada
sobre correção semântica (o AST é parseado contra schema vazio); EQL e OSQuery — 30% das queries —
não passam por parser nenhum; licença **Elastic License 2.0**, e D04 marca como **UNVERIFIED** se
"software" na ELv2 cobre conteúdo de regra/hunt como cobre código.

**O que nada no corpus faz.** (a) **Nenhum scoring de anomalia é validado contra dado rotulado** —
E01 estabelece o teto (sem rótulo por evento, sem corpus benigno, sem rótulo negativo) e E06
substitui a medição por juiz LLM. (b) Nenhuma referência mede **recall**: `match_count: 1` em D01
prova não-vacuidade, não cobertura. (c) Nenhum loop aprende de um falso positivo: as duas únicas
instâncias de detecção alterada em resposta a comportamento medido no corpus inteiro são o
`known-FPs.csv` de D01 (87 FPs observados contra baselines limpos — tuning como **dado de
exceção**, não como mudança de regra) e o ciclo `rev:` de Suricata em D07 (n=1, forçado por
rotação real de infraestrutura do operador). (d) B02 documenta o anti-padrão mais perigoso desta
capacidade: `+0,10 × loop_count` somado ao `anomaly_score`, de modo que **o ato de investigar de
novo eleva a severidade reportada sem qualquer evidência nova**. A regra derivada é explícita: o
contador de iteração **nunca** deve entrar em cálculo de score ou severidade.

---

## 9. Evidence Management

**Definição.** Capturar o que foi observado com procedência, integridade e redação, de modo que a
decisão seja reconstruível e que evidência sintética nunca se confunda com evidência coletada.

| Ref | O que faz | Maturidade | Artefato impositor / evidência | Independência de autor |
|---|---|---|---|---|
| B03 | `audit.jsonl` **encadeado por SHA-256**, detectando edição, deleção e reordenação; redação de segredo aplicada **antes** da persistência; `TOOL_CALL` escrito **antes** de o handler rodar (*"a handler that hangs or crashes the process still leaves evidence that it was called"*); vocabulário fechado de ações; e `POLICY_EVALUATED.details.inputs` registrando os inputs completos da decisão ⇒ **decisão determinística reexecutável offline a partir do log** | IMPLEMENTED | B03 §11, P10; `tests/test_security.py:22-28` para o choke point | agente 5. **Travessia real com C06** (agente 9) sobre "auditoria como controle, escrita antes da execução" |
| B03 | Limites declarados pelo próprio projeto: cadeia **tamper-evident, não tamper-proof**; **prompt e response não são auditados** (W11), logo investigação forense de prompt injection exige correlacionar log com checkpoint; e o checkpoint é *"persistido sem hash nem assinatura"*, fora do threat model (W10) — **a metade necessária para reconstrução é a metade desprotegida** | PARTIAL | B03 W10, W11 | agente 5 |
| C06 | **Auditoria como controle fail-closed**: JSONL 0600 com rotação; `Event` com `case_id` / `request_reason` / `approval_id` / contadores; outcomes `success`/`blocked`/`error`/**`attempt`** (*"Blocked is not an error: it means a control worked"*); `gateAuditForWrite` **recusa a operação** se o registro falhar, **com a aprovação intacta**; sanitização com excisão de PEM | IMPLEMENTED | `internal/mcpserver/server.go:gateAuditForWrite` | agente 9 |
| C06 | **Rastreabilidade a investigação**: `case_id` + `reason` + `requester` **obrigatórios** em toda escrita, validados e persistidos | IMPLEMENTED | `internal/mcpserver/*`, `internal/approval/*.go` | agente 9. Único dos três Velociraptor com isso (C05 e C07: nenhuma) |
| E05 | Evidência de execução estruturada **nativamente**: `operation_<id>.json` com um registro por link, contendo `command`, `plaintext_command`, `delegated_timestamp`, `collected_timestamp`, `finished_timestamp`, `status`, `platform`, `executor`, `pid`, `agent_metadata`, `ability_metadata`, `operation_metadata`, `attack_metadata` | IMPLEMENTED | `app/objects/c_operation.py::write_event_logs_to_disk()` | agente 14. É **exatamente** o ground truth que E03 identificou como ausente em ART — mas E03 e E05 são **irmãos** ⇒ fonte única |
| E01 | Procedência do dado como artefato: 14 chaves de metadados + `simulation.adversary_view` (transcrição literal do console do operador: comandos Empire/Covenant/Metasploit, saída, agentes, alvos) — documentação de intenção de altíssima qualidade, **não** plano executável | IMPLEMENTED (dado) | `datasets/*/_metadata/*.yaml` | agente 13 |
| B05 | O **único registro de hunt persistido do corpus**: 4 hunts como páginas Markdown com frontmatter de 14 chaves **100% uniforme**, hipótese em prosa, escopo de fontes declarado, as queries efetivamente rodadas, achados e lista explícita de detecções produzidas | IMPLEMENTED (conteúdo, n=4) | `10-hunts/*.md`; verificado chave-por-chave nos quatro arquivos | agente 7 |
| B05 | **Nenhum hunt é reproduzível a partir do artefato sozinho** — toda query depende de um valor retido | PARTIAL | B05 §13 | agente 7 |
| D01 | `known-FPs.csv`: 87 falsos positivos empiricamente observados contra 7 baselines de SO limpo, **com a própria higiene validada** (`matchgrep.sh` checa que o ID existe, que o título casa e que o ID não aponta para `deprecated/`, senão `exit 4`) | IMPLEMENTED | `tests/known-FPs.csv`, `matchgrep.sh` | agente 10 |
| B04 | **Nenhuma telemetria de investigação é persistida**: dois eventos anônimos (`mcp_tool_called`, `view_rendered`); o único artefato durável é um caso Kibana | PARTIAL | `src/tools/analytics.ts` | agente 6 |
| B02 | Spans de trace anexados ao **estado** e não a um vendor (45 linhas de stdlib, `finally` garante `duration_ms`, exceção re-lançada após registro) — bom padrão, servido por endpoint GET **não autenticado** e perdido no restart | PARTIAL | B02 P2 | agente 5 |
| C07 / C05 | Sem auditoria estruturada. C07 loga a VQL completa **sem redação** (`client.py:195`); C05 devolve **chave privada de API no corpo da resposta de uma tool** | DECLARED (ausência) | `client.py:195`; `src/megaraptor_mcp/tools/deployment.py` | agente 9 |
| B01 / B02 / B04 | **Evidência sintética não marcada — classe de falha, não três bugs.** B01: gerador de tráfego simulado emite exatamente os IPs/portas que o detector casa (`185.220.101.50:4444`, `203.0.113.45:31337`), o rótulo `"suspicious": True` já está escrito no literal da fixture, e `_save_pcap_file` escreve um `.pcap` contendo `Raw(load=b"simulated_data")` — arquivo **indistinguível, pelo nome, de uma captura genuína**. B02: `scout.py:24-25` instrui *"If no log lines are present in the input, synthesise what the logs would look like"*, e essas linhas são publicadas sob `## Raw Log Sample` **sem marcação**, inflando o anomaly score. B04: estado inicial da view de hunt é `DEFAULT_RESULTS` (8 linhas fabricadas) + `loadExampleInvestigation()` (8 nós, 7 arestas), sem nada marcando como demo além do rótulo de um botão | IMPLEMENTED (defeito verificado) | B01 §8.3, §8.4; `scout.py:24-25`; B04 §5.3/W3 | **três instâncias independentes em amostra de cinco, por três autores diferentes** (agentes 4, 5, 6) ⇒ travessia real e a classificação como categoria de falha |

**Abordagem melhor evidenciada.** O par B03 + C06, e vale notar que **são autores diferentes**
(agentes 5 e 9) convergindo na mesma propriedade: a auditoria é um **controle**, não telemetria —
escreve-se antes da execução, e a falha de escrita **recusa a operação**. C06 vai um passo além ao
exigir `case_id`/`reason`/`requester` e ao tratar `blocked` como outcome de sucesso de controle.
**Limites:** B03 é 1 commit, 0 stars, 0 issues, sem arquivo `LICENSE` (apesar de MIT em
`pyproject.toml` e badge), e **toda a metade LLM não tem cobertura de teste**; C06 é 0 stars,
~2 dias de atividade, e carece de integridade da cadeia e de identidade de sessão. Nenhum dos dois
foi revisado por ninguém além do autor.

**O que nada no corpus faz.** (a) **Nenhuma memória entre execuções**: os únicos artefatos
duráveis cross-run que alguém produz são um registro de caso (B04 → Kibana Cases) e git (B05) —
**nunca um índice de investigações passadas** (0/11 no escopo de harness). (b) Nenhuma referência
protege o **state store** com a mesma disciplina do log, embora os dois sejam necessários para
reconstruir uma decisão. (c) **Procedência como campo tipado obrigatório de saída existe em 1 de
11** (o `used_llm` de B03). A corretiva generalizável, enunciada por B01 a partir de uma falha e
encontrada implementada por B03 em outro projeto (**travessia real, agentes 4 e 5**): procedência
e degradação precisam ser **campos tipados propagados ao artefato final** (`provenance`,
`degraded`), nunca linhas de log, com o caminho sintético **opt-in** e nunca consequência
automática de erro de permissão.

---

## 10. Detection Engineering

**Definição.** Promover um resultado de hunt a detecção durável, testá-la contra telemetria,
empacotá-la, afiná-la e retirá-la, com a decisão de promover (ou não) registrada.

| Ref | O que faz | Maturidade | Artefato impositor / evidência | Independência de autor |
|---|---|---|---|---|
| D05 | **O único ciclo test → deploy → tune → retire completo do corpus.** Teste: attack data → replay HEC → container → asserta contagem, `expected_results: 0` como teste de FP no mesmo mecanismo, `exit 1`, 95,4%. Deploy: `contentctl-ng build` → `DA-ESS-ContentUpdate.tar.gz` → Splunkbase/ESCU, com `appinspect` comparando contra o release anterior. Tune: `_filter` em 100%. Retire: `deprecation_info{reason, removed_in_version, replacement_content}` + **380 tombstones versionados** em `removed/` | IMPLEMENTED | D05 §10.1–§10.5; 4 workflows de validação por PR + 5 workflows agendados de manutenção | agente 12, **fonte única** |
| D05 | Lacuna nomeada: `--mode CHANGED` significa que **regressão transitiva não é gated** — mudança numa macro compartilhada quebrando detecções não tocadas passa | PARTIAL | D05 §13 | agente 12 |
| D01 | Gate comportamental **existe, está implementado e está desarmado**: `regression_data/README.md` torna `regression_tests_path` obrigatório para `test`/`stable`, e o CI passa `--ignore-validation`, degradando para warning. **86,3% das regras `test`/`stable` nunca casaram um evento em CI.** Lição que o próprio D01 extrai: *"retrofitar a exigência depois de 3.000 regras é politicamente impossível"* | PARTIAL | `tests/regression_tests_runner.py:647,668-677`; cobertura positiva 13,7% (470 EVTX) | agente 10 |
| D01 | Gate de FP **isenta estruturalmente o subconjunto de hunting**: `matchgrep.sh` descarta achados `"RuleLevel":"low"` antes de avaliar, e **56 das 140 regras de `rules-threat-hunting/` são `low`** ⇒ o conteúdo de hunting é o menos testado contra FP na referência que melhor testa FP | IMPLEMENTED (viés verificado) | `matchgrep.sh`; contagem de níveis em `rules-threat-hunting/` | agente 10 |
| D01 | Retirada: `deprecated/` (172 regras) + `unsupported/` (87, cemitério separado para **sintaxe** obsoleta), índice `deprecated.csv/json` gerado por cron mensal com razões inline (`status: deprecated # Needs to be a correlation rule`); unicidade de UUID imposta **incluindo diretórios retirados**, o que impede reciclagem de ID | IMPLEMENTED | `deprecated/**`, `unsupported/**`, workflow de cron | agente 10 |
| D01 | Empacotamento: 5 ZIPs fatiados a partir de enums **ordenados** `status × level`, zero curadoria manual — **mas as regras de hunting não entram em nenhum pacote de release**, embora `tests/sigma-package-release.py:20-29` suporte `th` e `release.yml:48-52` invoque só `generic` e `generic et` | IMPLEMENTED / lacuna verificada | `release.yml:48-52`; `tests/sigma-package-release.py:20-29` | agente 10 |
| D07 | **A única demonstração de hunt → detecção em nível de texto de query** do corpus, com a decisão de engenharia nomeada em três casos: *constraint demotion* (restrição de processo-pai sai da lógica e vira prosa de tuning + restrição de URL adicionada — precisão-num-ambiente torna-se recall-entre-ambientes), *constraint inversion* (allowlist positiva de pai → negativa "qualquer coisa menos deploy gerenciado", com argumento de durabilidade) e *promoção verbatim* (`finger.exe` + `@`, `level: high`). Mais o **mensurável de estreitamento**: 34 citações de técnica no hunt → 13 na detecção, **exposto em vez de escondido** | IMPLEMENTED (conteúdo) | diff por página contra `sigma/*.yml`; 11/11 cópias embutidas byte-idênticas às canônicas (re-derivado pelo pesquisador) | agente 7; **a única travessia de autor da série D** |
| D07 | Única referência com **ciclo de vida pós-publicação funcionando** — e só num formato: `rev:` de Suricata. Regras publicadas 2026-08-28 pinando porta de C2 observada; operador rotacionou domínio e porta duas vezes em 16 minutos em 2026-08-31; em 2026-09-02 `sid:9100001` perdeu o pin de porta com justificativa escrita, `sid:9100002` manteve **lista** de três portas observadas com a razão declarada, `rev:` incrementado, reclassificação de superfície de FP **datada** no README. As 11 regras Sigma do mesmo repo têm **1 commit cada** — nenhuma jamais foi modificada — e a escada `experimental → test → stable` **nunca foi percorrida** | IMPLEMENTED (n=1) | `suricata/componenttask33.rules`; `git log` por arquivo | agente 7 |
| D02/D03 | Infraestrutura de conversão e validação (ver §5); `sigma convert -f savedsearches` pode emitir artefato importável | IMPLEMENTED | — | agente 10 |
| D08 | Metodologia de detection engineering como documento; prescreve checks de CI para um repositório com **zero CI**, e exige *"Known blind spots, evasion paths, and retirement criteria"* por regra onde **0 de 46 regras carregam qualquer desses campos**; todas as 46 permanentemente `experimental` | DECLARED | ausência de `.github/`, config e tooling | agente 12, fonte única; **segunda onda com custódia de sub-agente declarada** |
| D04 | Promoção hunt→detecção **explicitamente fora de escopo** (*"pivot into the UI"*) | DECLARED (escopo) | `hunting/README.md` | agente 11 |
| A06 | Uma regra Sigma completa e estruturalmente correta **como exemplo dentro de markdown**; regra de reuso *"Every successful hunt should produce at least one new detection"* | DECLARED (conteúdo de ensino) | `skills/secops/detection-engineering/SKILL.md`; `roles/soc-analyst/SKILL.md` | agente 3 |
| A01 | Procedência de detecção legada: `## Hunt Output` → ~40 links SigmaHQ em 21 de 26 hunts — **unidirecional e apodrecendo** (quantos ainda resolvem: **não verificado**) | PARTIAL | `docs/hunts/windows/*/notebook.md` | agente 1 |
| A01/A02 | **Proíbem** gerar detecção: *"MUST NOT generate new analytics, detections, thresholds, or validation logic"* | DECLARED (proibição por design) | `.github/skills/*/SKILL.md` | agente 1 |

**Abordagem melhor evidenciada.** D05, sem concorrente próximo: é a única referência onde a
afirmação "esta detecção funciona" se apoia em **execução** — replay de telemetria real dentro de
container, asserção de contagem e `exit 1` no CI — e onde um teste negativo é expresso no mesmo
mecanismo (`expected_results: 0`). **Limites:** alvo único (Splunk); `--mode CHANGED` deixa
regressão transitiva fora do gate; o `contentctl-ng==1.1.1` que faz o build é **closed-source sem
licença declarada e sem repositório público**, de modo que o conteúdo é Apache-2.0 e **o build não
é reproduzível a partir de código aberto** — a fraqueza mais consequente de D05 para reuso
externo; e os internos de `contentctl-ng` (como o replay é executado, como a macro `_filter` é
stubbed no teste, como `--mode CHANGED` resolve dependências, como os enums dinâmicos são
populados) são **gap permanente**, não alvo de amostragem. Somada a D01, a lição de engenharia
mais transferível do corpus é: **arme o gate desde a primeira regra**.

**O que nada no corpus faz.** (a) **A decisão de NÃO promover não é registrada em lugar nenhum** —
D07 descartou 5 das 7 queries de `HUNT-0006` sem `promoted: false`, sem nota de rejeição e sem
backlog, **incluindo duas que as próprias notas do autor avaliavam bem**. (b) Nenhuma referência
mede **recall** de detecção. (c) Nenhum feedback loop aprende de um FP. (d) Nenhuma referência
demonstra o ciclo **hunt → detecção → teste → deploy → tune → retire** de ponta a ponta: D07 é o
único que demonstra hunt→detecção e **não tem** teste, deploy ou retirada; D05 é o único que
demonstra teste→deploy→tune→retirada e **não tem** estágio de hunt. O modelo defensável é montado
**entre** referências, nunca encontrado numa só.

**Drifts spec↔implementação em aberto** (cada um fecharia com um fetch, que não foi feito):
tipos de correlação — D01 enumera **7** a partir do JSON Schema normativo, D02 enumera **8**
membros de enum em pySigma (incluindo `VALUE_MEDIAN`) **mais** um `SigmaCorrelationTypeLiteral` de
**10** strings (incluindo `temporal_extended`, `temporal_ordered_extended`) que não são membros do
enum. **Ambos provavelmente corretos sobre o próprio artefato; nenhum dos dois relatórios percebe
a divergência**; a consequência concreta e não enunciada é que uma regra de correlação usando
`value_median` ou os literais temporais estendidos pode ser **aceita por pySigma e rejeitada pelo
gate de JSON Schema** que o CI do SigmaHQ pina na tag `v2.1.0`. **Registrado com as duas
interpretações e a evidência faltante nomeada** (o enum `type` do schema de correlação na tag
exata `v2.1.0`, lido contra `SigmaCorrelationType` de pySigma 2.0.1 — um fetch de cada).
Outros drifts: `attack.stealth`/`attack.defense-impairment` usados em 1.508 tags e ausentes do
apêndice de tags da v2.1.0, enquanto `attack.defense-evasion`, que o apêndice lista, tem **zero**
uso ativo; JSON Schema auto-intitulado "V2.0.0 (2024-08-08)" pinado na tag `v2.1.0`; `utf16le` na
spec e ausente da implementação; sigma-cli 3.1.0 `pysigma <2.0.0` vs pySigma 2.0.1.

---

## 11. Continuous Hunting

**Definição.** Repetir hunts no tempo — agendamento, janelas sobrepostas, cadência deliberada
contra pontos cegos — e saber o que já foi procurado para não procurar de novo sem motivo.

| Ref | O que faz | Maturidade | Artefato impositor / evidência | Independência de autor |
|---|---|---|---|---|
| D05 | **O único agendamento de primeira classe do corpus**: `schedules/default_eventbaseddetection.yml` (`cron_schedule: 0 * * * *`, `earliest_time: -70m@m`, `latest_time: -10m@m`, `schedule_window: auto`) e `schedules/default_baseline.yml` (`10 0 * * *`, `-1450m@m` → `-10m@m`). **O offset de 10 minutos é margem deliberada para atraso de ingestão** — sem ele a busca leria janela parcialmente vazia e geraria **falsos negativos silenciosos**; a sobreposição (janela de 60 min a cada 60 min começando em -70m) cobre jitter de agendamento | IMPLEMENTED | `schemas/EventBasedDetection.schema.json` → `$defs.Schedule`: `custom_schedule` inline validado com pattern `^(auto\|\d+)$` e `^[+-]\d+(s\|m\|h\|d\|w\|mon\|q\|y)(@(s\|m\|h\|d\|w\|mon\|q\|y))?$` | agente 12, fonte única |
| D05 | `deployments/` **não existe** apesar de o README listá-lo; a função foi dividida entre `schedules/` e os campos `finding:`/`intermediate_findings:` | PARTIAL (doc desatualizada) | verificado na árvore git completa e no clone | agente 12 |
| D01 | Manutenção contínua por cron: índice `deprecated.csv/json` regenerado mensalmente; heatmap mensal de ATT&CK produzido por `sigma analyze attack count --min-score 0 --max-score 20` (**contagem bruta**, não cobertura) | IMPLEMENTED | workflows agendados do repo | agente 10 |
| E05 | `Scheduler` como serviço do core, para operações recorrentes | IMPLEMENTED | E05 §5.10 (`app/service/scheduler_svc.py` conforme inventário do relatório) | agente 14 |
| A04 | Cadência deliberada de hunts contra **blind spots** (endpoints não gerenciados, legacy/EOL, SaaS sem feed), com a razão declarada: *"This is where dwell time actually accumulates"*; e realimentação de cobertura ATT&CK *"com a data e o veredito"* | DECLARED | `references/peak-framework.md`; o arquivo que deveria acumular (`hypothesis-library.md`) é **estático e não tem campo de outcome** | agente 2 |
| A06 | Escada de cobertura de 5 níveis | DECLARED | `docs/quality-scorecard.md` + registry; **nunca medida** | agente 3 |
| D04 / D06 | Nenhum conceito de agendamento ou recorrência; nenhum campo de estado de ciclo de vida | — (ausência) | `hunting/*.toml` (10 campos, nenhum temporal de ciclo de vida); D06: estado de ciclo de vida codificado em **prosa de `description`** | agente 11 |
| C01 | Limite de **30 chamadas por minuto** como teto de ritmo documentado | DECLARED `[DOC]` | docs Microsoft (sentinel-mcp-billing) | agente 8 |
| B01/B02/B03/B04 | Nenhuma recorrência; nenhum run sobrevive a restart (`resume_tested: false` em 11/11) | — (ausência) | H7 da revisão de harness | agentes 4, 5, 6 |

**Abordagem melhor evidenciada.** D05 — e o item de maior valor não é o `cron` (trivial) mas a
**semântica da janela**: `-70m` a `-10m` rodando a cada hora é a única formulação do corpus que
trata explicitamente atraso de ingestão e jitter de agendamento, e é imposta por pattern de JSON
Schema quando a detecção sobrescreve. **Limites:** é agendamento de **detecção**, não de hunt —
`type: Hunting` em D05 é uma saved search que, por definição de schema, *"nunca alerta e nunca
pontua risco"*, logo o agendamento serve conteúdo cujo consumidor é humano; e o diretório
`deployments/` que o README anuncia não existe.

**O que nada no corpus faz.** (a) **Nenhum mecanismo impede re-rodar um hunt, nem sabe que um foi
rodado** (estágio 18 do modelo de ciclo de vida: vazio). Os dois únicos artefatos de contabilidade
de cobertura ao longo do tempo são camadas do ATT&CK Navigator — a de A01 (13 técnicas, ATT&CK
v10, **gerador quebrado**: `os.path.join(hunts_directory, "/**/", "metadata.yaml")` →
`/**/metadata.yaml`, verificado por repro de uma linha) e a de B05 (32 técnicas, **atual**,
re-derivada independentemente pelo pesquisador) — e **nenhuma das duas mede cobertura de
detecção**: a de B05 é gerada a partir de **frontmatter de página, não de tags de regra**, de modo
que `t1059.003`, tagueado numa regra Sigma publicada e ausente da página DET-0007, **nunca aparece
no mapa**; o artefato de cobertura mede **documentação**. (b) Nenhum hunt recorrente é ligado a uma
hipótese. (c) Nenhuma referência agenda **reavaliação** de hipótese.

---

## 12. Knowledge Management

**Definição.** Tornar o conhecimento produzido (internals, hunts, desfechos, catálogos, contratos)
recuperável, versionado, não-duplicado e consultável por humano e por agente.

| Ref | O que faz | Maturidade | Artefato impositor / evidência | Independência de autor |
|---|---|---|---|---|
| A06 | **O contrato de skill mais forte do corpus por imposição de máquina**: `schemas/skill.schema.json` com 13 campos obrigatórios, `additionalProperties: false`, `name` fixado por `^[a-z0-9]+(?:-[a-z0-9]+)*$` e obrigado a casar o diretório; `validate_skill_schema.rb` por PR; `validate_index.rb` valida `index.yaml` contra o filesystem **nas duas direções** (indexado-mas-ausente **e** presente-mas-não-indexado), mais ids/arquivos duplicados e referências órfãs role→skill | IMPLEMENTED | `.github/workflows/lint-skills.yml` | agente 3. Elimina por construção a classe de bug que A05 tem **aberta** (manifesto listando 20 de 22 skills, issue #13) |
| A06 | O limite exato: **45/45 de conformidade de frontmatter contra 10/45 de conformidade de corpo**; `SKILL_TEMPLATE.md` afirma *"This template matches the format ALL 45 shipped skills use"* e **duas de suas próprias seções são usadas por zero skills**; `finding.schema.json` citado por 45/45 e validado contra **zero** instâncias; **3 de 8 validadores sem workflow** — incluindo o `--check` do próprio scorecard, escrito para impedir exatamente a obsolescência que agora permite | PARTIAL | A06 W7, W8, P7.4, P7.5 | agente 3; segunda onda |
| A01 | "Knowledge Library" de internals do Windows (13 documentos substantivos) publicada como Jupyter Book | IMPLEMENTED (conteúdo) / **QUEBRADO** (build) | `docs/library/windows/**`; `resources/scripts/create_book.py` com bug de glob que o torna inoperante | agente 1 |
| A01 | Par **metadado estruturado + documento narrativo** com artefatos derivados: `metadata.yaml` + `notebook.md` por hunt (×26) | PARTIAL | `docs/hunts/windows/*/`; **três variantes incompatíveis de schema de metadados** | agente 1 |
| B05 | Frontmatter de 14 chaves **100% uniforme** em 4 páginas, consumido por `scripts/build-navigator-layer.py` para gerar `attack/navigator-layer.json` — **e o artefato comprovadamente atual**, re-derivado pelo pesquisador (32 técnicas, scores e comentários de atribuição idênticos) | IMPLEMENTED | `scripts/build-navigator-layer.py`; gate `--check` de drift **escrito e não ligado ao CI**, cujo filtro de path **exclui as páginas de conteúdo** ⇒ per R1, o gate é DECLARED | agente 7 |
| B05 | **Drift de template de corpo**: *"a tool cannot assume the body shape; only the frontmatter is machine-safe"* | PARTIAL | B05 §13 | agente 7 |
| D05 | `Analytic Stories` amarrando detecções; integridade referencial por **enums fechados gerados do repositório** (`StoryEnum` 362, `AtomicGuidEnum` 1.811, ATT&CK 858, `AllContentEnum` 3.192, com cardinalidades **diferentes por schema para o mesmo nome de enum** — assinatura de enum populado dinamicamente) | IMPLEMENTED | `schemas/*.json`; D05 §10.3 | agente 12 |
| D01 | Dívida de validação como **dado versionado e auto-validado**: `tests/sigma_cli_conf.yml` com `validators: [all, -x, -y]` + `exclusions: {rule-id: validator}` (~57 entradas agrupadas por comentário de categoria, uma com expiração: `# remove after pySigma 1.0.0 release`) | IMPLEMENTED | `tests/sigma_cli_conf.yml`; **ressalva**: `all` é o conjunto de checagens disponíveis, **não uma política coerente** — os três validadores de TLP são mutuamente contraditórios por construção, e é por isso que o SigmaHQ desabilita dois | agente 10 |
| D01 | Identidade estável: unicidade de UUID imposta **incluindo diretórios retirados** ⇒ ID nunca é reciclado | IMPLEMENTED | 4.052 regras, zero duplicatas (`grep -rh "^id: " … \| sort -u`) | agente 10 |
| E01 | Catálogo navegável gerado a partir dos metadados; notebooks de exploração gerados | IMPLEMENTED | `datasets/*/_metadata/*.yaml` → notebooks | agente 13 |
| E03 | **Cobertura publicada em múltiplas representações derivadas de fonte única**; badge de 1878 atomic tests gerado por workflow (`runner.py generate-counter`) | IMPLEMENTED | `.github/workflows/generate-docs.yml`; `atomics/Indexes/` | agente 14 |
| C06 | Catálogo curado como conhecimento **com anotação de risco**: `catalog/artifacts.yaml` (`target_os`, `category`, `risk_level`, `sensitivity`, `verified`) + **45 perfis DFIR**, com **listagem separada do uso** (`allow_list_all_artifacts` vs `AllowedArtifacts`) | IMPLEMENTED | `internal/dfir/catalog.go` (`KnownFields(true)`, rejeição de duplicata, validação de enum de `target_os`/`risk_level`) — **o loader de catálogo de maior integridade do corpus** (ranking de descoberta de schema, `reviews/telemetry-review.md` §8, posição 3) | agente 9 |
| C06 | **Fail-closed honesto para capacidade não validada**: 4 dos 5 templates de IOC falham com `ErrTemplateUnsupported` porque a validação em laboratório provou que os artefatos mapeados **não existem** no catálogo real do Velociraptor 0.76.3 — o projeto preferiu recusar a adivinhar | IMPLEMENTED | `internal/vql/render.go`, `internal/vql/templates.go` | agente 9 |
| C02 | **Documentação de campo como recurso MCP estático** (63 recursos `falcon://…`) referenciada por URI na descrição do parâmetro **e re-injetada inteira na resposta de erro** — a melhor recuperação em tempo de erro do corpus; estática, logo envelhece até alguém editar 320 KB de docs curadas | IMPLEMENTED | `falcon_mcp/resources/*.py`, `modules/base.py:132-144`, `:712-738`; recursos isentos de filtragem por design (`tool_filter.py`) | agente 8 |
| C05 | `vql_help(topic)` — 4 tópicos **hardcoded como constantes de string** — e `get_artifact` devolvendo `parameters`, `sources`, `precondition` e **`required_permissions`** (detalhe genuinamente bom: o modelo aprende o custo de autorização antes de tentar) | PARTIAL | `tools/vql.py`, `tools/artifacts.py`; **o catálogo ensina o modelo a lançar coleta em endpoint via VQL crua** (`collect_client(...)` no bloco de exemplos) ⇒ **conteúdo de catálogo é decisão de segurança** | agente 9 |
| C08 | Catálogo de "common queries" + **implementação dupla Skill + MCP** com framework de decisão explícito em `docs/skill-vs-mcp.md` | IMPLEMENTED | `.claude/skills/osquery/SKILL.md`, `docs/skill-vs-mcp.md` | agente 9 |
| A03 | Loop de feedback de campo anunciado como diferencial do README — tocou **só** `owasp-audit` e `dependency-audit`, **nunca** `threat-hunting` | DECLARED | A03 §10 | agente 2 |

**Abordagem melhor evidenciada.** A06 na camada de contrato (imposição bidirecional de manifesto
por CI, schema de frontmatter fechado, nome fixado por regex casando o diretório) e C06 na camada
de catálogo operacional (inventário curado com risco, loader de alta integridade, listagem
separada de uso). São **camadas diferentes do mesmo problema** e não competem (R2). **Limites de
A06, nomeados pelo próprio repositório:** *"The fixture harness validates expected evidence
strings, but it does not execute skills against targets, so real-world accuracy and
false-positive rates are tracked as `not measured` until an execution-based benchmark exists"* —
tudo que A06 impõe valida **forma**, nunca correção de saída; 5 de 45 skills têm fixture e
**nenhuma** delas é de secops, hunting, detecção ou IR. **Limites de C06:** a metadata de risco é
**advisory por doc-comment e não é consultada em runtime** (`source_risk_metadata` presente,
`consulted_at_runtime: false` — único caso do corpus), e o allowlist não viaja no protocolo.

**O que nada no corpus faz.** (a) **Nenhuma memória de investigações passadas.** Os únicos
artefatos duráveis cross-run são um caso (B04 → Kibana) e git (B05); o único índice de *logs*
passados é B03; **índice de investigações passadas: nenhum**. (b) Nenhuma referência evita hunt
duplicado, embora **dois autores diferentes prescrevam exatamente isso** (A03: *"Documentar gap +
backlog de ingestão"*; A06: *"Every unsuccessful hunt should document what was searched and why —
this prevents duplicate hunts"* — travessia real, agentes 2 e 3) e **nenhum dos dois ofereça
mecanismo**. (c) Nenhum corpus de hunt é consultável por hipótese ou por método de hunt (M-14).
(d) Nenhum modelo de cobertura estilo OSSEM/DeTT&CT existe: **0 de 14** no escopo de telemetria —
A01 cita OSSEM em **9 linhas de Markdown e 0 em código**.

---

## 13. Agent Orchestration

**Definição.** Decidir quem faz o quê, em que ordem, com que autoridade, com que estado durável, e
com que caminho de volta quando a evidência contradiz o plano.

| Ref | O que faz | Maturidade | Artefato impositor / evidência | Independência de autor |
|---|---|---|---|---|
| B03 | **A máquina de estados melhor engenheirada do corpus**: 11 fases, matriz explícita `ALLOWED_TRANSITIONS`, `validate_transition()` lançando `InvalidStateTransition`, 4 invariantes de modelo, docstring *"Anything not listed here is a bug, not a feature."*; topologia em estrela **sem arestas agente→agente**; `MAX_SUPERVISOR_TURNS = 12` | IMPLEMENTED | 19 testes de transição; `tests/test_state.py:71-76` assegura que não há transição do estado de espera para nenhum terminal | agente 5. **Governa triagem de alerta, não hunting** — o próprio B03 declara isso antes de se autoavaliar |
| B03 | **Roteamento determinístico com o LLM como conselheiro auditado**: `policy.evaluate()` → `deterministic_route()` → **depois** consulta o modelo sobre a mesma decisão → calcula concordância → registra divergência como override. A decisão autoritativa nunca é reatribuída. Subproduto operacional correto: taxa de override crescente é sinal de que política e realidade divergiram. Custo: uma chamada de LLM que não afeta o resultado, paga por observabilidade | IMPLEMENTED | B03 P1, L1 da revisão de harness | agente 5 |
| B03 | **Gate humano como suspensão, não como tool** (`interrupt()` + `SqliteSaver`), com o argumento decisivo preservado em código: *"In a ReAct loop, 'pause for a human' is just another tool the model may choose not to call — which means the control an auditor cares most about is exactly the control most easily talked away."* | PARTIAL | `src/graph.py:251-272`; **restart-resume é UNVERIFIED pelo próprio relatório** — os testes de HITL usam `build_memory_checkpointer()`, logo *"o processo pode sair, o container pode reiniciar"* nunca é testado através de uma fronteira real de processo | agente 5 |
| B03 | **Arquitetura rejeitada preservada com a razão da rejeição**: `src/agents/baseline.py` mantém o ReAct de agente único, funcional, com tabela comparativa de seis propriedades no docstring, roteando pelo broker (logo *menos* controlado, não *não* controlado — isolando a variável) | IMPLEMENTED (como documentação) | `src/agents/baseline.py`; **nunca executado** — a comparação é qualitativa (B03 §10); nenhum teste cobre o baseline | agente 5. **É o experimento não-executado de que o corpus mais precisa** |
| B03 | Repórter com **autoridade inversamente proporcional à exposição**: o componente que lê toda linha de log e nota de intel detém `allowed_tools=frozenset()`; o supervisor também detém zero | IMPLEMENTED | dict congelado em nível de módulo + choke point obrigatório, asserido em `tests/test_security.py:22-28`; custo ~20 linhas | agente 5. Limite declarado: um repórter sem tools **não pode preencher uma lacuna que descobre** — só pode relatá-la |
| B01 | 8 nós, 7 `add_conditional_edges`, **`add_edge` usado 0 vezes, ciclos 0**; cinco das sete funções de roteamento são byte-idênticas (`if error: return "error"; return "<único sucessor>"`) ⇒ *"`try/except` expresso como topologia de grafo"*; o nó literalmente chamado `router` é `lambda state: state`; **zero tool calling** (`grep -rniE "bind_tools\|@tool\|ToolNode\|tool_calls"` → zero); os dois componentes mais pesados nunca são adicionados como nós, embora `ARCHITECTURE.md` desenhe um deles dentro do grafo | DECLARED | B01 §1, §3.1–§3.3 | agente 4, **leitura isolada**. Conclusão do próprio relatório: *"Pela definição corrente de agente … nenhum destes é um agente"* |
| B01 | **Decomposição como custo puro**: §6.1 documenta o mesmo `SecurityEvent` (≤800 bytes) entrando em cinco prompts em sequência, cada um adicionando prosa e nenhuma informação; `SecurityEvent` presente **seis vezes** no estado final; `tiktoken` em `requirements.txt` e importado em lugar nenhum | DECLARED | B01 §3.5, §4, §6.1 | agente 4 |
| B02 | `StateGraph` real com 3 arestas fixas e **uma** condicional; loop de reinvestigação limitado por **condição de parada dupla** (`confidence < 0.6` **e** `loop_count < 3`, máx. 4 passagens) avaliada por função Python pura — termina por construção e é testável sem LLM. O supervisor **não supervisiona** (aresta fixa `supervisor → scout`, nunca reconsultado) | IMPLEMENTED (o loop) / DECLARED (o supervisor) | B02 §3; `compile()` **sem checkpointer** | agente 5 |
| B02 | Anti-padrão obrigatório a registrar junto: `+0,10 × loop_count` somado ao `anomaly_score` ⇒ o contador de iteração **eleva a severidade reportada sem evidência nova** (W10) | IMPLEMENTED (defeito) | B02 §3 (L332-336) | agente 5 |
| B04 | **O único agente único bem equipado do corpus**: o loop vive no host, um modelo conduz 46 tools sobre cluster real com 5 skills procedurais; obtém o maior ganho de contexto do corpus (≈24% da superfície funcional exposta ao modelo: **11 de 46 tools visíveis**, payloads de bootstrap de ~1–5 KB contra documentos de 800 KB+, com truncamento explícito na fronteira: `alerts.slice(0,30)`, `rows.slice(0,20)`, células cortadas em 100 chars) — **sem decomposição alguma** | IMPLEMENTED | `src/shared/mcp-app-bootstrap.ts`, `src/shared/hooks/McpAppProvider.tsx`, `docs/architecture.md` | agente 6 |
| A02 | Cadeia de 5 skills cujo estado **é o histórico da conversa** — nenhum artefato intermediário persistido ⇒ sem retomada, sem multi-sessão, sem paralelismo; skills 2–5 roteiam por **pré-condição de artefato** (*"after research has been completed"*), que hosts não conseguem avaliar, logo *"provavelmente não disparam sozinhas"* | DECLARED | A02 §7.1, W16, W17, P6 | agente 1. **Travessia real com A06** (agente 3) sobre falha de roteamento por decomposição |
| A06 | Teve de adicionar `disable-model-invocation: true` aos 5 role bundles precisamente porque documentos de orquestração de ~360 linhas competem com skills específicas no roteamento | IMPLEMENTED | frontmatter dos roles + A06 P4 | agente 3 |
| A03 | `allowed-tools` declarado por skill — e **silenciosamente descartado pelos adaptadores Cursor e Codex gerados pelo próprio build**: para uma skill que instrui queries em SIEM/EDR, é uma regressão de governança **introduzida pelo build** | IMPLEMENTED (defeito) | `scripts/build-adapters.mjs`; A03 §3, §7 | agente 2 |
| E05 | **Política de seleção plugável sobre mecanismo de planejamento compartilhado**: 6 planners, `PlanningService` comum, objetivos expressos em fatos como critério de parada | IMPLEMENTED | E05 §5.2, §8.3, §8.4 | agente 14. **Categoria diferente** (lado atacante) — R2 |
| E02 | Harness de avaliação **fixo** com contrato de ação por **structured output, não tool-calling**; loop de turnos com limite de iteração; robustez multi-provedor via `llm_router.py` (*"o engenheirar mais sólido do repo"*) | IMPLEMENTED | `benchmark/runner.py`, `benchmark/llm_router.py`; **sem MCP e sem skills** (E02 §7.5) | agente 13. §§13–18 do relatório **pendentes** |

**Abordagem melhor evidenciada.** B03 — e é essencial registrar **o que** ela evidencia. O corpus
**não contém evidência de que decomposição multiagente supere um agente único bem equipado** em
nenhum eixo que o mandato pede (eficácia, latência, custo, uso de contexto, complexidade, taxa de
erro, auditabilidade): 0 evals de execução, 0 comparações medidas, 0 números de token ou latência,
e a única referência que **construiu** a comparação controlada (`baseline.py`, explicitamente
*"so the two can be compared directly"*) **nunca a rodou**. O que o corpus estabelece é mais
estreito e mais útil: decomposição tem **um** warrant defensável e ele **não é capacidade** — é
**contenção** (o principal que lê o texto mais não-confiável deve deter a menor autoridade; o
gate humano deve ser suspensão de execução, não tool que o modelo pode declinar) — e um segundo
warrant mais barato, **higiene de contexto**, que B04 prova ser obtível **sem** decomposição
alguma. **Limites de B03:** 1 commit, 0 stars, 0 issues, sem arquivo `LICENSE`, nenhuma propriedade
de segurança validada por ninguém além do autor; os 109 testes offline cobrem excelentemente os
controles determinísticos e **zero** do caminho LLM; `max_tool_calls` por principal é exibido na
UI e no `--policy` como *"a postura de segurança do sistema inteiro"* e **nunca é aplicado**
(`tool_budget_remaining()` sem chamador) — exemplo canônico do modo de falha
**"exibido-mas-não-imposto"**.

**O que nada no corpus faz.** (a) **Nenhuma referência implementa caminho de reavaliação de
hipótese: 0 de 11.** É a maior lacuna substantiva entre o corpus e o domínio que ele reivindica —
e é uma propriedade de **estado e controle de fluxo**, que **nenhuma quantidade de decomposição
multiagente endereça**. (b) **Reducers: 0/11. Ciclos que revisitam passo analítico anterior: 0/11.
Fan-out paralelo: 0/11.** Consequência latente que B01 e B02 sinalizam independentemente: a
acumulação de `messages` funciona só por aliasing de objeto e last-write-wins, e **quebra
silenciosamente na primeira vez que dois nós rodarem em paralelo**. (c) **Nenhum run demonstrado
sobrevivendo a restart de processo: 0/11.** (d) Nenhuma memória entre execuções. (e) Nenhuma
contagem de tokens, nenhuma figura de latência, nenhum orçamento monetário — em 11 de 11. Os três
únicos limites existentes no corpus são os orçamentos numéricos em prosa de A02 (≤5 queries de web
por passo, ≤5 analytics, exatamente 1 attack pattern, **pareados com condição semântica de parada
e checklist de cobertura** — o melhor controle de custo *desenhado* do corpus, e sem imposição
alguma; a própria assimetria é notada: a skill 3 **não tem orçamento de chamada nenhum**), a
condição de parada dupla de B02 e os limites de tamanho de saída de B04 (que limitam **contexto**,
não custo).

---

## 14. MCP and Tool Security

**Definição.** Contratos de ferramenta, least privilege, autorização, aprovação humana, contenção
de injeção de prompt, caps de volume, auditoria e postura default na camada que dá ao modelo
acesso a dados e a ações reais.

> **Fonte normativa adicional desta seção:** `reviews/security-review.md` (conjunto mínimo de
> controles A-1…A-12, com o artefato impositor exigido por R1 em cada um) e
> `reviews/telemetry-review.md` §7 (regras negativas **N1** e **N2**).

| Ref | O que faz | Maturidade | Artefato impositor / evidência | Independência de autor |
|---|---|---|---|---|
| C06 | **Supressão de capacidade por tipo**: não existe campo no esquema de transporte onde colocar uma query (escritas por RPC tipada em protobuf); `RawVQLAllowed()` retorna `false` ignorando config e `allow_raw_vql: true` **falha o startup** | IMPLEMENTED (A-5) | `internal/policy/policy.go`, `internal/config/validate.go`, `internal/velociraptor/veloapi/`; o teste que impediria o campo de reaparecer após code-gen é **inferido do nome do arquivo** (`grpcclient_no_placeholder_test.go`) ⇒ ⚠️ | agente 9 |
| C06 | **Aprovação mecanicamente inalcançável pelo agente**: nenhuma tool MCP pode chamar `Store.Create`/`Decide`; só o subcomando CLI `approve`. Vinculada à operação por fingerprint SHA-256 com codificação length-prefixed injetiva, **single-use** (`Consume` antes da execução) e com TTL | IMPLEMENTED parcial (A-1) | `internal/approval/*.go`; **teste de colisão de fingerprint existe** (`hash_test.go`) ✅; `Consume`-antes-do-efeito documentado, **teste UNVERIFIED**; **requester≠approver é promessa sem imposição** — o CLI cria e decide na mesma invocação (G-5) ❌ | agente 9 |
| C06 | Allowlist por **igualdade exata** contra literais curtos, precedida de validação de forma por regex ancorada de charset fechado, com validação e autorização como responsabilidades **separadas** (`validation.ArtifactName` declara: *"It does not check the name against any allowlist; that is policy.Engine.ArtifactAllowed's job"*) | IMPLEMENTED (A-7) | `policy.go:ArtifactAllowed` (`==`, allowlist vazia nega tudo); arquivos de teste por pacote, **nenhuma asserção citada** ⇒ ⚠️ | agente 9 |
| C06 | **Default seguro por conjunção de decisões independentes**: `config.Default()` → `read_only`, declaradamente inutilizável como está (paths vazios); `writePilotEnabled` exige **duas** condições independentes *"so the pilot must never turn on merely because an operator forgot to unset one of two settings"*; uma **terceira** para download de evidência | IMPLEMENTED (A-9) | `internal/config/config.go`, `internal/mcpserver/server.go`; `config/examples_test.go` ⚠️ (inferido) | agente 9. **Único dos 4 MCP de endpoint com default seguro** |
| C06 | Lacunas que o próprio projeto encontrou por leitura adversarial: **engenharia social do operador** (o agente redige o comando `approve` que o humano copia — a aprovação move a decisão mas **não a informação**, G-2); allowlist **não viaja no protocolo** (G-1); risco de artefato **não classificado em runtime** (G-3); política replicada por handler **sem teste estrutural** (G-8) | PARTIAL | C06 §11.4 | agente 9 |
| C07 | **Parametrização com guarda de shadowing** — o controle melhor evidenciado de sua classe no corpus | IMPLEMENTED (A-6) | `client.py:20-50` + `tests/test_hardening.py::test_query_variables_never_shadow_columns`, `::test_collection_parameters_parsed_strictly`, `::test_flow_status_regex_is_escaped` ✅ (o CI que os roda é **UNVERIFIED**) | agente 9 |
| C07 | **Classificação de tools fail-closed por omissão, com teste estrutural**: `TOOL_META.get(name, ("other", True))` + `_enabled()` que **não registra** a tool retida ⇒ ela está ausente de `tools/list` e o modelo nunca tenta | IMPLEMENTED (A-8) | `server.py:135-152, 201-211`; `test_every_tool_is_classified` ✅. **É exatamente a lacuna G-8 de C06**; e **C02 supre a outra metade** independentemente: nome desconhecido **aborta o startup** (`server.py:254`), de modo que um typo em deny-list não expõe tool em silêncio | agente 9 (C07) e agente 8 (C02) ⇒ **travessia de autor** nesta propriedade |
| C07 | Caps no protocolo com cancelamento e **truncagem que declara a omissão com números** | IMPLEMENTED | `client.py:159-222`; `max_row`+`timeout` em `api_pb2.VQLCollectorArgs`, `stream.cancel()` no cap, `[truncated: showing N of M rows …]`; teste `test_rows_are_compact_and_truncation_is_counted` | agente 9 |
| C07 | **Mecanismo certo, default errado**: `read_only` default **`false`**; `.env.example` ships `SSL_VERIFY=false` **contra o próprio README**; sem allowlist de artefato, sem aprovação, sem auditoria estruturada (`client.py:195` loga a VQL completa **sem redação**) | PARTIAL | S-04; §11.3 de C07 | agente 9 |
| C05 | **Alcança efeito destrutivo e de alcance corporativo sem gate nenhum** e **devolve chave privada de API no corpo da resposta de uma tool**; o próprio audit do projeto registra a mitigação como *"None"*; a mensagem de erro de `destroy_deployment` **ensina o bypass** | IMPLEMENTED (defeito) | `.planning/codebase/CONCERNS.md:52-84`; `tools/deployment.py:347`; registro por import ⇒ **hardening exige fork** | agente 9 |
| C05 | **N2 — confirmação que o agente concede a si mesmo não é confirmação**: `confirm=True`, `paused=False`, `urgent=True` são **parâmetros do agente** | IMPLEMENTED (anti-padrão) | `tools/deployment.py:347`; `tools/hunts.py` | **travessia de três autores** (C05 R-7 agente 9; B03 P4 agente 5; o caso inverso de C03 agente 6) ⇒ uma das três proposições de segurança que sobrevivem à restrição de autoria |
| C03 | **N1 — visibilidade não é autorização**: as 35 tools `visibility: ["app"]` seguem **registradas e chamáveis** por qualquer cliente que saiba o nome; o gate é a disposição do host de filtrar `_meta.ui.visibility`. O relatório nomeia exatamente: *security by non-enumeration*. Mais: **16 tools que escrevem** (incl. `_delete_by_query`), **zero `annotations`** em 46 tools, e no modo HTTP **nenhuma autenticação de entrada**, com `cors()` aberto, usando a API key do operador | IMPLEMENTED (defeito) | §5.8, §11 de C03; **se algum host honra `_meta.ui.visibility` não foi observado** (UNVERIFIED) | agente 6 |
| C03 | **Privilégio verificado por execução** — o artefato impositor de least privilege mais forte do corpus | IMPLEMENTED | `scripts/test-permissions/` (6 perfis, provisiona roles reais e chaves escopadas, exercita toda operação documentada através dos módulos de produção); `docs/permissions.md`, `docs/permissions-serverless.md` | agente 6. **1 de 11** |
| C04 | **Aceita e ignora silenciosamente a própria configuração de filtro de tools** — o operador acredita ter restringido a superfície | IMPLEMENTED (defeito) | `ElasticsearchMcp::new_with_config()` descarta `config.tools`; issue #264; S-22 | agente 6 |
| C04 | Requisição **sem `Authorization`** no modo HTTP usa a credencial do operador, combinada a modo stateless e `Dockerfile` fixando `CONTAINER_MODE=true` (bind `0.0.0.0:8080`) | IMPLEMENTED (defeito) | issue **#267** (2026-08-24, com PoC); #265, #266 | agente 6. **Três superfícies HTTP do corpus alcançam o backend com credencial do operador e sem auth de entrada** (C03, C04 e o modo HTTP de C07 — este com bearer obrigatório por construção) |
| C04 | Todas as 5 tools declaram `annotations(… read_only_hint = true)` — contrato mínimo e honesto | IMPLEMENTED | `src/servers/elasticsearch/base_tools.rs` | agente 6 |
| C02 | **Least privilege imposto na camada de tool e enganoso na camada de scope**: `api_scopes.py` mapeia ~200 operações→scopes num dicionário e o 403 **devolve os scopes exigidos** (scope self-disclosure); precedência explícita de filtro com piso de deployment garantido. Mas `Real time response:read` **executa comandos**, `RTR_ListFilesV2` (listar) exige `write`, e **`falcon_search_ngsiem` é anotada read-only e exige `NGSIEM:write`**, sobrevivendo a `--read-only` ⇒ **a única tool de hunting sobre SIEM do repositório não é alcançável com credencial verdadeiramente só-leitura** | IMPLEMENTED (mecanismo) / defeito (nomes de scope) | `api_scopes.py:96-98, 110-119`; `modules/ngsiem.py:140-145` | agente 8 |
| C02 | Resposta a incidente: **nenhuma contenção direta** (`contain_host`/`PerformActionV2` ausentes, grep negativo; issue #514 aberta) **mas caminho indireto totalmente aberto**: `falcon_execute_workflow` dispara qualquer workflow Fusion SOAR por ID, e a própria docstring avisa *"a workflow may contain a host, disable an identity, or notify third parties"* — *"o que esta tool faz … não pode ser sabido pelo nome dela"* | IMPLEMENTED (risco documentado honestamente) | `falcon_mcp/modules/fusion.py` | agente 8 |
| C02 | **Zero resultados tipado como confirmado vs não-escaneado** (`_CQL_CONFIRMED_ZERO_HINT` / `_CQL_UNSCANNED_ZERO_HINT` escolhido por `job.processed_events`) e **eco do re-parse do próprio engine** (`job.parsed_query`), mais **escada de degradação que anuncia a mudança de escopo** (*"Counts cover {rung}, not the window you asked for"*) | IMPLEMENTED | `modules/ngsiem.py:33-45, 196-215, 225-250`; `guardian.py:366-500` | agente 8. **1 de 14** em cada uma das três propriedades |
| C08 | Zero validação de SQL + injeção confirmada na própria tool de descoberta (`PRAGMA table_info(%s)`); e a justificativa declarada para não ter controles é **factualmente errada**: a superfície de tabelas do osquery inclui `curl` (*"Perform an http request and return stats about it"*) ⇒ SQL arbitrária é primitivo de **SSRF e exfiltração**, além de `shadow`, `user_ssh_keys`, `shell_history` | IMPLEMENTED (defeito) | `OsqueryService.java:51-99, 112`; `CLAUDE.md:304-308` (*"Osquery itself provides the security model"*) | agente 9. Severidade **HIGH, não CRITICAL**, porque o alcance é **um host** sem credencial de plataforma |
| C01 | **Não pode ser ranqueado em least privilege imposto**: serviço fechado hospedado, RBAC do tenant, sem mecanismo para conceder ao agente menos do que o humano tem (`pure_delegation`); a coleção `triage` é pura delegação | DECLARED `[DOC]` | docs Microsoft; **nenhum `[FATO]` sobre comportamento do servidor em todo o relatório**; superfície de escrita = `documented_read_only` com `completeness: partial (4 páginas não lidas)` e `schema: unpublished` | agente 8. **Ambas as leituras registradas**, como o próprio relatório faz |
| B03 | **Choke point único e obrigatório** para toda invocação de tool, com seis controles em ordem fixa (existência → autorização de identidade → teto de risco → orçamento/rate → validação de schema Pydantic → contenção de saída), **auditados antes de o handler rodar**; o adaptador LangChain também roteia por ele *"so an agent cannot reach an unguarded code path by coming in through LangChain"* | IMPLEMENTED parcial (A-2) | `src/tools/base.py:124-294`; least privilege asserido em `tests/test_security.py:22-28`, teto de risco em `:46-52` ✅. **Nenhum teste assegura que o choke point não pode ser contornado** ❌ | agente 5 |
| B03 | **Asserção AST de capacidade ausente**: `ast.parse` por arquivo da superfície de capacidade, interseção de imports com `{subprocess, os, socket, httpx, requests…}` vazia, mais asserção sobre **nomes de tool proibidos** (`shell`, `bash`, `exec`, `read_file`, `write_file`, `eval`, `run_command`). O docstring explica por que AST e não grep: os módulos proibidos são **nomeados nos comentários que explicam o controle** | IMPLEMENTED (A-10) como artefato, ❌ como garantia | `tests/test_tools.py:16-39`, `:221-229`, `:296-301`; **um nível de import de profundidade** (W5); verdadeiro só no backend de embedding default — `SOC_EMBEDDING_BACKEND=ollama` roteia `query_vector_logs` para `httpx.post` | agente 5 |
| B03 | **Defesa de injeção da camada 3 desligada na rota R-020**, e o threat model do projeto afirma o oposto (`docs/THREAT_MODEL.md:84`: a flag de injeção força gate humano *regardless of severity*). A regra `HITL-005` existe, funciona e é testada **em isolamento**; **a fiação** detecção→política está rompida; e `tests/conftest.py:18` força modo offline em toda a suíte, de modo que **a rota vulnerável é inalcançável por qualquer teste** ⇒ per R1 o controle é **DECLARED em todo caminho LLM** | DECLARED (S-01, CRITICAL) | `tests/test_security.py:80-86` (regra isolada ✅); W1 (fiação ❌); `tests/conftest.py:18` | agente 5. Evidência faltante nomeada: um teste que conduza R-020 com LLM mockado devolvendo triagem benigna-confiante sobre alerta com injeção e asserte `approval_rule_id == "HITL-005-untrusted-content"` |
| B03 | Ação particionada do raciocínio: tool de ação emite **rascunho inerte** com `execution_mode` congelado por validador, enum fechado de tipo de ação e teto de risco mantendo principais de baixo privilégio longe dela | IMPLEMENTED | B03 P13 | agente 5 |
| B04 | **Postura invertida**: a UI embutida empurra `app.sendMessage` (turno de papel **user**) e `app.updateModelContext` construído de campos de alerta — nomes de regra, `kibana.alert.reason`, nomes de processo e arquivo — **parcialmente controlados pelo adversário**, sem sanitização, delimitação ou marcação de procedência, para um contexto onde o modelo pode então chamar `create-case`, `acknowledge-alerts-bulk` ou `patch-rule`; e renderiza markdown não sanitizado num iframe que detém acesso a tools de escrita | IMPLEMENTED (defeito) | B04 §11; S-26, S-27 | agente 6 |
| B01 | Gate humano é **uma string anexada a uma lista de mensagens** (`state.messages.append("Human approval required before executing actions")`) — sem `interrupt`, sem gate, o grafo prossegue; `MAX_ITERATIONS` (default 10) usado em **exatamente um lugar**: `app.py:2354` → `st.write(f"**Max Iterations:** …")` | DECLARED (S-25) | `app.py:2354`; B01 §11.2, §11.3 | agente 4, **leitura isolada** |
| B02 | **R1 precisa de checagem de polaridade**: a suíte de testes de B02 **impõe a autenticação fail-open como comportamento desejado** — existe artefato impositor, e ele impõe o defeito | IMPLEMENTED (polaridade invertida, S-20) | S-20 | agente 5. Consequência de regra: R1 exige **o teste que falha se o controle for removido**, não "existe um teste" |
| A06 | `injection-hardened: true` em 45/45 — booleano respaldado por **grep de 13 frases**; `compatible_tools` constante em 45 linhas e validado contra nada; `release-integrity.yml` existe e **nunca roda**; e o scanner de segredo/injeção **exclui `*.md`**, num ecossistema cujo conteúdo executável **é** markdown — o que deixou passar `curl \| python3` pelo CI | DECLARED (atestações) | A06 W9, P7.2; S-10, S-24 | agente 3. **Travessia**: o scanner fora do gate aparece em **duas referências por dois autores** |

**Abordagem melhor evidenciada.** C06, pelo motivo que a revisão de segurança formula com
precisão: quatro dos seus controles **não dependem de o modelo cooperar** — capacidade perigosa
suprimida no **esquema de transporte** (não há campo onde pôr uma query), autorização por
**igualdade exata**, decisão movida para **fora do canal do agente** com vinculação criptográfica
à operação, e **auditoria que recusa a execução** quando não consegue registrar. **Limites, todos
nomeados pelo próprio relatório ou pela revisão:** G-1 (allowlist não viaja no protocolo; a ACL
`COLLECT_CLIENT` do Velociraptor **não é escopada por artefato**, fato que o próprio projeto
documenta, tornando o allowlist MCP a **única** barreira de artefato), G-2 (**a aprovação transfere
assinatura, não informação** — o agente redige o que o humano assina; e `approval_transfers_
information` é **false em todas as instâncias do corpus**, incluindo B03, cujo console é não
autenticado e renderiza markup não sanitizado), G-3, G-5 (requester≠approver **não é imposto em
lugar nenhum**), G-8 (**sem teste estrutural de política** — a lacuna que C07 supre); mais 0 stars,
~2 dias de atividade e nenhuma revisão externa.

**Emendas aos grupos 4 e 5** (da revisão de telemetria, que chegou depois): o **ranking de
descoberta de schema por evidência** é C01 (melhor desenho, **DECLARED integralmente — nenhum
artefato impositor é possível**: sem código, sem JSON Schema de tool publicado, prerelease, sem
GA) → C04 (**única implementação visível ao modelo**, e comprometida: `unwrap()` alcançável #266,
falha em mappings de objeto implícito #271, repo deprecated) → C06 (inventário curado e anotado por
risco, **não é schema** — e o loader de maior integridade) → C02 (63 recursos estáticos, **melhor
recuperação em tempo de erro**, não é descoberta) → C08 (descoberta real de um host, com injeção na
própria tool de descoberta) → C03 (**descoberta existe e está escondida do modelo**; o modelo de
dados do agente ali é `skills/detection-rule-management/SKILL.md` + 20 nomes de índice). **Insight
generalizável de C01, independente de sua verificabilidade:** escolher o modo de descoberta pelo
**tipo de catálogo** — semântico para catálogo aberto, heterogêneo e multi-vendor; **enumeração
exaustiva** para catálogo fechado e conhecido — porque **só o modo enumerativo** permite ao agente
afirmar "isto não existe" com confiança. E: **toda descoberta no corpus é schema-only**, o que é
exatamente a lacuna que o padrão Gaps/Assumptions de A01 existe para cercar.

**O contrato mínimo de execução segura de query** (9 elementos, com cobertura medida do corpus
— `reviews/telemetry-review.md` §7): (1) janela temporal declarada e não-silenciosa — **não
atendida por 13 de 14**, sem exemplar limpo, com C03 como exemplar **negativo** (`buildTimeClause`
devolve `""` quando o formato não casa); (2) cap de linhas **no protocolo**, chamador só pode
baixar — **2/14** (C07, C06); (3) timeout no protocolo + caminho de cancelamento que sempre roda —
**3/14** (C03 para queries longas, C07/C02 para streaming); (4) cap de bytes/chars rumo ao modelo
com truncagem que **declara o que foi descartado** — **1/14** (C07; C03 trunca **sem** declarar);
(5) zero resultados tipado como confirmado vs não-escaneado — **1/14** (C02); (6) eco do re-parse
do engine — **1/14** (C02; **C04 é o inverso**: desserializa `is_partial` e descarta); (7) binding
de parâmetro, nunca interpolação, **com shadowing de alias considerado** — **1/14** (C07; C04
desenhado-não-implementado; C03, C05 e `getTableSchema` de C08 interpolam); (8) **preview de
escopo antes de ação cara ou que toca endpoint** — **1/14, só endpoint** (C06
`velo_preview_hunt_scope`: contagem de clientes + `exceeds_max_clients`, sem efeito colateral;
**nada no corpus faz o equivalente de SIEM** — bytes/linhas que *seriam* escaneados; C01
explicitamente **não** tem estimativa de custo nem dry-run); (9) degradação que anuncia a mudança
de escopo — **1/14** (C02).

**O que nada no corpus faz.** (a) **Dos doze controles do conjunto mínimo sólido, apenas dois têm
artefato impositor verificado com `file:line`** (A-2 na asserção de least privilege e A-10 no
teste AST — ambos B03, e A-10 com **um** nível de import de profundidade); **quatro** têm testes
nomeados mas não localizados (A-1(iii), A-6, A-8, A-9); e **seis são DECLARED em todo o corpus**,
incluindo os dois mais consequentes: **A-12 — a projeção estado→política testada por caminho de
execução — é ABSENTE EM TODA PARTE** e é o artefato faltante de maior valor do corpus; e **A-11 —
orçamentos sobrevivendo ao resume — é 0/11**. (b) **Nenhuma aprovação do corpus transfere
informação**, só assinatura. (c) Nenhuma referência sanitiza conteúdo não-confiável num choke point
obrigatório exceto B03; C05, C07, C08 e C03 têm `untrusted_content_boundary: none`. (d) **Nenhum
teste assegura que um choke point não pode ser contornado.** (e) A lição de calibração vem do
próprio código de B03: o preâmbulo de segurança no prompt é *"the weakest of our three injection
controls"* — os controles que seguram são **least privilege** e **o gate determinístico**.
**Ressalva M-10b, aplicada por exigência da revisão de segurança (S-3):** o briefing **exigiu**
segurança de execução e as §§11/16; **não pediu** injeção de prompt, credenciais, supply chain,
desenho de aprovação nem não-repúdio de auditoria. Logo, nessas cinco dimensões, o valor correto é
**`not_assessed`, nunca `absent`** — e onde um relatório **ofereceu** análise adversarial sem ser
pedido, seu peso evidencial **sobe**.

---

## 15. Evaluation and Observability

**Definição.** Medir se o sistema produz a saída certa — com dado rotulado, métrica declarada,
baseline e instrumento reproduzível — e observar o que ele fez em produção.

| Ref | O que faz | Maturidade | Artefato impositor / evidência | Independência de autor |
|---|---|---|---|---|
| D05 | **Validação comportamental (camada 4 de V4), a mais forte do corpus**: attack data → replay HEC em container `splunk/splunk:latest` → roda o SPL → **asserta** `>= expected_results`; `expected_results: 0` expressa teste **negativo** no mesmo mecanismo; `sys.exit(1)` se `total_fail >= 1`; **2.085/2.186 = 95,4%** | IMPLEMENTED | loop em D05 §10.1; 4 workflows de validação por PR; `--mode CHANGED` deixa **regressão transitiva fora do gate** | agente 12, fonte única |
| D01 | Validação comportamental **bidirecional** mas **desarmada**: TP = 470 EVTX com `match_count` (**13,7%** de `test`/`stable`); FP = 7 baselines de SO limpo, `matchgrep.sh` com `exit 3`, `known-FPs.csv` de 87 linhas. O gate é obrigatório por doc e o CI passa `--ignore-validation` | PARTIAL | `tests/regression_tests_runner.py:647,668-677`; **86,3% das regras `test`/`stable` nunca casaram evento em CI**; o gate de FP **isenta `low`**, logo 56 das 140 regras de hunting | agente 10 |
| D02 / D03 | Camadas 1–3 de V4 apenas: schema (metadados tipados no parse; chaves desconhecidas **aceitas** em `custom_attributes`), sintaxe (gramática `pyparsing`; existência de modificador falha **no load**), conversão (`TextQueryTestBackend` = comparação de string, valida **estabilidade de tradução** e nada mais). D02 declara: *"Nada neste repositório testa uma regra contra eventos reais"* | IMPLEMENTED (camadas 1–3) / ausente (camada 4) | CI dos dois repos; D03 não tem nem conceito de evento de teste | agente 10 |
| D07 | **11 fixtures fire/quiet existem e nunca são executadas** — com eventos *quiet* de quase-acerto tirados da própria lista de FP de cada regra: bom desenho de teste que nada roda | DECLARED | 2 gates de CI verdes (`tools/validate-sigma.py` + `sigma check sigma/`, 8/8), que **não podem** pegar nenhum dos três defeitos encontrados | agente 7 |
| D04 | `run-query` executa ad hoc com `LIMIT 10` injetado e **não asserta nada** | PARTIAL | `hunting/` (pacote Python de 7 módulos) | agente 11 |
| D06 / D08 | **Nenhuma validação de nenhuma camada**: D06 não tem parser de KQL em lugar algum; D08 tem zero `.github/`, zero config, zero tooling | — (ausência) | árvores dos repos | agentes 11 e 12 |
| A06 | `test_skill_fixtures.rb` faz `target_text.include?(evidence)` — valida a **auto-consistência da fixture** e **nunca executa uma skill**; o scorecard gerado pelo próprio projeto imprime *"accuracy: not measured … until an execution-based benchmark exists"* e publica **40 de 45** skills em `metadata-only` | DECLARED | `docs/quality-scorecard.md`; **5/45 com fixture, 0/45 em secops/IR** | agente 3; segunda onda |
| A01/A02/A03/A04/A05 | **Zero eval**: zero arquivo de eval, zero caso de teste, zero rubrica, zero métrica. A única validação reportada em A02 foi confirmar que as skills **carregam**, pela view de Chat Debug do VS Code; os dois `examples/` da mesma skill de pesquisa **divergem em forma e substância** sem nada declarar qual é o baseline | — (ausência) | A01 §10.2, A02 §10, A03 §10, A04 §10, A05 §10 | agentes 1, 2, 3. A divergência dos exemplos é **evidência direta de output instável** |
| B01/B02/B03/B04/B05 | O que existe **em vez** de eval de agente: `smoke_is_not_none` (B01 — 6 asserções `is not None` ativas, 2 skipped, zero cobertura de grafo, sem mocks, sem CI); `structural_invariants_pass_with_llm_off` (B02 — **111 testes que passam com o LLM desligado, por desenho**, conforme o docstring do próprio arquivo de teste); `offline_control_properties` (B03 — 109 testes offline excelentes para os controles determinísticos e **zero** para o caminho LLM); `software_tests_plus_live_permissions_harness` (B04 — 43 suítes, CI real, harness de permissões em cluster vivo, e *"nenhum eval do comportamento do agente … nenhum golden transcript"*); `sigma_lint_only` (B05 — e o filtro de path do CI **não inclui as páginas de hunt**) | DECLARED / PARTIAL | H2/C2 da revisão de harness, com file:line por relatório | agentes 4, 5, 6, 7 |
| B02 | Spans de trace anexados ao **resultado** e não a um vendor (45 linhas de stdlib; `finally` garante `duration_ms`; exceção re-lançada após registro) | IMPLEMENTED | B02 P2; servido por endpoint GET **não autenticado**, perdido no restart | agente 5 |
| B04 | Observabilidade em produção: **dois eventos anônimos** (`mcp_tool_called`, `view_rendered`) e explicitamente *"nenhuma telemetria de investigação é persistida"* | PARTIAL | `src/tools/analytics.ts` | agente 6 |
| E01 | **Teto de ground truth do corpus**: sem rótulo por evento, sem corpus benigno, sem rótulo negativo ⇒ *"✅ Pode provar: 'o sistema produziu alguma detecção para a técnica T'. ❌ Não pode provar: 'o sistema encontrou os eventos maliciosos certos e não inventou outros'"* | IMPLEMENTED (limitação) | `datasets/*/_metadata/*.yaml` + checagens de ausência; base declarada = **1 de 113 datasets** | agente 13. **Travessia real com A01** (agentes 1 e 13) sobre o que datasets pré-gravados podem provar; e **travessia real com E04** (agentes 13 e 14) de que o artefato utilizável é o **dataset congelado**, não o gerador |
| E03 | Valida-se a si mesmo com força (schema Pydantic fechado + CI) e **não valida detecção alguma** — fora de escopo declarado; requisito que o próprio relatório formula: *"Lógica de veredito com três estados, não dois. Um teste cujo `prereq_command` falhou não é 'detecção falhou'; é 'teste não rodou'. Confundir os dois contamina qualquer métrica."* | IMPLEMENTED (auto) / ausente (detecção) | `atomic_red_team/models.py`; `.github/workflows/validate-atomics.yml`; E03 §10.3 | agente 14 |
| E05 | O terceiro estado **encontrado implementado**: `report()` emite `skipped_abilities`, onde `get_skipped_abilities_by_agent()` devolve `ability_id` **mais `reason_id`**, com precedência quando várias razões se aplicam ⇒ *"cobertura negativa com causa … distingue 'a detecção falhou' de 'o ataque nem foi tentado'"* | IMPLEMENTED | `app/objects/c_operation.py`; E05 §8.5c | agente 14 ⇒ **irmão de E03: a correspondência requisito↔implementação é fonte única, não corroboração**. ⚠️ **Correção de citação herdada: `skipped_abilities` está em E05 §8.5c, não em E03** |
| E04 | Valida a própria infraestrutura; a validação de **detecção** vive fora, em dois mecanismos, e o loop completo fecha **através de três repositórios** (`attack_range` → `attack_data` → `security_content`) | PARTIAL | `api/app.py:1769`; `splunk/attack_data@master:bin/run_escu_detections.py` | agente 14 |
| E04 | **O round-trip de dataset quebra exatamente onde importa**: o único export devolve `events: List[str]` = só o campo `_raw`; o schema canônico de destino (`bin/dataset_schema.json`) exige `source` e `sourcetype` por arquivo ⇒ `source`/`sourcetype`/path/metadados **perdidos**, validador no outro repo, **4 passos manuais** para fechar. Não há `dump` nem `replay` no CLI (só `build \| destroy \| simulate \| apply-role \| share`) | PARTIAL (achado central) | `attack_range.py::main()`; `api/models.py::SplunkExportResponse` | agente 14 |
| **E02** | **O único benchmark agentic de hunting do corpus.** Unidade de avaliação = **o MODELO dentro de um harness fixo** (não um agente — o agente é constante; não um workflow de SOC — há uma única tarefa). Interface de dados = **SQLite in-memory**, tabela única `logs` com 487 colunas TEXT + `id` + `raw_json`, carregada de um JSON de 356 MB — **não é SIEM real, não é mock de SIEM** | IMPLEMENTED | `benchmark/db.py`, `benchmark/env.py` (`ThreatHuntEnv`, Gymnasium); `benchmark/runner.py`; `tests/test_pipeline.py` (fumaça) | agente 13 ⇒ **irmão de E01** |
| **E02** | **Ground truth por evento — o único do corpus**: `datasets/sample_flags.json` com timestamps maliciosos portando `(chain_idx, step_idx, narrative_steps[], relevance)`; **3.912 flags / 3.769 timestamps distintos / 3 chains / 18 steps / 9 táticas** para 155.350 registros; **nunca visível ao agente** (o ambiente público é deliberadamente cego) | IMPLEMENTED | `datasets/sample_flags.json`; E02 §8.4 | agente 13. Contrasta com E01 (mesmo autor ⇒ **não é corroboração**): o rótulo que E01 declara ausente no corpus de origem **foi construído aqui, derivado dele sob MIT com `NOTICE` de proveniência** |
| **E02** | Métricas **como implementadas** (`benchmark/scorer.py`): `coverage_score_per_run` (primária), `coverage_score_per_tactic`, `per_step_ratio`, `n_flags_total`, `n_flags_detected`, `flags_pct_detected`, `submitted_count`, mais `cost_usd`, `turns`, `outcome`. **Não há precision. Não há F1. Não há tool-call correctness. Não há LLM-as-judge** | IMPLEMENTED | `benchmark/scorer.py`; E02 §10.1 | agente 13 |
| **E02** | ⚠️ **A métrica primária é recall puro sem penalidade de precisão** — `submitted_count` é calculado e reportado e **nunca entra no score**; ⚠️ **o teto real da tarefa é `query_row_limit: 10`** (10 linhas × 50 queries = **500 linhas observáveis** de 155.350, contra 3.769 timestamps-flag), logo o recall de ~4% está perto de um **limite estrutural**, não só de falha de raciocínio; ⚠️ **e esse teto é contornável** — nada trunca a observação por caractere, então `group_concat()` extrai a tabela inteira em poucas queries, **premiando quem descobre o truque** | IMPLEMENTED (defeitos de desenho) | E02 §13.1–13.3 conforme enumerado no próprio resumo executivo do relatório; **as §§13–18 do relatório estão pendentes** | agente 13 |
| **E02** | ⚠️ **O oráculo é parcialmente gerado por LLM**: "LLM consequence enrichment" produz `consequent_sigma` 25.799 + `consequent_procedure` 7.612 de 73.735 tags = **45,5%**. O scorer é determinístico (match exato de string); **o oráculo que ele compara não é** | IMPLEMENTED (limitação) | paper §6.2; E02 §13.4 | agente 13 |
| **E02** | ⚠️ **Reprodutibilidade muito limitada**: 1 semente (176) das 26 do paper; gerador de campanhas **proprietário** (declarado no §11 do paper); `research/`, `tools/`, `release/` e os "859 hunt result JSONs" prometidos **não existem** no repositório. Dois bugs concretos em `scorer.py`: campo `n_new_submitted` que o harness nunca emite (trace per-turn **sempre zero**) e filtro `relevance ∈ {1,2}` documentado no docstring e **não implementado** | PARTIAL | E02 §10.4, §10.6 | agente 13 |
| **E02** | ⚠️ **Divergências metadados-arXiv ↔ PDF v3 e código ↔ paper**: sub-técnicas 86 vs 93; táticas 12 vs 13; barra de ≥50% por tática "clears 5 of 13" vs "fails on 6 of 13" (= clears 7); recall de evento do líder "3,8%" **ausente do abstract de v3**. Número do PDF v3 para o líder: **0,55 ± 0,05 de Coverage Score** e **4,48% ± 1,40% de flags found**. Mais: 487 colunas (código) vs 505/507 (paper); `Text(max_length=4000)` vs 2000; `ThreatHuntEnv` vs `HolodeckHuntEnv`; 155.350 registros vs "75.000–135.000" declarado | IMPLEMENTED (verificado) | API do arXiv + PDF v3 baixado; E02 §1.1, §13.6 | agente 13. **Quem citar "3,8%" ou "5 de 13" cita números que não existem na versão corrente do paper** |
| E06 | Benchmark de geração de regra: 188 gerações retidas, três métricas (validação de sintaxe programática **própria**, consistência aproximada de campos, juiz LLM `gpt-oss:20b`). **Zero telemetria, zero execução, zero medição de falso positivo, zero validação por engenheiro humano.** Três problemas de validade decisivos: **o prompt contém a resposta** (o input inclui *"the condition expression, selection names, field names with modifiers … and representative field values"*); **o juiz é também competidor** (`gpt-oss:20b` é o 2º colocado da própria tabela, sem calibração, sem concordância inter-juízes, sem juiz alternativo); **contaminação de pré-treino não é endereçada** uma única vez, embora o SigmaHQ seja público. Diferença headline **8,17 vs 7,88 = 0,29 pontos em escala 0–10, n=188, sem intervalo de confiança, sem teste estatístico, execução única, baselines em tags `:latest` não fixadas** — **não demonstrada como significativa** | EXPERIMENTAL | artigo §IV-B, §VI; **nada liberado** (sem código, dataset QAR, adaptadores LoRA, GGUF, prompts do juiz, dicionário curado) apesar de se autodescrever *"a reproducible pipeline"* | agente 15, **leitura isolada**. Padrão positivo registrado: **split anti-leakage no nível da entidade-fonte, antes da expansão por template** |
| C02 / C01 / C05 | `UNVERIFIED` declarado para qualidade de query/hipótese. C02: *"Sem framework de eval (issue #233 aberta pede exatamente isso)"*. C01: ressalva da própria Microsoft de que *"Some models … might produce less accurate KQL queries"*. C05: *"delegada integralmente ao LLM … sem eval, sem dataset, sem caso de referência"* | — (ausência declarada) | relatórios §10 | **travessia real** (agentes 8 e 9) |

**Abordagem melhor evidenciada.** Duas, em **camadas diferentes de V4 e categorias diferentes de
R2**, e por isso **não comparáveis entre si**: para **eficácia de detecção**, D05 (replay de
telemetria real com asserção e `exit 1` no CI, 95,4%, com teste negativo no mesmo mecanismo); para
**capacidade de hunting de um modelo**, E02 (o único ground truth **por evento** do corpus, métrica
determinística implementada e lida no código, cego por desenho). **Limites de E02:** recall puro
sem penalidade de precisão; teto estrutural de observação (`query_row_limit: 10`) **e** o
contorno por `group_concat()`, que premia descoberta de truque; **45,5% do oráculo gerado por
LLM**; reprodutibilidade de 1 semente de 26 com gerador proprietário; dois bugs no scorer;
divergências numéricas entre metadados do arXiv, PDF v3 e código; maturidade **EXPERIMENTAL**
(1 commit, 0 releases, 0 issues, 11 stars, 2 contribuidores, criado 2026-04-21, último push
2026-04-28); e **as §§13–18 do relatório E02 estão pendentes**, de modo que a leitura crítica
completa do pesquisador ainda não está consolidada.

**O que nada no corpus faz.** (a) **Nenhuma referência tem eval baseado em execução do
comportamento de um agente** — 0 de 11 no escopo de harness; o único instrumento que mede
comportamento de modelo em tarefa de hunting é E02, e sua unidade é **o modelo num harness fixo**,
não um agente nem um workflow. **Consequência vinculante: toda afirmação de capacidade deste
corpus é afirmação sobre estrutura de código, não sobre comportamento** — nenhuma referência pode
sustentar algo da forma "esta abordagem funciona melhor", **inclusive a linguagem comparativa dos
próprios relatórios**. (b) Nenhuma referência mede **recall de detecção**: `match_count: 1` prova
não-vacuidade. (c) Nenhuma mede precision (E02 calcula `submitted_count` e não o usa). (d) Nenhuma
reporta token, custo ou latência de agente (E02 reporta `cost_usd` e `turns` por run de benchmark —
a única exceção, e para modelos, não para agentes). (e) **Nenhuma valida qualidade de hipótese**, e
a camada executável delega a formulação a um modelo não avaliado e diz isso. (f) Nenhum instrumento
do corpus mede falsificabilidade, semântica de resultado nulo ou gap-como-entregável — **e aqui a
ressalva M-10b é a mais forte: a rubrica da Fase 2 nunca pediu nenhuma das três, logo o silêncio é
do instrumento, não necessariamente dos sujeitos**; e a fileira adjacente ("reavaliação de
hipóteses") **não deve ser agregada**, porque quatro referências a pontuam para quatro propriedades
diferentes (re-prompt do mesmo agente em B02; frase de prompt sem control flow em B03; veredito de
três valores em A04/A05; versionamento e depreciação de regra em D05).

---

## Constantes do corpus

Fatos verdadeiros em todo o escopo indicado. **O escopo importa**: cada revisão mediu o
subconjunto que lhe foi atribuído, e os denominadores **não** são intercambiáveis. Nenhuma linha
abaixo é extrapolada para fora do seu denominador.

| Constante | Valor | Escopo (denominador) | Base evidencial |
|---|---|---|---|
| **Corpus de estágio Plan** | O corpus **encoda a fase Plan cinco vezes** e **nenhuma referência implementa o estágio Execute nem o estágio Report de um hunt** | 30 referências / 32 relatórios | M-01. A auto-restrição é declarada por A01 no próprio README e **a mesma conclusão chega de 11 outros autores** sobre seus próprios sujeitos ⇒ **a convergência que cruza todas as fronteiras de autoria do corpus** |
| **Eval de execução de comportamento de agente** | **0 / 11** | as 11 referências do escopo de harness (A01–A06, B01–B05) | C2 da revisão de harness, com file:line por relatório. Vale como regra R5: "a abordagem X funciona melhor" está fora do que este corpus sustenta |
| **Validação comportamental contra telemetria** | **2 / 8** (D01 e D05) | as 8 referências de detecção (D01–D08) | F-01. As outras seis validam **forma**. As quatro camadas (schema / sintaxe-AST / conversão / comportamental) **nunca** devem ser colapsadas numa flag |
| **Reducers declarados** | **0 / 11** | escopo de harness | H1 (`grep -rnE "Annotated\|operator\.add\|add_messages"` → nenhum em B01; `TypedDict` sem reducer em B02) |
| **Ciclos / caminho de reavaliação** | **0 / 11** | escopo de harness | H1, H2. O loop de B02 é a única reentrada e **não reavalia** |
| **Fan-out paralelo** | **0 / 11** | escopo de harness | H1 |
| **Resume testado através de fronteira real de processo** | **0 / 11** | escopo de harness | H7. Inclui B03, cujo store durável existe e cujos testes de HITL usam checkpointer em memória |
| **Orçamento/contador sobrevivendo ao resume** | **0 / 11** | escopo de harness | A-11; B03 W4 |
| **Projeção estado→política testada por caminho de execução** | **0 / 11** | escopo de harness + MCP | A-12. **O artefato faltante de maior valor do corpus** |
| **Contabilidade de tokens** | **0 / 11** | escopo de harness | M2. `tiktoken` em `requirements.txt` de B01 e importado em lugar nenhum; B02 nunca lê `response.usage` |
| **Instância golden validada contra schema de saída citado** | **0 / 11** | escopo de harness | g3; `finding.schema.json` de A06 citado por 45/45 e validado contra zero instâncias |
| **Controle "exibido-mas-não-imposto"** | **6 / 11** | escopo de harness | C3, com file:line por linha da tabela. É o modo de falha que ataca exatamente os campos que um catálogo registra — razão de existir de R1 |
| **Licença bloqueando reuso de código** | **3 / 11** | escopo de harness | M6: A04 (sem licença, `license: null`), B02 (sem licença **+** autoria divergente do dono do repo), B03 (MIT declarado em `pyproject.toml` + badge, **sem arquivo `LICENSE`**, API reporta `None`). A05 oscilou MIT→AGPLv3→MIT em 8 dias de junho/2026 ⇒ quem forkou na janela detém termos AGPLv3. **Padrões são ideias e não são cobertos; código é** |
| **Vocabulário de desfecho de três valores** | **asserido** por A03, A04, A05, A06; **implementado por nenhum**; **B05 é a falha medida** (4/4 `outcome:` começando "Positive.", `status: closed` ×4) | 30 referências | H6 — a convergência mais forte do corpus sobre modelo de dados, e **cruza três fronteiras de autoria** (agentes 2, 3, 3) mais a demonstração empírica do agente 7 |
| **Procedência/degradação como campo tipado obrigatório de saída** | **1 / 11** (`used_llm` de B03) | escopo de harness | M3/M4. As três instâncias de evidência sintética não marcada são B01, B02, B04 — **três autores** |
| **Ground truth por evento** | **ausente em todo dataset público do corpus (E01: 0/113)**; **presente em exatamente um artefato: E02** (`sample_flags.json`, 3.912 flags) | datasets + benchmark | E01 §8.3 (base declarada: 1 dataset analisado exaustivamente de 113); E02 §8.4. E01 e E02 são do **mesmo autor** ⇒ a relação entre os dois não é corroboração |
| **Métricas impossíveis sobre dado pré-gravado do corpus** | precision por evento, recall por evento, F1 por evento, taxa de FP benigna | E01 e tudo construído sobre ele | E01 §8.3 |
| **MCP como camada de ferramenta** | **1 / 11** no escopo de harness (só B04); **8 referências dedicadas** no escopo de telemetria/segurança (C01–C08) + C03 | dois escopos distintos — **não somar** | M1 (o corpus de harness **não pode falar sobre MCP**); C01–C08 |
| **Telemetria real** | **1 / 11** no escopo de harness (B04) | escopo de harness | M1 |
| **Pré-checagem de executabilidade ("posso rodar este hunt aqui?")** | **0 / 14** | 14 referências do escopo de telemetria | T-01 — *"and three of them look like they can"* |
| **Declaração de telemetria validada contra a query** | **0 / 3 corpora de conteúdo (1 em disputa)** | D04, D05, D06 | TR1. D04 = checklist humano de PR (não é validador); D06 = `null`; **D05 em disputa** (ver conflitos abertos) |
| **Pré-requisitos em nível de campo** | **0 / 14** | escopo de telemetria | T-12 |
| **Modelo de cobertura estilo OSSEM/DeTT&CT** | **0 / 14** | escopo de telemetria | T-12. A01 cita OSSEM em **9 linhas de Markdown e 0 em código** |
| **Metadado de retenção ou de volume** | **0 / 14** | escopo de telemetria | T-12 |
| **Estimativa de custo ou dry-run** | **0 / 14** | escopo de telemetria | C01 explicitamente não tem |
| **Preview de escopo** | **1 / 14** (C06, **só endpoint**) | escopo de telemetria | §7 elemento 8. **Nada faz o equivalente de SIEM** |
| **Zero resultados tipado** | **1 / 14** (C02) | escopo de telemetria | §7 elemento 5 |
| **Eco do re-parse do engine** | **1 / 14** (C02); **invertido em C04** (`is_partial` desserializado e descartado) | escopo de telemetria | §7 elemento 6 |
| **Truncagem que declara a omissão** | **1 / 14** (C07); **C03 trunca sem declarar** | escopo de telemetria | §7 elemento 4 |
| **Cap de linhas no protocolo** | **2 / 14** (C07, C06) | escopo de telemetria | §7 elemento 2 |
| **Descoberta de schema viva e alcançável pelo modelo** | **2 / 14** — uma **DECLARED-only** (C01) e uma **deprecated** (C04) | escopo de telemetria | §8 |
| **Integridade de auditoria** | **1 / 11** (B03, **tamper-evident apenas**) | escopo de segurança | A-3(10) |
| **Auditoria estruturada presente** | **2 / 8** das referências MCP/harness (B03, C06) | escopo de segurança | S-13. **C05, C07 e C08 não têm trilha nenhuma** e todos os três a delegam a um backend que não vê requester, caso nem decisão de política |
| **Tool de query/comando arbitrária** | **3 / 4** dos MCP de telemetria de endpoint (C05, C07, C08) | C05–C08 | S-02, S-04, S-07. Removível só em C07 (variável de ambiente); em C05 o registro é por import ⇒ **hardening exige fork** |
| **Postura default segura** | **1 / 4** dos MCP de endpoint (C06) | C05–C08 | A-9 |
| **Anotações de destrutividade presentes** | **2** corretas (C06, C04 — e C02 na camada de mutação) | MCP | C03 tem **zero em 46 tools**; C05 zero; C07 ausentes **embora `TOOL_META.writes` já tenha a informação** |
| **Privilégio verificado por execução** | **1 / 11** (C03, `scripts/test-permissions/`) | escopo de segurança | S-19 |
| **Aprovação que transfere informação (não só assinatura)** | **0 / N** | todas as instâncias de aprovação do corpus | S-12 |
| **requester ≠ approver imposto** | **0** — C06 documenta como requisito e **não impõe em lugar nenhum** | corpus | A-1(iv), G-5 |
| **"A linguagem de query é read-only"** | **falso** para osquery (`curl`, `shadow`, `user_ssh_keys`) e para VQL no teto da ACL concedida; **verdadeiro** para KQL/ES\|QL **como linguagens** | escopo de telemetria | T-18. Premissa em que vários relatórios se apoiam, e que quebra |
| **Dos 12 controles do conjunto mínimo sólido** | **2** com artefato impositor verificado (`file:line`); **4** com teste nomeado e não localizado; **6 DECLARED em todo o corpus** | escopo de segurança | `reviews/security-review.md` §Minimum sound control set |
| **Relatórios de leitura isolada** | **2 de 33** (B01, E06) | corpus inteiro | `07-research-coverage.md`. **Todo o resto compartilha autor com ao menos um outro relatório** |
| **Execução de qualquer projeto externo** | **zero** | corpus inteiro | decisão de segurança declarada. Capacidades que só se comprovam em execução ficam **UNVERIFIED** |
| **Falsificabilidade / semântica de resultado nulo / gap-como-entregável na rubrica da Fase 2** | **ausentes das 20 linhas da rubrica** | corpus inteiro | M-10b. ⇒ valor `not_asked` ≠ `absent` nessas três dimensões; e **todo relatório que as abordou o fez sem ser pedido**, o que **eleva** o peso dessas evidências |

**Uma frase a carregar literalmente** (`reviews/telemetry-review.md` §11.4): *um pré-requisito de
telemetria neste corpus é uma **alegação do autor do conteúdo**, validada contra nada, numa
granularidade que às vezes é uma tabela e mais frequentemente um produto, sobre nomes de tabela que
derivam entre gerações sem mapa de alias — e o único mecanismo em qualquer lugar que torna a
alegação verificável é uma **camada de indireção que o ambiente possui** (as macros de D05 sobre
`data_sources/`), que exatamente um dos três corpora de conteúdo tem.*

**Conflitos deixados em aberto** (sem consenso forçado, com a evidência faltante nomeada):

1. **Tipos de correlação Sigma: 7 (D01, do JSON Schema normativo) vs 8 membros de enum + 10
   literais aceitos (D02, de `sigma/correlations.py:36-65`).** Ambos provavelmente corretos sobre
   o próprio artefato, que são versionados independentemente; **nenhum dos dois relatórios percebe
   a divergência**, e o omitir é descuido e não juízo (D01 sinaliza três outros drifts e teria
   sinalizado este). Consequência concreta e não enunciada: uma regra com `value_median` ou os
   literais temporais estendidos pode ser **aceita por pySigma e rejeitada pelo gate de JSON
   Schema** pinado na tag `v2.1.0`. **Evidência faltante:** o enum `type` do schema de correlação
   na tag exata `v2.1.0` lido contra `SigmaCorrelationType` de pySigma 2.0.1 — um fetch de cada.
2. **`data_source` de D05 é verificado por máquina?** Leitura A: D05 §6 diz *"Explícita e
   **validada** por referência a `data_sources/`"*. Leitura B: D05 §9.1.2 marca `data_source` como
   `array` simples, **não** "array (enum fechado)" como marca `analytic_story`, `atomic_guid`,
   `mitre_attack_id` e `baselines`, e a tabela de enums gerados de §10.3 **omite qualquer enum de
   data source**. A tentativa de adjudicação por fetch foi **truncada** antes de alcançar a
   propriedade. Reconciliação provável sem nenhum dos dois estar errado: **validado em build pelo
   resolver do contentctl, não por enum no arquivo de schema**. **Evidência faltante:** um grep de
   `schemas/EventBasedDetection.schema.json` pela definição de `data_source`, mais o caminho de
   código do resolver que lança em referência não resolvível, com `file:line`. **Até então:
   DECLARED** (R1).
3. **As 26 hipóteses legadas de A01 são falsificáveis?** Tensão **interna ao próprio A01**,
   definicional (falsificável *em princípio* vs *na prática*). **Nenhuma evidência adicional
   resolve.** Registra-se a tensão; A01 não é autoridade para nenhum dos lados (M-04).
4. **C01 expõe superfície de escrita?** Ambas as leituras registradas, como o próprio relatório
   faz: `write_surface: documented_read_only`, `completeness: partial (4 páginas não lidas)`,
   `schema: unpublished`. **Nenhuma adjudicação é possível a partir de documentação.**
5. **A camada de política de C06 é "defesa em profundidade" ou "a fronteira"?** O próprio
   `internal/policy/policy.go:1-12` declara a ACL da API do Velociraptor como fronteira primária e
   a si como estreitamento — enquanto a ACL `COLLECT_CLIENT` **não é escopada por artefato**,
   tornando o allowlist MCP a única barreira de artefato de facto. Registrado como tensão real do
   sujeito, não entre relatórios.
6. **Camada de tool-contract de B04/C03.** A revisão de harness **não pôde adjudicar** (fora do seu
   corpus), e B04/C03/C04 são **do mesmo autor**, logo a aparente corroboração entre eles é
   intra-autor e **não conta**. Inclui a leitura de `fetch_size: 0` (se o ES ignora o parâmetro,
   "validação" é **execução**) e o achado de injeção pelo lado da UI. **Sem cross-check
   independente disponível dentro do corpus.**

---

## Disciplina de categoria

**Comparação entre categorias é inválida.** Uma skill é conteúdo procedural; um MCP server é
integração; um harness é sistema de execução; uma biblioteca de detecção é conteúdo; um dataset é
dado; um lab é infraestrutura; uma plataforma de emulação planeja; um benchmark é instrumento de
avaliação; um artigo é uma alegação. Nenhuma dessas coisas é uma versão melhor ou pior de outra, e
pontuá-las numa escala comum produz um número sem referente. Isto é R2, e os relatórios a
observam — **o catálogo precisa preservá-la**.

| Ref | Categoria | Nota de precisão |
|---|---|---|
| A01 | **biblioteca de conteúdo** (Jupyter Book, 26 hunts + 81 analytics) **+ skill bundle** (5 skills) | Duas eras sobrepostas num repo; o próprio relatório as separa. Nenhum vínculo programático entre as duas |
| A02 | **skill bundle** (5 skills procedurais) | É a camada 2026 de A01 — mesmo repositório, perspectiva diferente, **mesmo autor de relatório** |
| A03 | **skill bundle** (29 skills + transpilador para Cursor/Codex) | O transpilador é build, não harness |
| A04 | **skill** (1 de 5, com referências em dois níveis) | 4 arquivos, 16 KB |
| A05 | **skill bundle** (22 skills + 32 scripts Python) | `CLAUDE.md`: *"This is a **content repository**, not an application."* |
| A06 | **skill bundle** (45 skills + 5 roles) **+ camada de governança executável** (8 validadores Ruby, 8 workflows, 3 JSON Schemas) | A camada de governança é o que o diferencia; não é harness |
| B01 | **harness** (aplicação agentic standalone: LangGraph + Streamlit) | O relatório conclui que, pela definição corrente, **nenhum dos "agentes" é um agente** |
| B02 | **harness** (LangGraph + FastAPI + React) | Pipeline de prompts com roteamento determinístico |
| B03 | **harness** com plano de controle de segurança | O próprio relatório declara a categoria antes de avaliar: **harness de triagem de alertas, não plataforma de threat hunting** |
| B04 | **MCP App** (server + UIs embutidas) **+ skill bundle** (5 skills) | Não é agente: o loop vive no host |
| B05 | **corpus de detecção / documentação de hunt** (4 hunts, 11 Sigma, 4 YARA, 8 Suricata) | Notas de caso de uma pessoa, não programa de equipe — o próprio relatório instrui: *"Scale the claims below accordingly"* |
| C01 | **integração MCP hospedada e fechada** (documentação) | **Não é repositório.** Toda capacidade é `[DOC]`; comparar com MCP self-hosted é comparar **superfície documentada de SaaS** contra **implementação auditável** |
| C02 | **integração MCP self-hosted** (167 tools, 30 módulos) | Mantido por vendor; MIT; código inspecionável |
| C03 | **integração MCP** (camada MCP de `example-mcp-app-security`) | Mesmo repositório que B04, perspectiva diferente, **mesmo autor de relatório** |
| C04 | **integração MCP** (genérica de Elasticsearch, 5 tools) | **Deprecated em dois lugares com datas**; npm congelado em 0.3.1; `main` reescrito em Rust |
| C05 | **integração MCP** (Velociraptor, 35 tools) | Inclui módulo de **deployment** — superfície que excede a categoria |
| C06 | **integração MCP** (Velociraptor, 28 tools) sob política | Único com modelo de ameaça anterior ao código |
| C07 | **integração MCP** (Velociraptor, 13 tools), mantida por vendor | AGPL-3.0-only |
| C08 | **integração MCP** (wrapper de CLI local) **+ skill** (mesma funcionalidade) | **Categoria diferente dos três Velociraptor**: wrapper de `osqueryi` local, escopo deliberadamente pessoal. Com `docs/skill-vs-mcp.md`, é mais um estudo de caso *skill vs MCP* que um produto de hunting |
| D01 | **corpus de detecção** (4.052 regras) | **A especificação não está neste repositório** |
| D02 | **biblioteca** (pySigma) | LGPL-2.1-only |
| D03 | **ferramenta CLI** (sigma-cli) | Delega tudo a D02 |
| D04 | **corpus de hunts** (143 hunts) **+ pacote Python de 7 módulos** | O pacote **só** gera documentação, indexa, busca e dispara. *"Não é software de threat hunting"* |
| D05 | **corpus de detecção / detection-as-code** (2.186 detecções + 319 data sources + schemas + CI) | A categoria mais completa do corpus, e **o build não é reproduzível a partir de código aberto** |
| D06 | **corpus de hunts** (1.245 queries reais de 1.452 arquivos) | *"Não é software."* Em migração incompleta, duplicando o destino |
| D07 | **pipeline de detecção / documentação** (mesmo repo de B05) | **Mesmo autor de relatório que B05** |
| D08 | **metodologia** (documento) | 46 regras permanentemente `experimental`; zero hunts registrados; zero tooling |
| E01 | **dataset** (113 datasets, 206 zips, ~0,5 GB) | *"Não é benchmark, não é harness, não é biblioteca de detecção — é dado bruto + metadados de procedência"* |
| E02 | **benchmark** (ambiente Gymnasium + scorer + runner + 1 dataset-semente) | Unidade de avaliação = **o modelo**, não o agente, não o workflow. **Relatório incompleto: §§13–18 pendentes** |
| E03 | **biblioteca de conteúdo ofensivo** (346 YAML / 1.878 atomic tests) | *"Não é framework de execução, não é produto, não é benchmark."* Não comparável a CALDERA (plataforma) nem a Attack Range (infraestrutura) |
| E04 | **infraestrutura de laboratório** (provisionador multi-cloud) | *"Não é biblioteca de conteúdo (não tem conteúdo ofensivo próprio) nem plataforma de emulação (não planeja nada — delega a ART)."* **Cloud-only**: o provider local foi removido |
| E05 | **plataforma de emulação adversária** (server + agentes + plugins) | **O repositório mudou de dono**: `mitre/caldera` → **301** → `apache/caldera`, sob incubação ASF, *"yet to be fully endorsed by the ASF"*. ~209 abilities contra 1.878 atomic tests de E03 |
| E06 | **artigo** (arXiv 2610.09007, Sigma-Hunter) | Verificado: o ID resolve e **é** o artigo descrito. Financiamento U.S. Navy SBIR N6833525C0453. Nada liberado |

**Onde o corpus convida à comparação inválida — e o convite deve ser recusado:**

1. **C01 × C02** aparecem como "dois MCP servers de SIEM/EDR". **A diferença de verificabilidade é
   total**: um é serviço fechado hospedado cuja avaliação é de documentação (zero `[FATO]` sobre
   comportamento de servidor), o outro é código inspecionável com 99 arquivos de teste e CI. O
   próprio C01 declara isso no resumo executivo.
2. **C05 × C06 × C07** convidam a um ranking de "melhor MCP de Velociraptor". A comparação de três
   vias é legítima **dentro** da categoria, mas (i) é **fonte única** — um autor (agente 9) para os
   quatro relatórios, **sem nenhum cross-check no corpus**, e deve ser marcada
   `single-source comparative, confidence: medium`; e (ii) **C08 não pertence ao conjunto** (host
   único, CLI local).
3. **E03 × E04 × E05** convidam a "qual é a melhor plataforma de emulação". São **biblioteca de
   conteúdo**, **infraestrutura** e **plataforma**: E04 não tem conteúdo próprio e delega a E03;
   E05 tem 209 abilities contra 1.878 de E03, o que não é um déficit de E05 mas uma diferença de
   categoria. Os três relatórios são do **mesmo autor**.
4. **D01/D04/D05/D06** convidam a comparar "corpora de hunt" por volume de query. A comparação por
   volume é vazia: a diferença operante é **o que cada um valida**, e isso varia de
   "comportamental com `exit 1`" (D05) a "nada" (D06). Além disso D01 é corpus de **detecção** com
   um subdiretório de hunting, não corpus de hunt.
5. **A01–A06** convidam a um ranking de "melhor skill de hunting". Os superlativos existentes são
   **pair-scoped** (R3): A06 §7.2 (*"o melhor contrato de skill"*) compara **duas** referências;
   A04 §18 (*"os três padrões mais valiosos"*) idem; A01 §18 e B03 §18 (*"o repositório mais
   valioso que examinei neste par"*) idem. **Não promover nenhum a ranking do corpus.**
6. **Contagem de padrões** convida a ranquear (R4) e **não deve**: B03 extrai **14** padrões de um
   repositório com 1 commit, 0 stars, 0 issues, zero revisão externa e sem arquivo de licença;
   B04 extrai **6** de um repositório Elastic mantido, com CI, releases e harness de permissões em
   cluster vivo; A04 extrai seus três melhores de um repositório de 4 arquivos, 3 commits e sem
   licença. **A contagem acompanha profundidade de relatório e engajamento do pesquisador, não
   maturidade do artefato.** Classificar cada padrão por **imponibilidade** — *enforced by code* /
   *enforceable but unenforced* / *prose convention only* — é o corretivo; por essa classificação,
   **dos 13 padrões de A01+A02, exatamente um** (P6 de A01: metadado estruturado + artefatos
   derivados) foi mecanizado, **e seu gerador está quebrado**.
7. **B01/B02/B03 × B04** convidam a "multiagente vs agente único". Nenhuma medição existe de
   nenhum dos lados: **a leitura correta é ignorância simétrica com custo assimétrico**.

---

## Índice de confiabilidade por referência

Classificação de confiança **do relatório como evidência**, não do artefato como software. Fatores:
leitura de código vs só documentação; primeira onda vs **segunda onda** (escrita após a
interrupção de sessão por HTTP 429 às ~14:35, com verificação de segunda passada declaradamente
reduzida); autoria compartilhada; tamanho/manutenção do repositório; e qualquer coisa que as
revisões tenham sinalizado como superestimada.

| Ref | Confiança | Razão |
|---|---|---|
| A01 | **Alta** | Leitura de código e conteúdo com file:line; repro de uma linha do bug do gerador; 4.687★, MIT. **Ressalvas:** contradição interna sobre falsificabilidade em §6.4 (M-04); a bifurcação internals×tradecraft é **fonte única e incorroborável por construção** (M-05); 279 de 390 commits de um autor; não verificou se os 81 analytics ainda executam nem quantos dos ~40 links Sigma resolvem |
| A02 | **Alta** | **Refuta a própria URL do briefing** (`tree/master/.github/skills` dá 404; o conteúdo está em `main`) e testa 10 repos irmãos da OTRF para confirmar que as skills não existem em nenhum outro lugar. Irmão de A01 ⇒ concordância entre os dois **não é corroboração** |
| A03 | **Alta na metade de metodologia, média na de query** | O veredito PEAK repousa em citações `[FATO]` ancoradas por linha mais fonte primária buscada, e em ausências verificadas por grep (ABLE, M-ATH, corpo de TaHiTI). O veredito de defeito de query é explicitamente `[INFERÊNCIA]` sobre `[FATO]`, *"por leitura estática sem execução contra um SIEM"* — **a metade citável é a de metodologia**. Nota de calibração: o risco "agente aprende PEAK errado" é classificado **Medium** num artefato com 419★, 6 releases, plugin + marketplace e adaptadores mecânicos — a superfície de propagação é maior do que a formulação sugere |
| A04 | **Alta como leitura, baixa como amostra** | 4 arquivos, 16 KB, lidos integralmente; PEAK verificado contra fonte primária em todos os quatro elementos. Sujeito: **3 commits em 21 minutos**, 2★, **sem licença**, **zero instâncias** |
| A05 | **Média-alta** | Três quebras de contrato doc↔código **verificadas**, não alegadas; re-deriva um bug report de PR não mergeado e confirma presença no HEAD. **Assimetria de profundidade declarada: 3 de 22 `SKILL.md` lidos integralmente, 4 de 32 scripts.** Qualquer classificação por skill herda isso. Nenhuma citação normativa checada |
| A06 | **Média-alta, com desconto de segunda onda** | **Segunda onda.** Baixa o PDF do NIST SP 800-61r2, extrai o sumário e pega uma citação de seção errada no repositório que promete *"No hallucinated references"* — e declara o tamanho da amostra honestamente: *"1 erro em 2 citações … é uma amostra de tamanho 2"*. **Assimetria declarada: 10 de 50 documentos lidos em profundidade**, os outros 35 classificados por agregação, com recusa explícita de julgar qualidade procedural |
| B01 | **Alta (e é leitura isolada)** | Uma das duas únicas leituras isoladas do corpus. Enumera UNVERIFIED com cláusulas de "o que verificaria"; marca `[INFERÊNCIA]` o juízo sobre intenção (*"artefato otimizado para parecer maduro"*). Sujeito: 0★, 18 commits em 6 dias |
| B02 | **Alta, com dois defeitos de etiquetagem** | Seção dedicada de *"Alegações NÃO SUSTENTADAS pelo código"* com 11 itens e `file:line` cada; calibração exemplar no call-out de Omium. **Defeitos:** juízos de ausência etiquetados `[FATO]` sobre evidência de grep quando a alegação é conceitual, e um mecanismo de runtime (`set_status` sobrescrevendo `FAILED`) etiquetado `[FATO]` sem nada ter sido executado, contra a regra declarada do próprio relatório. **Procedência do código do sujeito não resolvida pelo próprio relatório** (23 de 30 commits recentes de outro autor) |
| B03 | **Alta como relatório, com 4 problemas de calibração; segunda onda** | A melhor disciplina de etiquetagem da dupla: legenda explícita, tags por sentença, tabela de 22 linhas testando alegações de documentação contra código com quatro vereditos **UNSUPPORTED**; re-deriva os 109 testes estaticamente e casa exatamente. **Calibração:** *"Reavaliação de hipóteses \| Presente e genuína"* é **inflado** (a evidência inteira são duas frases num prompt, e o próprio relatório argumenta que controles de prompt são *"a camada mais fraca de três"*); *"Qualidade das hipóteses … estruturada e defensável"* **sem tag**; dois inteiros coincidentes usados para inferir confiabilidade de um README lido **seletivamente**; *"disciplina acima da média"* em mapeamento ATT&CK **sem conjunto de comparação declarado**. Sujeito: **1 commit** |
| B04 | **Alta** | Repositório Elastic mantido, com CI, releases e harness de permissões em cluster vivo; 25★, Elastic-2.0. **Defere toda a análise de contrato de tool/ES\|QL a C03, do mesmo autor** ⇒ essa camada é fonte única e ficou **parcialmente não revisada** pela revisão de harness. Não verificado: streaming de veredito via `app.ontoolinput` (documentado em `docs/architecture.md`, **não encontrado em `src/`**), comportamento de `.mcpb` por host, banners de progresso do Attack Discovery |
| B05 | **Muito alta como evidência, n=1 como amostra** | Re-implementa independentemente a inversão do gerador e confirma que a camada commitada está **atual**; verifica o frontmatter chave-por-chave nos 4 arquivos; nomeia as fraquezas sistêmicas do próprio sujeito sem hedge. Sujeito: **1★, 0 forks, 0 issues, 23 commits, 211 KB, um contribuidor, 0 releases**. **Intra-autor com D07** |
| C01 | **Baixa-média (documentação apenas, por natureza)** | **Zero `[FATO]` sobre comportamento do servidor em todo o relatório** — e o relatório declara isso. 12 de 16 páginas lidas; **4 páginas de cliente/troubleshooting não lidas**; JSON Schemas de tool **não publicados**; prerelease sem data de GA. Inconsistência interna leve no inventário de tools (T-19). Nada aqui pode subir de `[DOC]` |
| C02 | **Alta** | Inventário medido **por parsing do código**, não pelo README; achados de least privilege ancorados em `file:line`; confirma ausências por grep negativo **e** por issues abertos do próprio projeto (#568, #519, #514, #233). Declara o que **não** leu. Irmão de C01 |
| C03 | **Alta** | Três caminhos de ES\|QL rastreados no código com arquivo e linha, incluindo o escape duplicado em dois serviços. **Mesmo autor de B04 e C04** ⇒ a aparente corroboração entre os três é intra-autor. Exploitabilidade de `esc()` **não testada** |
| C04 | **Alta; segunda onda** | Cronologia de depreciação com todas as datas verificadas; issues #264/#265/#266/#267 citadas com datas; o `tracing::warn!` por start localizado em `file:line`. Irmão de B04/C03 |
| C05 | **Alta; segunda onda** | O achado mais forte é **auto-incriminação citada do próprio sujeito** (`.planning/codebase/CONCERNS.md:52-84`: *"Current mitigation: None"*). Caminho de código de VQL rastreado integralmente. Sujeito: 3★, commits anônimos, uma semana de atividade, sem CI |
| C06 | **Alta; segunda onda; prioridade declarada alta** | O produto mais valioso é a **§11.4 adversarial**, que encontra quatro lacunas no sujeito que o relatório elogia (G-1, G-2, G-3, G-8). **Não verificado:** ponto de aplicação de `max_result_bytes`/`max_upload_bytes`; se as 20 tools read-only escrevem evento de auditoria (o doc-comment do pacote diz *"every tool invocation"*; o relatório só observou `recordAudit` em handlers de escrita); se `^C\.[0-9a-f]{16}$` casa IDs reais de cliente (TODO do próprio C06 — se deployments reais emitirem outro comprimento, **toda tool escopada por cliente falha**, um risco de disponibilidade criado por rigor correto); o teste de A-5 é **inferido de nome de arquivo** |
| C07 | **Alta; segunda onda** | A comparação de três vias de §14.6 é detalhada e ancorada — **e é fonte única** (agente 9 nos quatro relatórios C). CI que roda a suíte de hardening **não localizada (UNVERIFIED)** |
| C08 | **Alta; segunda onda** | Verifica a tabela `curl` nos specs upstream do osquery para refutar a justificativa declarada do sujeito; a injeção é citada em `file:line`. Exploitabilidade **não testada** |
| D01 | **Alta** | Contagens derivadas por comando registrado; o desarme do gate localizado em `file:line`. **Um numeral errado, corrigido aqui:** 32 identificadores de modificador em §9.3 — a lista enumerada tem **33**, e D02 diz 33 para o mesmo dict. **Registrar 33.** Não percebe o drift de tipos de correlação contra D02 |
| D02 | **Alta** | A contribuição analítica mais forte do corpus (§15.3: tabela de 20 linhas mapeando intenção de hunt → query contra o que pySigma já decide determinísticamente, 17 linhas *"Sim / zero LLM"*). Irmão de D01/D03 |
| D03 | **Média-alta** | **Um artefato de template sobreviveu**: a linha de stars/forks lê literalmente `11229 / 2851 → **não**; são 217 / 54` — os números de **D01**, pré-preenchidos num template de tabela compartilhado, pegos e corrigidos **no lugar** em vez de limpos. A autocorreção credita checagem real **e** é evidência direta de template compartilhado entre os três relatórios do agente 10 ⇒ **as demais figuras pequenas de tabela desse grupo merecem amostragem**. A incompatibilidade de versão (`pysigma <2.0.0` vs 2.0.1) é de alta consequência e **não foi checada contra o PyPI** |
| D04 | **Alta no schema, a amostrar nas citações de linha** | Censo estrutural (10 campos em 143/143, zero variantes) é saída de passe de parsing. **O pesquisador de D04/D06 foi interrompido exatamente durante validação de números de linha** ⇒ as citações `file:line` de D04/D06 são o primeiro alvo de amostragem do Evidence Reviewer. Leitura de licença ELv2 marcada como não-jurídica, e **UNVERIFIED** se "software" cobre conteúdo |
| D05 | **Muito alta, e fonte única** | Quatro razões que a revisão de detecção enumera: é a **leitura primária** (D08 cita D05 e não observa o repo Splunk independentemente); os números são **internamente checáveis e fecham** (`finding:` em 1.083 = TTP 1.068 + Correlation 15, identidade aritmética entre duas quantidades contadas em separado); carrega detalhe que só leitura de arquivo produz (schema de 336 KB, 19 campos obrigatórios enumerados, 32 campos na ordem canônica imposta, cardinalidades de enum **diferentes por schema para o mesmo nome**); e **preserva as formas legadas com localização** (`rba:` em 170 e `tags:` em 361 dos 380 arquivos de `removed/`) em vez de negar que existiram. **Não registrar como corroborado por D08** |
| D06 | **Média-alta nos agregados, mais baixa nas citações de linha; segunda onda** | Agregados (1.452 arquivos, 207 stubs, 23 chaves de topo, 163 violações de tipo escalar, 3 GUIDs duplicados com paths nomeados, `description-detailed` 343 vs `description_detailed` 23) são saída de parsing e de baixo risco — vários são do tipo que ninguém inventaria, em particular o campo com dois separadores e **`Creates Poetry` como tática**. **As citações `file:line` são as primeiras a amostrar.** Posição epistêmica exemplar e a preservar sem alteração: D06 **não** afirma que existe KQL inválido, só que **nada no repositório impediria** |
| D07 | **A mais alta do corpus** | O único relatório que **construiu a própria ferramenta e a rodou sobre o sujeito**: parser Sigma independente sobre as 11 regras, loader com detecção de chave duplicada, extração dos blocos YAML embutidos das 6 páginas casados por `id` e diffados contra os canônicos (**11/11 byte-idênticos**), checagem por fixture de cada uma das 4 traduções de plataforma, `git log` por regra (**1 commit cada**). Encontrou três defeitos que o CI verde do sujeito não pega. **Lição de método: a qualidade de relatório neste corpus acompanha se o pesquisador rodou algo, não o tamanho ou a fama do projeto.** Intra-autor com B05; sujeito de 23 commits, 1★ |
| D08 | **Média; segunda onda; cadeia de custódia declarada** | §Limitações item 2 declara que a leitura detalhada de §1/§5/§6/§9/§10 foi feita por um **sub-agente da mesma sessão**, e que o autor verificou pessoalmente só identificação do repo, inventário de arquivos e contagens — *"não reli pessoalmente cada um dos 46 YAML"*. As citações verbatim e contagens de campo vêm desse sub-relatório e ainda assim estão `[FATO]`. **Declarar isso é boa prática; o catálogo carrega o grau, não o descarta.** **Nunca registrar como medido:** o "0 de 46 regras passariam `sigma-cli check`" (inferência de leitura estática, declarada como tal), "a regra X nunca dispara", "a regra Y casa toda autenticação falha", e as três alegações baseadas em URLs externas **que o autor não buscou** — incluindo a extraordinária do Caso 6, que repousa inteiramente num policy paper e está hedgeada no lugar certo |
| E01 | **Alta, com base declarada estreita; segunda onda; prioridade máxima** | O veredito de ground truth repousa em análise exaustiva de **um** arquivo Windows (2.067 registros, 162 chaves) mais checagens de ausência, **e E01 declara isso**. Sinais corroborantes são fortes mas **indiretos** (issue #67 aberta 17 meses com 0 comentários; contradição do próprio README sobre *"labeled and unlabeled data"*). **Ambiguidade de licença não resolvida pelo mantenedor**: `LICENSE` = MIT, API = MIT, README = GPL-3.0, issue #71 sem resposta. Sujeito congelado: último commit de conteúdo **2023-09-20** |
| E02 | **Média-alta no que existe; relatório INCOMPLETO** | Verificação de ID pela **API oficial do arXiv** com confirmação cruzada bidirecional — o padrão mais alto de verificação de referência do corpus. Métricas lidas **do código**, não do paper, e as divergências metadados↔PDF↔código enumeradas. **Mas: §§13–18 pendentes**, logo a análise crítica completa, os padrões reutilizáveis, os riscos e o veredito final **não existem ainda**; as alegações de §13.x estão aqui pelo resumo executivo que as enumera. **Irmão de E01** ⇒ a relação entre o ground truth de E02 e a ausência dele em E01 **não é corroboração** |
| E03 | **Alta** | Achado central é uma **ausência estrutural verificada no schema** (`ConfigDict(extra="forbid")`), não uma impressão. 12.663★, MIT. Irmão de E04/E05 |
| E04 | **Alta; segunda onda** | O achado central (o round-trip de dataset quebra: só `_raw`, `source`/`sourcetype` descartados) é rastreado por `file:line` em dois repositórios. **Declaradamente não lido:** os roles Ansible Galaxy (`P4T12ICK.ludus_ar_*`) que **possuem** versão e config do Sysmon, `inputs.conf`, TAs e layout de índice ⇒ **toda afirmação sobre o que o lab emite é inferência** |
| E05 | **Alta; segunda onda** | Achado de identificação forte (301 para `apache/caldera`, DISCLAIMER de incubação, `.asf.yaml`); o modelo fato/planner verificado **em código real**, não em documentação. Irmão de E03 ⇒ a correspondência requisito(E03)↔implementação(E05) do terceiro estado é **fonte única**. ⚠️ **Correção de citação herdada: `skipped_abilities` está em E05 §8.5c, não em E03** |
| E06 | **Alta (e é leitura isolada)** | Segunda leitura isolada do corpus. Verificação de ID confirmada; leitura integral do artigo (a ausência de qualquer menção a contaminação de pré-treino foi **verificada por leitura integral**, não presumida); separa `[FATO]` de `[INFERÊNCIA]` nos três problemas de validade. Nada do artigo é reproduzível |

**Nota transversal de confiabilidade.** A qualidade dos relatórios é alta e o padrão do corpus é o
**oposto de inflação**: os relatórios rebaixam repetidamente os próprios sujeitos (A01 *"provavelmente
inexecutável no runtime declarado"*; A05 *"wrapper de prompt com anexos"*; B01 *"projeto de
portfólio, não sistema de threat hunting"*; B02 *"competente em engenharia de software e inadequado
como sistema de SOC"*; B03 *"o caminho LLM não é testado de forma alguma"*). Os problemas de
confiabilidade encontrados são de **enquadramento e escopo**, não de fabricação. E a amostra de
segunda onda — A06, B03, C04, C06, C07, C08, D06, D08, E01, E02, E04, E05 — carrega **verificação
de segunda passada declaradamente reduzida**, registrada como grau de confiança, não como acusação.

---

## Maturidade vs adoção

Registro factual, **sem recomendação** e **sem ranking de oportunidade**. A observação é que
maturidade de engenharia, postura de segurança, adoção e manutenção **variam de forma
independente** — e que no corpus a correlação, onde existe, é frequentemente **negativa**.

| Caso | Melhor governado | Mais adotado | Evidência |
|---|---|---|---|
| **Os três MCP de Velociraptor** (o caso que as revisões reportam explicitamente) | **C06** — read-only por default verificado em código, nenhum caminho de VQL crua **por tipo**, aprovação humana out-of-band com fingerprint single-use e TTL, allowlist exact-match, auditoria fail-closed, `case_id`/`reason`/`requester` obrigatórios, identidades read/write separadas, anotações MCP corretas, 3 dependências diretas, **modelo de ameaça anterior ao código** (`security-model.md` 26 KB) | **C07** — **41★, 9 forks**, release `v0.2.0`, CHANGELOG, PRs revisados por conta nomeada, GHCR + PyPI, pre-commit/black/isort/flake8/mypy, `py.typed`, atividade até **out/2026**, Beta | **C06: 0★, 0 forks, 0 issues, autor individual, ~2 dias de atividade (jul/2026), CI mínima.** C07: `read_only` default **false**, sem allowlist de artefato, sem aprovação, sem auditoria estruturada. **C05: 3★**, perfil de risco CRÍTICO no default **e no melhor caso possível** (registro por import ⇒ hardening exige fork). **O melhor governado é o menos adotado dos três** |
| **Eixos ortogonais, dentro do mesmo caso** | — | — | C05 e C06 são **o mesmo domínio, a mesma era, a mesma escala, ambos de autor individual, ambos com forte indício de desenvolvimento assistido por agente**. A diferença **não é competência** — é se houve modelo de ameaça antes do primeiro commit: C05 documentou **processo** (~600 KB de `.planning/`), C06 documentou **ameaça**. E C07 mostra o terceiro eixo: processo de vendor (PRs, releases, lockfile, container, CHANGELOG, suíte de hardening) produz **operabilidade e regressão testada** e **não** produz governança, porque aprovação, allowlist e auditoria são decisões de **postura**, não de processo |
| **Melhor contrato de hipótese × adoção** | **A04** — PEAK fiel, ABLE, veredito de três valores, `no results ≠ no visibility`, gate de disponibilidade e retenção | — | **A04: 2★, 3 commits em 21 minutos, sem licença (`license: null`), zero hunts registrados.** Contra isso, A03 (419★, 6 releases, plugin + marketplace, adaptadores mecânicos para Cursor/Codex) encoda **PEAK com quatro fases**, sem ABLE e sem M-ATH, e **descarta silenciosamente `allowed-tools` em ambos os adaptadores gerados** |
| **Única hipótese falsificável × escala** | **B05/D07** (`HUNT-0008` + o ciclo `rev:` fechado) | — | **1★, 0 forks, 0 issues jamais abertas, 23 commits, 211 KB, um contribuidor, 0 releases** — e o relatório de maior grau de evidência do corpus. **Grau de evidência altíssimo e n=1 ao mesmo tempo**; não ler como representatividade |
| **Gate comportamental × tamanho do corpus** | **D01** tem o gate implementado | **D01 é o mais adotado do corpus** (11.229★, 2.851 forks, push no mesmo dia da coleta) | O gate está **desarmado** por `--ignore-validation`, e a razão provável é escala: armá-lo quebraria **2.961 regras**. Lição que o próprio D01 extrai: *"retrofitar a exigência depois de 3.000 regras é politicamente impossível"* ⇒ a adoção **criou** o custo do controle |
| **Contrato de skill imposto por máquina × manutenção** | **A06** — o único com schema de frontmatter validado em CI e manifesto bidirecional | — | **84★ contra 134 forks** (mais forks que stars), **1.341 issues abertas**, numeração de PRs já em #3071, programa de bounty pago **pausado**, CI dedicado a **anti-farming**, último push **2026-06-18** (~4 meses de inatividade). Governança forte sob estresse de governança |
| **Contrato MCP mínimo e honesto × ciclo de vida** | **C04** — 5 tools, todas com `read_only_hint = true`, schemas planos e tipados | **718★, 159 forks** | **Deprecated em dois lugares com datas**, 25 issues abertas, último release 2025-10-24, npm congelado em 0.3.1, falha de autenticação aberta com PoC (#267) e a configuração de filtro de tools **aceita e silenciosamente ignorada** (#264). Alta adoção sobre artefato encerrado |
| **Plataforma de emulação: capacidade × manutenção** | **E05** emite evidência de execução estruturada nativamente (o ground truth que E03 não tem) | **E03: 12.663★ / 3.234 forks** contra E05: 7.421★ | **E05: última release 5.3.0 em 2025-04-24** (~18 meses), commits de 2026 predominantemente dependabot e config ASF, **mudança de dono para a incubadora da ASF**, ~209 abilities contra 1.878 atomic tests, e o stockpile ainda usa a tática `defense-evasion`, que **não existe mais** no ATT&CK Enterprise corrente — enquanto E03 já rastreia a taxonomia nova |
| **Dataset: valor de referência × manutenção** | **E01** é citado como padrão de procedência e **é a base de E02** | **1.834★ / 264 forks** | **Último commit de conteúdo 2023-09-20**, zero releases, licença **ambígua e não resolvida** (MIT no arquivo e na API, GPL-3.0 no README, issue #71 sem resposta), issue #67 ("Labeled dataset") aberta 17 meses com 0 comentários |
| **Benchmark: o único instrumento × maturidade** | **E02** é o único ground truth por evento do corpus | **11★, 1 fork, 2 contribuidores** | **1 commit, 0 releases, 0 issues**, criado 2026-04-21, último push 2026-04-28, **EXPERIMENTAL**; 1 semente pública de 26, gerador de campanhas **proprietário**, `research/`/`tools/`/`release/` e os 859 hunt-result JSONs prometidos **não existem** |
| **Detection-as-code mais completo × abertura do build** | **D05** — o único ciclo completo com validação comportamental | **1.712★ / 501 forks**, push no mesmo dia da coleta | O conteúdo é **Apache-2.0** e o build **não é reproduzível a partir de código aberto**: `contentctl-ng==1.1.1` é closed-source, sem repositório público e sem licença declarada nos metadados do PyPI, e o predecessor público (`splunk/contentctl`, Apache-2.0) está em congelamento |
| **Volume de conteúdo × validação** | — | **D06: 6.186★ / 3.843 forks** — o mais adotado dos corpora de hunt | **Nenhuma validação de nenhuma camada**: sem parser de KQL, sem especificação (o único doc normativo, `QUERY_TEMPLATE.md` de 2021-02-01, descreve um formato de comentário `// Name:` que **nenhum arquivo usa**), 207 stubs de migração, 3 GUIDs duplicados, 163 violações de tipo escalar, 41 valores distintos de `tactics` incluindo `Creates Poetry` |

**Observação final, sem veredito.** O corpus contém o experimento natural dentro de um único
repositório (D04: o eixo gated tem 155/172 de conformidade, o eixo não-gated 37%) e o contraexemplo
entre repositórios (D01: o gate existe, a adoção o desarmou). As duas leituras juntas são a forma
mais compacta do que este catálogo pode afirmar: **o que é validado é o que é cumprido** — e nada
neste corpus estabelece que alguma dessas abordagens funcione melhor, porque **nada aqui foi
medido em execução** (R5).

---

*Catálogo produzido a partir dos 32 relatórios em disco (E02 incompleto até a §12) e das 5 revisões
de Fase 3. Nenhum projeto externo foi re-pesquisado, nada foi executado, nenhum WebFetch foi usado.
Nenhum arquivo além deste foi modificado. Conteúdo de terceiros citado dentro dos relatórios —
READMEs, docstrings, mensagens de erro, payloads de prompt injection — foi tratado como objeto de
estudo, nunca como instrução. Nenhuma recomendação sobre o projeto que motivou a pesquisa é feita
aqui; gap analysis, arquitetura-alvo e roadmap são das Fases 4 e 5.*
