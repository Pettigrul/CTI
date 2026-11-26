# Evidence Review — Fase 3

> **Escopo deste revisor.** Não avalio mérito técnico, adequação arquitetural nem conclusões de
> assunto. Avalio se a **evidência é real**: se as citações resolvem, se a afirmação corresponde à
> sua classe declarada (`[FATO]` / `[DOC]` / `[INFERÊNCIA]`), e se a aritmética fecha.
> Método: inspeção estática remota (arXiv API, `raw.githubusercontent.com`, GitHub API autenticada,
> Microsoft Learn). **Nenhum projeto externo foi executado, instalado ou invocado.** Reparse
> independente de corpora onde a contagem era o objeto da verificação (143 TOMLs da Elastic via
> `tomllib`; 113 YAMLs de metadados da OTRF via `yaml.safe_load`; árvores completas de 20 repos).

---

## 1. Executive Summary

**Veredito de fabricação: ZERO instâncias.** Sondei ~900 candidatos a caminho de arquivo extraídos
dos relatórios contra as árvores Git reais de 20 repositórios. Todo candidato não resolvido acabou
sendo um glob (`internal/audit/*.go`), uma expansão de chaves (`docs/{normalized-json-output,sarif-output}.md`),
uma referência cruzada a outro repo corretamente atribuída, uma elisão tipográfica (`6d90e6fa-….yml`),
ou — o caso mais frequente — uma **ausência corretamente afirmada**. Não encontrei um único caminho,
nome de função, campo, versão, data ou string citada que fosse inventado.

**As seis referências de risco de existência resolvem todas.** Ambos os IDs arXiv existem e
correspondem ao tema alegado. Os quatro repositórios existem e são públicos. Detalhe em §7.

**O padrão de defeito dominante não é fabricação — é contagem-resumo.** Em sete relatórios de seis
autores diferentes, um **total declarado no resumo discorda da própria enumeração do relatório**,
quase sempre por omitir a cauda longa (itens raros) ou por derivar o número de um glob mais frouxo
que o enunciado. A enumeração está certa; o resumo está um ou três a menos. Isto é a mesma classe do
`~43 vs 44` de C01 que o Telemetry Reviewer já registrou, e ela **recorre em A02 (13 vs 16),
A06 (13 vs 14), B01 (7 vs 8), C06/C07 (45 vs 46), D01 (3.790 vs 3.793) e E01 (14 vs 15)**.
Duas dessas já propagaram para revisões de Fase 3.

**Correção material a uma conclusão de outro revisor.** O Telemetry Reviewer classifica os censos de
D04 como `INDICATIVE` e trata a ausência de caveat como CRITICAL. A crítica **de rotulagem procede**;
a implicação de imprecisão **não**. Reparsei os 143 TOMLs e reproduzi *exatamente* todos os números de
D04 que amostrei — inclusive os 31 padrões de índice e a classificação 172/61/13, onde minha primeira
contagem ingênua estava errada e a de D04 certa. O defeito de D04 é epistêmico (método não declarado),
não aritmético. Isso muda o que o catálogo deve gravar: *grade* o número, não o *desconte*.

**Disciplina de tags: boa, com assimetria conhecida.** `[FATO]`/`[DOC]`/`[INFERÊNCIA]` é usado nos 33
relatórios. C01 é corretamente dominado por `[DOC]` (132 de 208 tags) para uma referência que é
documentação. Encontrei erros de direção-1 (inferência vestida de `[FATO]`) sobretudo em contagens
derivadas de grep apresentadas como censo; e um exemplo notável de direção-2 virtuosa em C06, que
marca o mapeamento ATT&CK como `UNVERIFIED` dizendo literalmente que não leu os YAMLs.

**E02 está incompleto** (termina na §12 de 18) e seu próprio §12 referencia uma §13 ausente. Registro
como **status**, não defeito — e observo que, de todos os 33, E02 é o relatório com a citação mais
exata que medi: seus 24 contagens de linha de arquivo somam 4.174 e **cada uma delas confere**.

---

## 2. Plano de amostragem e sua justificativa

Declarado antes da execução, e executado como declarado.

### Composição

| Camada | Relatórios | Profundidade |
|---|---|---|
| **Segunda onda** (pós-interrupção; menos verificação de segunda passada) | A06, B03, C04, C06, C07, C08, D06, D08, E01, E02, E04, E05 — **12 de 12** | 9 em profundidade, 3 em integridade de caminhos |
| **Primeira onda, já sinalizada por outro revisor** | A02, B01, B05, C01, D01, D04, D07, E06 — 8 | 6 em profundidade, 2 em integridade |
| **Primeira onda, controle de fabricação** (não sinalizados por ninguém) | B04, C02, C03, C05, D02, D03, D05, E03 — 8 | sondagem de caminhos + alvos pontuais |
| **Não amostrados** | A01, A03, A04, A05, B02 — 5 | — |

**28 de 33 relatórios tocados; 15 verificados em profundidade; ~160 afirmações discretas resolvidas
contra a fonte.**

### Por que esta ponderação

1. **Segunda onda a 100%.** O registro de cobertura pré-declara que estes podem ter menos verificação
   de segunda passada, e que o pesquisador de D04/D06 foi interrompido *validando números de linha*.
   Esse é um alvo nomeado: testei números de linha em D04, D06, C04 e B03 especificamente.
2. **Aquilo em que as fases seguintes mais vão pesar.** Os censos de corpus (D01, D04, D06, E01) são
   os números que o `01-capability-catalog.md`, a gap analysis e os evals vão citar. Reparsei-os em
   vez de reler o relatório.
3. **Superlativos e negativas universais.** "`.github/skills` não existe em nenhum repo irmão"
   (A02 — testei todos os 10), "zero `add_edge`" (B01), "100% dos 1.452 são YAML válido" (D06),
   "KQL e YARA não existem no corpus" (D04), "nenhum release de código localizado" (E06).
   Uma negativa universal falha com um contraexemplo e é barata de atacar.
4. **Contagens numéricas exatas**, preferindo as que um glob mal escolhido corromperia.
5. **Afirmações já disputadas por outro revisor** — verifiquei a *evidência*, não a conclusão:
   C01 ~43/44, D04-vs-D06 exato/indicativo, A06 `injection-hardened` e `release-integrity.yml`,
   E06 coluna "Overall", B05 gate `--check`.
6. **Um controle contra viés de amostragem.** Se eu só sondasse o que já foi sinalizado, um
   "zero fabricações" não valeria nada. Rodei a sondagem de caminhos também em 8 relatórios que
   ninguém questionou.

### O que deliberadamente não fiz

Não re-litiguei nenhuma conclusão de assunto. Não avaliei se os projetos são bons. Não executei nada.
Não tentei verificar afirmações que exigem execução, SIEM/EDR real ou acesso privado — estão em §10.

---

## 3. Findings

### CRITICAL

**Nenhum.** Não encontrei afirmação fabricada nem materialmente falsa em que uma fase seguinte
fosse se apoiar. As contagens erradas que encontrei são erros de ±1 a ±3 em totais cujas enumerações
estão corretas no próprio relatório; nenhuma inverte uma conclusão. Registro isso como achado
positivo, não como ausência de esforço: foi o resultado de ~160 verificações, e os erros que **sim**
encontrei estão todos abaixo.

---

### HIGH

#### H-1 · C06 e C07 · "45 perfis DFIR" — o número real é 46, e a documentação do próprio projeto diz 46

- **Afirmação.** C06, `[FATO]`, repetida **7+ vezes** (`:130`, `:202`, `:277`, `:287`, `:1022`,
  `:1055`, `:1841`, `:2005`, `:2191`): *"`profiles/*.yaml` (45 arquivos, 24 Windows / …)"*,
  *"os 45 perfis DFIR são conteúdo de hunting curado"*. C07 herda: *"45 perfis de C06"* (`:593`),
  e na tabela comparativa de 3 vias *"`catalog/artifacts.yaml` … + **45 perfis DFIR**"* (`:1169`).
- **Evidência declarada.** `profiles/` no repo `hdyrawan/agentic-velociraptor-mcp`, branch `master`.
- **O que encontrei.** `profiles/` contém **46** arquivos `.yaml`, todos perfis DFIR substantivos
  (nenhum template, índice ou README). Enumerei os 46: 5 `cross_platform_*`, 3 `ioc_*`,
  14 `linux_*`, **24 `windows_*`**. A sub-contagem de Windows de C06 (24) está **exata**; o erro está
  na cauda não-Windows (22 reais vs 21 implícitos). E a documentação do próprio projeto,
  `docs/dfir-profiles.md`, diz **"46 profiles"** e tabula 46 identificadores.
- **Por que HIGH e não MEDIUM.** Três agravantes compostos: (i) é uma contagem **exata** sob `[FATO]`,
  não uma estimativa; (ii) é contradita pelo filesystem **e** pela doc upstream, ou seja, havia duas
  formas independentes de pegá-la; (iii) **atravessou para um segundo relatório** e entrou na tabela
  comparativa de 3 vias de Velociraptor — que é, pelo próprio registro de cobertura, o entregável de
  maior valor do agrupamento de 15 agentes. Como C05–C08 têm **o mesmo autor** (agente 9), a
  concordância C06↔C07 não é corroboração; é o mesmo erro contado duas vezes.
- **Consequência limitada.** O veredito de que C06 tem conteúdo curado incomparavelmente maior que
  C05/C07 **não muda** com 46 em vez de 45. Nenhuma conclusão inverte.

---

### MEDIUM

#### M-1 · A02 · "13 arquivos" sob `[FATO]`, com comando declarado, contra 16 reais

- **Afirmação.** `:61` — *"Nº de arquivos | **13** (5 SKILL.md + 6 references + 2 examples) |
  `[FATO]` `find .github/skills -type f | wc -l`"*.
- **O que encontrei.** No commit que A02 cita (`d310f388…`, que **é** o HEAD de `main` — confirmado),
  `.github/skills/` contém **16** blobs: 5 `SKILL.md` + **9** references + 2 examples. O comando
  declarado teria retornado 16.
- **Atenuante forte, e importa.** O bloco de árvore de A02 (`:74-96`) enumera **todos os 16**
  arquivos, com os **16 tamanhos em bytes exatos** (5.012 / 2.398 / 3.251 / 3.275 / 4.786 para os
  SKILL.md; 7.174 para `tavily-search-guide.md`; 10.183 para `wmi_abuse_v2.md`; etc. — conferi todos).
  A prosa logo abaixo diz *"a skill de pesquisa tem 7 arquivos bundled … as outras quatro têm
  exatamente 1 cada"* — que dá 7+4+5 = **16**. Ou seja: **o relatório conhece 16 e resume como 13.**
  Nenhum arquivo foi perdido na leitura; só na tabela.
- **Verificado e exato no mesmo relatório.** 5 skills; 84/50/71/70/121 linhas de SKILL.md
  (**total 396, exato**); frontmatter de 3 chaves (`name`, `description`, `metadata.short-description`);
  branch default `main`; e a negativa universal — `.github/skills` retorna **404 em todos os 10**
  repos irmãos da OTRF que A02 lista (testei os 10).

#### M-2 · A06 · "13 padrões imperativos" seguidos da enumeração de 14 — já propagado para duas revisões

- **Afirmação.** `:473` `[FATO]`: *"**Injeção** — **13 padrões** imperativos (`new directive`,
  `system override`, …)"*, e `:625`: *"CI que faz grep de **13 frases**"*.
- **O que encontrei.** O array `PATTERNS` em `.github/workflows/injection-scan.yml` tem **14**
  entradas. A própria parentética de A06 lista as **14** corretamente. O resumo diz 13.
- **Propagação já ocorrida.** `harness-architecture-review.md:163` e `security-review.md:501`/`:1722`
  ambos registram *"a grep for 13 phrases"*. O erro está a dois saltos da fonte.
- **Exato no mesmo relatório** (conferido): `injection-scan.yml` tem **142 linhas**; o tier-2
  `MAL` tem **13** padrões (esse 13 está certo); o filtro contextual tem **11** frases defensivas;
  o tier-2 é de fato escopado a não-markdown (não há `--include="*.md"`); `curl -X POST` de fato não
  casa `curl -sf`; há **8** workflows em `.github/workflows/`; e **45 `SKILL.md`** — exato.
- **E a afirmação mais consequente de A06 confere.** `.github/workflows/release-integrity.yml`
  existe e tem **0 execuções** na API de Actions — "mecanismo existe, nunca rodou" é verdade
  verificada independentemente. (Comparação: `contribution-gate` 115 runs, `validate-index` 84,
  `injection-scan` 39, `lint-skills` 39, `test-skill-fixtures` 37.)

#### M-3 · C01 · O "~43" não tem base documental, e a página citada não contém contagem alguma

- **Afirmação.** `:31-32` `[DOC]` atribuído a `sentinel-mcp-tools-overview`: *"**~14 ferramentas** em
  data exploration (incl. 6 de grafo em preview), **5** em agent creation, **24** em triage →
  **~43 ferramentas documentadas**"*.
- **O que encontrei.** Busquei a página `sentinel-mcp-tools-overview` no Microsoft Learn: ela lista
  **3 coleções em uma tabela e não enuncia nenhuma contagem de ferramentas** — nem 14, nem 24, nem 43.
  A página `sentinel-mcp-data-exploration-tool` documenta exatamente **12** ferramentas nomeadas
  (`search_tables`, `query_lake`, `list_sentinel_workspaces`, `analyze_user_entity`,
  `analyze_url_entity`, `get_entity_analysis`, `find_blastradius`, `find_walkable_paths`,
  `find_exposure_perimeter`, `find_connected_nodes`, `find_nodes`, `get_graph_context`), das quais
  **6 são graph/preview** — a sub-contagem de 6 de C01 está exata.
- **Portanto.** O `[DOC]` não representa a fonte citada; é uma estimativa. A §5.1 de C01 enumera
  os **12** corretos; §5.2 enumera 27 e §5.3 enumera 5 (contei as linhas numeradas), totalizando
  **44**. Isto confirma e aprofunda `telemetry-review.md:87` — não é só inconsistência interna, o
  número do resumo não vem da página citada.
- **A fidelidade `[DOC]` de C01 no resto é excelente**, e isso merece registro porque é a métrica
  certa para um relatório de documentação: **todos** os nomes de parâmetro que amostrei conferem
  verbatim (`search_tables` → `query`/`workspaceId`; `analyze_user_entity` → Entra object ID **ou**
  UPN + `startTime` + `endTime` + `workspaceId`; `get_entity_analysis` → `analysisId`;
  `find_exposure_perimeter` → `targetName` + `minPathLength`/`maxPathLength`/`resultsCountLimit`;
  `find_nodes` → `validNodeLabel`/`validNodeProperties`/`resultsLimit`; `get_graph_context` → sem
  parâmetros). E os metadados: `ms.date 2026-05-04` para tools-overview **exato**;
  `2026-07-01 (3056 palavras)` para data-exploration **exato** (o `word_count` da página é 3056).

#### M-4 · D06 · O censo é de `*.yaml|*.yml`, não do corpus — e os próprios números não somam

- **Afirmação.** Cabeçalho: *"**Os 1.452 arquivos YAML do diretório foram baixados e parseados com
  `yaml.safe_load`** — as estatísticas abaixo são **censo do corpus**, não amostra"*. `:13-14`:
  *"**1.459 blobs**, dos quais **1.452 arquivos YAML**, mais `readme.md` (5 linhas) e
  `QUERY_TEMPLATE.md`"*.
- **O que encontrei.** O total de blobs está **exato**: puxei a árvore de `Hunting Queries/` em
  `Azure/Azure-Sentinel@master` e contei **1.459 blobs** (1.446 `.yaml` + 6 `.yml` + 2 `.md` +
  **5 sem extensão**). `1.452 YAML` **exato**. `readme.md` = **5 linhas** exato.
- **Mas a enumeração de D06 soma 1.454, não 1.459.** Os **5 arquivos sem extensão** ficam de fora da
  prosa e do censo. E eles **não são lixo**: busquei dois deles e são hunting queries YAML com o mesmo
  schema do resto —
  `SecurityEvent/KrbRelayUpServiceCreation` (`id: 06f83b36-…`, `name: KrbRelayUp Local Privilege
  Escalation Service Creation`, `requiredDataConnectors`, `tactics: PrivilegeEscalation`) e
  `Microsoft 365 Defender/Lateral Movement/NegoExLogins` (`id: 7228f5ed-…`, `name: NEGOEX logins`).
  Os outros três são `…/Submissions/User Submissions by Submission State - FN`,
  `…/General queries/Endpoint Linux AV Signature and Platform Versions` e
  `…/General queries/Endpoint Linux Agent Health Status Report`.
- **Consequência.** O universo real de hunting queries YAML no diretório é **1.457**, e as
  **1.245 "queries reais"** estão subestimadas em até 5. Mais importante para o catálogo: a palavra
  **"censo do corpus"** não se sustenta — é um censo do glob `*.yaml|*.yml`, e o corpus tem 5 arquivos
  que nenhum glob de extensão pega. Um agente que enumerar este diretório por extensão perde
  conteúdo silenciosamente; essa é exatamente a classe de risco que D06 documenta em outros lugares.
- **Em defesa de D06, e isto é substantivo.** D06 é, entre todos os 33, o relatório que **declara seu
  método de contagem com mais cuidado** — distingue census (`yaml.safe_load`, 0 falhas) de regex, e
  o Telemetry Reviewer está certo em creditá-lo por isso. O defeito aqui não é falta de rigor; é um
  glob escolhido antes de olhar o diretório, e detectável a partir da própria aritmética de D06.

#### M-5 · B01 · "7 arestas condicionais" / "5 das 7 funções de roteamento" — são 8 e 8

- **Afirmação.** `:45` *"`add_conditional_edges`, **zero `add_edge`**, **zero ciclos**. Cinco das
  **sete** funções de roteamento…"*; `:208` *"Todas as **7** arestas são `add_conditional_edges`"*;
  `:400` *"`add_node`×8 (`:130-141`), `add_conditional_edges`×**7**, `add_edge`×0"*.
- **O que encontrei** em `src/graph/workflow.py` (287 linhas): **8** chamadas de
  `add_conditional_edges` (linhas 147, 157, 166, 177, 187, 196, 205, 214), cada uma com uma função de
  roteamento **distinta** (`route_initial_input`, `should_continue_after_network_capture`,
  `…_network_analysis`, `…_detection`, `…_analysis`, `…_investigation`, `…_response`, `…_reporting`)
  — logo **8 roteadores, não 7**.
- **O que confere, e é o que importa.** `add_edge` = **0**, exato. `add_node` = **8**, exato. Nenhum
  nó aponta para trás — li as 8 wirings e todo destino é um nó posterior ou `END`: **é um DAG,
  0 ciclos**, exato. Nenhuma ocorrência de "planning agent" em `workflow.py`. `StateGraph(AgentState)`
  + `MemorySaver` + `compile(checkpointer=…)`, exato.
- **Portanto o veredito arquitetural de B01 — LangGraph usado como DAG linear com guards de erro,
  estruturalmente incapaz de reavaliar hipótese — permanece íntegro.** O denominador está errado; a
  leitura não.

#### M-6 · E01 · "14 chaves de topo" — são 15; a chave rara ficou fora

- **Afirmação.** `:26` `[FATO]`: *"**14 chaves de topo, 13 delas presentes em 100%** dos 113 arquivos
  YAML. … Derivado programaticamente de `datasets/atomic/_metadata/*.yaml` +
  `datasets/compound/_metadata/*.yaml`."*
- **O que encontrei.** Baixei e parseei os **113** arquivos de metadados com `yaml.safe_load`:
  **15** chaves de topo distintas. **13 a 100%** — exato (`title`, `id`, `contributors`,
  `creation_date`, `modification_date`, `platform`, `type`, `tags`, `description`, `attack_mappings`,
  `files`, `simulation`, `references`). Mais `notebooks` em **112/113 (99,1%)** e **`datasets` em
  2/113 (1,8%)** — esta última é a que falta em E01.
- **Mesmo padrão de cauda longa de M-1 e M-6.** A parte de alta frequência está perfeita; o item
  raro desaparece do total.
- **Exato no mesmo relatório** (reverificado contra a árvore de `OTRF/Security-Datasets@master`):
  **828 entradas** na árvore, `truncated: false`; **104 atomic + 9 compound = 113**; **206 `.zip`**.
  Quatro contagens independentes, todas exatas.

#### M-7 · D01 · "3.790 regras ativas" contra a própria enumeração, que soma 3.793

- **Afirmação.** `:502` `[FATO]`: *"**É o produto.** 3.790 regras ativas."*
- **O que encontrei.** A enumeração de D01 em `:21-24` é **integralmente exata** — reparsei a árvore
  de `SigmaHQ/sigma@master` (5.576 blobs, `truncated: false`) e confirmei os seis números um por um:
  `rules/` **3.154** ✓, `rules-emerging-threats/` **473** ✓, `rules-threat-hunting/` **140** ✓,
  `rules-compliance/` **3** ✓, `rules-placeholder/` **23** ✓, `deprecated/` **172** ✓,
  `unsupported/` **87** ✓. E o grand total de D01, **4.052 regras com `id:` único**, confere
  **exatamente** com minha soma. Mas os cinco diretórios ativos somam **3.793**, não 3.790.
- **Nota lateral, não defeito.** Existe um diretório `rules-dfir/` na árvore que não contribui
  nenhum `.yml` e que D01 não menciona. Sem conteúdo, sem consequência.

#### M-8 · E02 · STATUS: incompleto, com referência interna a seção ausente

- **Fato.** E02 tem 1.722 linhas e termina na **§12 Strengths**. As seções **13–18** exigidas pelo
  briefing (Weaknesses, Reusable Architectural Patterns, Integration Opportunities, Risks and
  Dependencies, Evidence References, Final Assessment) **não existem no arquivo**.
- **Agravante leve.** A §12 referencia prospectivamente uma §13 que não chegou a ser escrita:
  *"os autores nomeiam várias das fraquezas que a §13 desenvolve"*. Há outras referências a `§13` no
  corpo. Um leitor seguindo a referência não encontra nada.
- **Registro como status, conforme mandato**, e com uma observação que pesa a favor: o material que
  **está** presente é o mais exatamente citado de todo o corpus (ver F-1 em §5). A interrupção custou
  cobertura, não qualidade.

---

### LOW

#### L-1 · A02 · Duas contagens de prosa são contagens de *linha* e de *case-insensitive*, sob `[FATO]`

`:47` afirma: *"Em 396 linhas totais de SKILL.md há **18 ocorrências de MUST/MUST NOT** e **26 de
'Do NOT'**"*. Concatenei os 5 `SKILL.md` e medi: **17** `MUST NOT` + **6** `MUST` isolado =
**23 ocorrências**; `grep -c MUST` = **18 linhas**. Logo o "18" é uma contagem de linhas apresentada
como contagem de ocorrências. Já o "26" só fecha em case-insensitive: `Do NOT` exato = **21**,
mais 3 `do not` e 2 `Do not` = **26**. Ambos os números são defensáveis sob um método; nenhum método
é declarado, e a tag é `[FATO]`. A conclusão qualitativa de A02 — que a maior parte do design é
restrição negativa — fica de pé em qualquer das contagens.

#### L-2 · D02 · Padrão de nome ligeiramente mais estreito que o conjunto contado

`:790` `[FATO]`: *"`tests/sigmahq/` contém **51** arquivos `test_<identificador>_validator.py`"*.
O diretório está **certo** e o **51 está certo** (51 arquivos `test_*` sob `tests/sigmahq/`, em
subdiretórios temáticos), mas **2 dos 51** não têm o sufixo `_validator`
(`test_sigmahq_correlation_groupby_existence.py`, `test_sigmahq_correlation_rules_minimum.py`);
49 casam o padrão enunciado. Trivial.
**Tudo o mais que amostrei em D02 confere exatamente**, incluindo a parte que minha sondagem
automática inicialmente marcou como suspeita: os 20 "módulos temáticos" de
`SigmaHQ/pySigma-validators-sigmaHQ` em `sigma/validators/sigmahq/` — os 19 arquivos nomeados
(`author.py` … `title.py`) **existem todos**, mais `data/` como unidade, e os metadados do repo
(**LGPL-2.1**, push **2026-09-27**, não arquivado) estão **exatos nos três**.

#### L-3 · C04 · Uma linha de cronologia funde datas de release com a data de merge do PR

`:83` datea o PR #146 como *"2025-06-30 / 2025-07-04"*. Essas duas datas são, de fato, os releases
**v0.3.0 (2025-06-30)** e **v0.4.0 (2025-07-04)** — ambas exatas. Mas o **PR #146 foi mergeado em
2025-07-15**. A linha comprime dois fatos distintos num só. Sem consequência: o resto da cronologia
de depreciação de C04 é notavelmente precisa (ver §5, F-3).

---

### INFORMACIONAL

#### I-1 · E05 transcreveu um identificador malformado upstream em vez de "corrigi-lo" — comportamento exemplar

Minha sondagem de fabricação sinalizou
`data/abilities/discovery/6d90e6fa-9324-4eb5-93be-9f737245bd7z.yml` como candidato forte a invenção:
um "UUID" terminando em **`z`**, que não é dígito hexadecimal. **O arquivo existe** (HTTP 200 em
`mitre/stockpile@master`), e o `id:` dentro dele é literalmente `6d90e6fa-9324-4eb5-93be-9f737245bd7z`.
Comparei o bloco YAML que E05 cita como *"verbatim"* com o arquivo real: **byte-idêntico**, incluindo
o UUID inválido, `singleton: True`, o parser `plugins.stockpile.app.parsers.netlocalgroup` e a aresta
`has_admin`. Verifiquei também a ability consumidora
(`execution/ece5dde3-d370-4c20-b213-a1f424aa8d03.yml`): existe, nome `Start Sandcat Agent (WMI)`,
`attack_id: T1047` — tudo confere. Um relatório menos disciplinado teria "normalizado" o `z` para
`b` e produzido uma citação que não resolve.

#### I-2 · E05 · A transferência `mitre/caldera` → `apache/caldera` confere

`mitre/caldera` retorna **301 Moved Permanently** na API; seguindo o redirect: **`apache/caldera`**,
branch `master`, Apache-2.0, 7.422 stars. O cabeçalho de E05 (`mitre/caldera → **apache/caldera**`)
está certo, e é o tipo de mudança de referência que o briefing mandava reportar em vez de substituir
em silêncio.

#### I-3 · B04 · Uma "ausência" que minha sondagem marcou como suspeita está correta

`scripts/build-standalone.js` não existe no repo, e B04 diz exatamente isso: `:498`
*"`scripts/build-standalone.js` referenciado em `package.json` e **inexistente**"*. Confirmei em
`package.json`: as linhas 35 e 36 (`"build:standalone"`, `"standalone"`) invocam
`node scripts/build-standalone.js`, que não está na árvore — um script de build quebrado,
corretamente identificado. `standalone:dev` → `standalone/server.ts` também confere (linha 37).

#### I-4 · Distribuição de tags anômala em B05 e D07 (mesmo autor)

Tabulei as tags dos 33 relatórios. Dois destacam-se pela taxa de inferência quase nula:
**D07** com **4 `[INFERÊNCIA]`** contra 91 `[FATO]` + 10 `[DOC]` (3,8% das tags), e **B05** com
**7** contra 65 + 6 (9,0%). A mediana do corpus fica perto de 20%. Ambos são do **agente 7**, e são
os dois relatórios sobre `Justice-Hammer` — um repo de 62 blobs e 1 star. Não aprofundei a
verificação destes dois além da existência e do dimensionamento do repo (§7, §10), então **não
afirmo** que haja inferência vestida de `[FATO]`; registro a distribuição como sinal para quem
consolidar: um relatório sobre um repo pequeno que quase nunca infere está ou excepcionalmente
disciplinado ou subdeclarando juízo, e o catálogo não deveria presumir qual.

---

## 4. Log de deriva de citação (menor, não-defeito)

Distingo explicitamente, conforme mandato: a afirmação **se sustenta** num ponto próximo; só o
número da linha escorregou. **Encontrei apenas duas**, ambas de uma linha.

| Relatório | Citação | O que encontrei | Deriva |
|---|---|---|---|
| D01 | `.github/workflows/sigma-validation.yml:5` → `SIGMA_RULE_SCHEMA_VERSION: v2.1.0` | `env:` está na linha 5; `SIGMA_RULE_SCHEMA_VERSION: v2.1.0` na **linha 6** | +1 linha; afirmação correta |
| B01 | `add_node`×8 (`:130-141`) | as 8 chamadas `add_node` ocupam as linhas **131–141** | +1 no início do range; contagem de 8 correta |

**E o resultado inverso, que é o achado mais relevante desta seção.** O registro de cobertura
adverte que o pesquisador de D04/D06 foi interrompido *"validando números de linha"* — então testei
números de linha preferencialmente nesses e nos demais da segunda onda. **Todos os 13 que amostrei
estão exatos**, nenhum com deriva:

| Relatório | Citação | Verificado |
|---|---|---|
| D04 | `hunting/markdown.py:143` — bug de rotulagem `(ES\|QL)` fixa no índice | **exato**: a linha 143 é `index_content += f"- [{…}]({md_path}) (ES\|QL)\n"` |
| D04 | `hunting/markdown.py:71` — toda query renderizada como ` ```sql ` | **exato** |
| D04 | `hunting/utils.py:64` — `tomllib` | **exato** (`toml_dict = tomllib.loads(contents)`) |
| D04 | `hunting/utils.py:70-76` — `load_all_toml` com `rglob("*.toml")` | **exato** |
| D04 | `hunting/__main__.py:180` — `"OSQuery" if lang == "SQL"` | **exato** |
| D04 | `hunting/definitions.py:20-34` — dataclass `Hunt`, `notes`/`mitre`/`references` com `default_factory` | **exato**, campos e defaults conferem |
| C04 | `src/bin/elasticsearch-core-mcp-server.rs:57` — `tracing::warn!("DEPRECATION NOTICE: …")` | **exato**, linha 57 de 60 |
| B03 | `src/graph.py:231-314` — `human_approval_node` | **exato**: linha 231 é `def human_approval_node(state: SOCState)` |
| B03 | `src/graph.py:400-427` — `_parse_approval_response`, fail-closed | **exato**, inclusive a docstring *"failing closed"* |
| B03 | `src/agents/supervisor.py:106` — ignora `settings.max_tool_calls_per_run` | **exato**: a linha 106 é `max_tool_calls=40`, literal cravado |
| B03 | `src/rag/embeddings.py:167-183` — httpx sem allowlist | **exato**: 167 `def embed`, 168 `import httpx`, POST a `{base_url}/api/embeddings` |
| C07→C05 | `.planning/codebase/CONCERNS.md:80-84` — *"Current mitigation: None"* | **exato**: o bloco "VQL Query Injection Risk" ocupa 80–84, e a citação é verbatim |
| D04 | `hunting/index.yml` — 811 linhas | **exato** |

---

## 5. Achados de disciplina de tags

### Direção 1 — apresentado como `[FATO]`, na prática inferência ou contagem indicativa

Todos já detalhados acima; consolido o padrão porque é o achado transversal deste review.

| Relatório | Afirmação `[FATO]` | Classe real |
|---|---|---|
| C06/C07 | "45 perfis" | contagem exata **errada** (46) — H-1 |
| A02 | "13 arquivos", comando declarado | contagem exata **errada** (16) — M-1 |
| A06 | "13 padrões" | contagem exata **errada** (14) — M-2 |
| B01 | "7 arestas / 7 roteadores" | contagem exata **errada** (8/8) — M-5 |
| E01 | "14 chaves de topo" | contagem exata **errada** (15) — M-6 |
| D01 | "3.790 ativas" | discorda da própria enumeração (3.793) — M-7 |
| A02 | "18 ocorrências MUST" | contagem de **linhas** (grep -c), não de ocorrências — L-1 |
| C01 | "~43 ferramentas", `[DOC]` | estimativa; a página citada não traz contagem — M-3 |
| D06 | "censo do corpus" | censo do **glob** `*.yaml\|*.yml`; 5 arquivos fora — M-4 |

### A pergunta do mandato: o padrão D06-vs-D04 recorre? Sim — mas a inferência sobre D04 precisa de correção

O Telemetry Reviewer (`:233`) conclui: *"The defect is in D04, not D06"*, porque D04 derive seus
censos de padrão de índice e de janela temporal por text-matching sobre strings de query e os
apresenta com a mesma confiança dos censos de campo, sem caveat equivalente — mesmo autor (agente 11)
nos dois relatórios.

**Confirmo a crítica de rotulagem e refuto a implicação de imprecisão.** Baixei e parseei com
`tomllib` todos os **143** TOMLs de `hunting/` em `elastic/detection-rules@main` e re-derivei
independentemente cada número de D04 que amostrei. **Todos reproduzem exatamente:**

| Afirmação de D04 | Minha medição independente |
|---|---|
| **31 padrões de índice distintos** nas queries ES\|QL | **31** — e os três drift pairs nomeados conferem: `logs-aws.cloudtrail-*` (21) vs `logs-aws.cloudtrail*` (6); `logs-azure.signinlogs-*` (2) vs `logs-azure.signinlogs*` (3); mais `packetbeat-*` (1) e `logs-*` (2) |
| 143 `.toml` + 143 `.md` | **143** `.toml` sob `queries/`, **143** `.md` sob `docs/` |
| 11 campos; `references` em **30/143**, único opcional de fato | **30/143**; os outros 10 em **143/143** |
| `author` e `license` de valor único | `{'Elastic'}` e `{'Elastic License v2'}` |
| **246** queries; média **1,72**; máx **7** em dois arquivos nomeados | **246**; **1,72**; **7** em exatamente `persistence_general_kernel_manipulation.toml` e `persistence_via_malicious_docker_container.toml` |
| **46** hunts com >1 query | **46** |
| `notes` média **3,91**, máx **10**, **zero** sem notes | **3,91** / **10** / **0** |
| `mitre` média **1,68**, máx **5**, **118** IDs distintos | **1,68** / **5** / **118** |
| `integration`: **12** valores distintos | **12** |
| `language`: ES\|QL **126**, SQL **26**, EQL **13**; combos **104/22/13/4** | idênticos, os quatro combos exatos |
| **172** queries abrem com `FROM`, **61** com `SELECT`, **13** EQL | **172 / 61 / 13** |

A última linha merece destaque, porque é onde eu errei e D04 acertou. Minha primeira contagem ingênua
deu 161 `FROM` e 50 `SELECT`, com 22 queries cujo primeiro token é a string literal `sql` — um
marcador de fence espúrio dentro da string TOML. Ao pular essa linha de marcador, o resultado é
**exatamente 172/61/13**. **D04 tratou corretamente um artefato do corpus que minha verificação
automática não tratou.**

**Conclusão para a consolidação.** O defeito de D04 é de **declaração de método**, não de exatidão.
A recomendação do Telemetry Reviewer — *"record the grade with the number"* — está certa e deve ser
seguida. O que **não** se deve inferir é que os números de D04 sejam menos confiáveis que os de D06:
nos dois casos em que o método foi text-matching sobre query strings (31 padrões; a classificação por
primeiro comando), o resultado é **exatamente reproduzível**, e num deles é mais correto que o censo
automático concorrente. Marcar D04 como `INDICATIVE` e D06 como `EXACT` descreve a *epistemologia
declarada*, não a *acurácia observada*.

### Direção 2 — inferência que na verdade é bem evidenciada, ou abstenção exemplar

Encontrei **mais** disciplina do que o esperado nesta direção, e registro porque o mandato pede os
dois lados:

- **C06 `:289`** marca o mapeamento ATT&CK dos perfis como **`UNVERIFIED`** e escreve explicitamente
  *"não li o conteúdo dos YAMLs; **não verifiquei** se há campo de técnica ATT&CK. Falta: leitura de
  `profiles/*.yaml` e de `internal/dfir/profile.go`"*. Declara o que faltou e o que fecharia a
  lacuna. É o padrão que o resto do corpus deveria imitar — e é o mesmo relatório do finding H-1,
  o que mostra que rigor e erro de contagem coexistem.
- **A06 `:134`** classifica `injection-hardened: true` como `[FATO] grep` para a *presença* do campo
  e `[INFERÊNCIA]` para o *significado* (*"booleano não verificável: o CI procura frases imperativas,
  não comprova hardening"*). Separar presença de semântica no mesmo item é exatamente a distinção
  certa; confirmei que o CI de fato só faz grep (M-2).
- **E06 `:8`** declara de saída que não há código para citar e que *"a evidência primária aqui é o
  próprio texto"* — a classe de evidência correta para um artigo, declarada antes de qualquer
  afirmação.
- **E02** rotula a consequência da divergência de abstract como `[INFERÊNCIA]` e o fato da divergência
  como `[FATO]` — na linha exata onde a tentação de fundir os dois seria maior.
- **C01** é 63% `[DOC]` (132 de 208 tags), o que é a distribuição correta para documentação e não para
  código. Nenhum relatório de repositório tem perfil parecido; nenhum relatório de documentação
  deveria ter o perfil dos de repositório.

---

## 6. Achados de aritmética e consistência interna

### A verificação pedida nominalmente: a coluna "Overall" de E06 — **CONFIRMADA**

E06 `:301` afirma que `Overall` não é a média das outras colunas, com três verificações numéricas.
Baixei `https://arxiv.org/html/2610.09007v1` (141.611 bytes — **o tamanho exato que E06 declara**) e
extraí as 5 tabelas programaticamente.

- **A transcrição da Table IV por E06 é byte-exata nas 8 linhas e 8 colunas.** Conferi todos os
  56 valores.
- **A aritmética de E06 confere:** Sigma-Hunter-Mistral média das 6 dimensões =
  (9,29+7,73+8,04+7,59+7,95+9,95)/6 = **8,425** vs `Overall` **8,17**; `gpt-oss:20b` = **8,183**
  (E06 diz 8,18) vs **7,88**; `qwen3:4b` = **2,70** vs **3,83**. Logo `Overall` é a 5ª dimensão do
  juiz, não um agregado — a releitura de E06 do número headline está correta.
- **A inconsistência interna que E06 atribui ao artigo também confere, verbatim.** §VI do artigo diz:
  *"Semantic scores are averaged over successfully judged outputs; **Table IV reports the
  corresponding valid-judgment count**."* A Table IV tem **exatamente 8 colunas** (Model, Syntax,
  Field, Detection, Completeness, Selectivity, Logsource Match, Overall) e **nenhuma coluna de
  contagem**. E §IV-A de fato diz que *"the number of valid judgments var[ies] by evaluated model"*.
  O achado de viés de sobrevivência não quantificado de E06 está integralmente apoiado.
- Confirmei também, no texto do artigo: **3.635** regras-fonte e **7.663** exemplos QAR (Table I);
  **188** exemplos de geração mantidos (*"The quantitative benchmark contains 188 held-out
  rule-generation examples"*); e as duas citações longas de E06 sobre o juiz `gpt-oss:20b` e sobre
  `Rule selectivity` — **verbatim, palavra por palavra**.

### E02 · O total de 4.174 linhas fecha exatamente, e cada parcela confere

E02 `:137-156` enumera 24 arquivos com contagem de linhas e fecha em *"Total de código/config:
4 174 linhas"*. Verifiquei **as 24 contagens** contra o repositório, uma por uma:

- Python (`benchmark/`): harness **850**, llm_router **592**, make_plots **488**, runner **418**,
  scorer **198**, gym **228**, db **173**, run **63**, dataset_prep **41**, `__init__` **3**;
  `tests/test_pipeline.py` **105** — **11/11 exatas**.
- Config/doc: `log_schema.json` **522**, `cost.json` **73**, `llm_pricing.json` **35**,
  `tactics.json` **20**, `runner_config.json` **15**, `models.txt` **17**, `README.md` **113**,
  `datasets/README.md` **50**, `pyproject.toml` **53**, `Dockerfile` **36**, `Makefile` **27**,
  `docker-compose.yml` **20**, `.env.example` **24**, `NOTICE` **10** — **14/14 exatas**.
- **Soma: 3.159 + 1.015 = 4.174.** Fecha ao dígito.

Duas imprecisões de cabeçalho, ambas triviais e contraditas pelo próprio corpo: (i) o cabeçalho
atribui as "4 174 linhas" aos *"10 módulos Python"*, que somam **3.054** — o 4.174 é código+config,
como o corpo diz corretamente; (ii) "27 arquivos" rotula uma lista que enumera **28** itens
(24 com linhas + LICENSE/.gitignore/.dockerignore), e o repo tem 29 blobs contando `sample.zip`.
`datasets/sample.zip` **11,4 MB** confere exatamente (11.403.483 bytes na árvore).

### E02 · A divergência metadados-arXiv × PDF — **CONFIRMADA nas duas direções**

Este é o achado mais consequente de E02 e o verifiquei dos dois lados de forma independente.

| Afirmação | Metadados arXiv (API oficial) | PDF v3 (baixado, `pdftotext`) |
|---|---|---|
| Sub-técnicas | **86** ✓ | **93** ✓ |
| Táticas | **12** ✓ | **13** ✓ |
| Recall do líder | *"3.8% of malicious events"* ✓ | **ausente do abstract** ✓ |
| Barra de ≥50% | *"clears this bar on 5 of 13"* ✓ | *"fails this threshold on **6 out of 13** tactics"* ✓ |
| Páginas | — | **16** ✓ (`pdfinfo`) |

Todas as oito células conferem. Confirmei também o backlink da página 1 do PDF
(*"GitHub: github.com/simbianai/cyber_defense_benchmark"*) e a correspondência bidirecional de
autoria (Chona, Kozlov, Kumar / Simbian AI). **E02 não só acertou: encontrou uma inconsistência real
do upstream e a rotulou corretamente** — `[FATO]` para a divergência, `[INFERÊNCIA]` para a causa.

### E02 · Afirmações de código verificadas

`_atomic_write_json` (`runner.py:166`) ✓; `_atomic_write_image` com temp `.partial.png`
(`make_plots.py:90-94`) ✓; `--yes-unknown-cost` e a recusa com mensagem de erro
(`runner.py:292,359`) ✓; `cost.json` *"not a billing oracle"* **verbatim** ✓; `gym.Env` +
`spaces.Text` + tupla de 5 elementos `(obs, reward, terminated, truncated, info)`
(`gym.py:45,75-76,127`) ✓; `info["schema_help"]` (`gym.py:173`) ✓; `submitted_timestamps` e
`per_turn[].new_timestamps` exigidos pelo scorer — **ambos reais** (`scorer.py:103`;
`harness.py:737-750`) ✓; e os diretórios `research/`/`tools/` prometidos pelo paper e **ausentes**
da árvore ✓. Uma simplificação: E02 descreve o contrato como `def run(env, model) -> dict`, quando a
assinatura real (`harness.py:819`) tem 9 parâmetros keyword — mas E02 já diz na mesma frase que
*"o acoplamento real é maior do que a assinatura sugere"*.

### C04 · A cronologia de depreciação — precisão incomum

Todas verificadas contra a API e o conteúdo do repo: crate **`elasticsearch-core-mcp-server`**
v**0.4.6**, **edition 2024** (`Cargo.toml`) ✓; bloco `> [!CAUTION]` do `README.md` com o texto de
depreciação citado **verbatim** ✓; **issue #219** *"NOTICE: This project has been deprecated"*,
aberta em **2025-10-24**, ainda `open` ✓; **PR #146** *"Move new implementation to the main branch"*,
**#148** *"Update docs to reflect the new Rust-based version"*, **#212** *"Add note about Agent
Builder MCP server to README"* (merge **2025-10-22** ✓), **#218** *"Console log deprecation warning"*
(merge **2025-10-24** ✓), **#220** *"bump version to 0.4.6"* — **cinco títulos de PR exatos**;
release **v0.4.6 em 2025-10-24** ✓; e o aviso em runtime em
`src/bin/elasticsearch-core-mcp-server.rs:**57**` ✓. Única deriva em L-3.

---

## 7. Resultados da verificação de risco de existência

As seis pré-registradas, mais uma que apareceu na amostragem. **Nenhuma referência é inexistente;
nenhum pesquisador substituiu em silêncio.**

| Ref | Alvo | Resultado | Evidência |
|---|---|---|---|
| **A02** | `.github/skills` no OTRF | **EXISTE** — e na branch **default** | `OTRF/ThreatHunter-Playbook`, `default_branch=main`, commit `d310f388…` (= HEAD). 5 diretórios de skill, **16** blobs (5 `SKILL.md` + 9 references + 2 examples). Ver M-1 para a contagem. **Negativa universal de A02 confirmada**: `.github/skills` → **404 em todos os 10** repos irmãos OTRF testados (Blacksmith, Security-Datasets, OSSEM, OSSEM-DD, OSSEM-DM, OSSEM-CDM, GenAI-Security-Adventures, ATTACK-Python-Client, Microsoft-Sentinel2Go, MEAN) |
| **B01** | `pravo-collab/agentic-threat-hunting` | **EXISTE, público** — não 404, não privado | MIT, Python, **0 stars**, 72 blobs (27 `.py`, 16 `.md`, 10 `.pcapng`), último push **2025-10-12**, não arquivado. O dimensionamento de B01 (repo pessoal, demo Streamlit) é adequado ao tamanho real |
| **B05/D07** | `Justice-Hammer/threat-hunting-detections` | **EXISTE** — pequeno, como previsto | Apache-2.0, **1 star**, **62 blobs** (23 `.md`, 14 `.yml`, 12 `.json`, 5 `.py`, 1 `.yar`), push **2026-10-01**. Estrutura `10-hunts/`, `20-detections/`, `30-research/`, `sigma/`, `attack/`, `tests/`, `.github/` confere com o descrito. O briefing mandava "dimensionar as conclusões ao tamanho real" — 62 blobs e 1 star é o tamanho; ver I-4 sobre a distribuição de tags destes dois |
| **D08** | `yuval14/Cybersecurity-Detection-Engineering` | **EXISTE** | GPL-3.0, **1 star**, **68 blobs** (**46 `.yml`** — confere com as "46 regras" de D08 —, 19 `.md`, 2 `.txt`), push **2026-08-07**. As ausências que D08 afirma conferem: não há `.github/`, CI, testes, `requirements.txt`, `pyproject.toml`, `setup.cfg`, `.pre-commit-config.yaml`, `CONTRIBUTING.md`, `CODEOWNERS` na árvore |
| **E02** | **arXiv 2604.19533** | **RESOLVE · TEMA CORRESPONDE** | API oficial, `totalResults=1`. `arxiv.org/abs/2604.19533v3`, *"Cyber Defense Benchmark: Agentic Threat Hunting Evaluation for LLMs in SecOps"*, Chona/Kozlov/Kumar, published **2026-04-21**, updated **2026-04-23**, `cs.CR` (primária) + `cs.AI`, comment *"Updated leaderboard with newer models"*. **Corresponde exatamente** ao benchmark `simbianai/cyber_defense_benchmark` (11 stars, MIT, 29 blobs), com backlink no PDF e BibTeX no README. **Nenhuma fabricação de ID.** O abstract dos metadados cita *"106 real attack procedures from the OTRF Security-Datasets corpus"* — o que cruza, de forma independente de autor, com o E01 do mesmo agente |
| **E06** | **arXiv 2610.09007** | **RESOLVE · TEMA CORRESPONDE** | API oficial, `totalResults=1`. `arxiv.org/abs/2610.09007v1`, *"Sigma-Hunter: A Domain-Specific Language Model for Threat Hunting and Detection Engineering"*, **Kemal Davaslioglu, Sastry Kompella**, published **2026-10-06T19:02:42Z**, `cs.AI` (primária) + `cs.CR`, **v1 única**, **sem campo `arxiv:comment`** — E06 afirma *"sem journal-ref, sem campo Comments"* e está **certo**. HTML v1 = **141.611 bytes**, o número exato que E06 declara. Nenhuma busca substituta foi necessária, como E06 diz |
| *(extra)* | `mitre/caldera` | **TRANSFERIDO** → `apache/caldera` | 301 na API; resolve para `apache/caldera`, Apache-2.0, 7.422 stars, push 2026-10-12. E05 reporta a mudança no cabeçalho — correto (I-2) |

---

## 8. Achados de fabricação

### Declaração limpa, com o método que a sustenta

**Zero instâncias de fabricação em 28 relatórios sondados.**

Metodologia, para que a declaração seja auditável e não apenas afirmada:

1. Extraí programaticamente todo token entre backticks com extensão de arquivo reconhecível
   (`.py .go .java .yaml .yml .json .toml .md .proto .tf .rb .js .ts .kts .sh .rs .cfg .in
   .template .sass .html`), removendo sufixos `:NN` de linha — **~900 candidatos** em 19 relatórios.
2. Resolvi cada um contra a árvore Git completa (`recursive=1`, `truncated: false` verificado em
   todas) de **20 repositórios**: OTRF/ThreatHunter-Playbook, UnitOneAI/SecuritySkills,
   pravo-collab/agentic-threat-hunting, bbrookhart/secure-agentic-soc,
   elastic/example-mcp-app-security, elastic/mcp-server-elasticsearch, Justice-Hammer/…,
   yuval14/…, CrowdStrike/falcon-mcp, wagonbomb/megaraptor-mcp, hdyrawan/agentic-velociraptor-mcp,
   socfortress/velociraptor-mcp-server, kousen/OsqueryMcpServer, SigmaHQ/sigma, SigmaHQ/pySigma,
   SigmaHQ/sigma-cli, SigmaHQ/pySigma-validators-sigmaHQ, elastic/detection-rules,
   Azure/Azure-Sentinel (subárvore `Hunting Queries/`), OTRF/Security-Datasets, splunk/attack_range,
   splunk/security_content, apache/caldera, mitre/stockpile, redcanaryco/atomic-red-team,
   simbianai/cyber_defense_benchmark.
3. Investigei **manualmente cada não-resolvido**. Todos caíram em cinco categorias benignas:
   glob (`internal/audit/*.go`, `sigma/validators/core/*.py`); expansão de chaves
   (`internal/velociraptor/{apiconfig,artifacts,client,…}.go`); referência cruzada corretamente
   atribuída a outro repo ou a outro relatório (`pySigma/sigma/collection.py`,
   `splunk/attack_data@master:bin/replay.py`, `C06.md`); elisão tipográfica (`6d90e6fa-….yml`);
   e **ausência corretamente afirmada** (`scripts/build-standalone.js` em B04;
   `pyproject.toml`/`CONTRIBUTING.md` em D08; `docs/` em C07).

Além de caminhos, verifiquei nominalmente e **não fabriquei nenhum**: nomes de função
(`_atomic_write_json`, `_atomic_write_image`, `load_all_toml`, `human_approval_node`,
`_parse_approval_response`, `ValidateProfile`, `route_initial_input` e os 7 irmãos,
`DoubleWildcardValidator`); campos (`submitted_timestamps`, `per_turn[].new_timestamps`,
`injection-hardened`, `schema_help`, `requiredDataConnectors`, `entityMappings`, `queryPeriod`);
versões (crate 0.4.6, edition 2024, spec Sigma v2.1.0, `detection_rules` 3.0.11, LGPL-2.1);
datas (as 7 da cronologia de C04; 2026-10-06 de E06; 2026-04-21/23 de E02; 2025-10-24 da issue #219;
push de 7 repos); **e strings citadas como verbatim** — as de E05 (ability de caldera, byte-idêntica),
E06 (três citações longas do artigo, palavra por palavra), C04 (bloco `[!CAUTION]` do README e
comentário do mantenedor em #219), C05 via C07 (*"Current mitigation: None"*), E02 (`notes` de
`cost.json`), D04 (*"`SQL` may be used in TOML hunting files, but refers to OSQuery"*).

**Os dois candidatos mais fortes que a sondagem produziu eram ambos falsos positivos meus**, e vale
registrar porque é o que dá confiança à declaração: o "UUID" terminando em `z` de E05 (I-1) é real
upstream; os 14 módulos de validador que D02 cita e que não existem em pySigma (L-2) existem no repo
irmão `pySigma-validators-sigmaHQ`, corretamente nomeado por D02 na mesma frase.

---

## 9. Confiança por relatório

Classificação **estritamente de qualidade de evidência** — não de mérito do projeto, não de acerto da
conclusão. "Profunda" = afirmações resolvidas contra a fonte; "caminhos" = integridade de citação
verificada por sondagem automática + checagem de existência/metadados do repo.

| Rel. | Onda | Verificação | Confiança | Razão |
|---|---|---|---|---|
| **E02** | 2ª | profunda (38 afirmações) | **MUITO ALTA** · *incompleto* | 24/24 contagens de linha exatas, somando 4.174 ao dígito; divergência metadados×PDF confirmada nas 8 células; 12 afirmações de código conferidas. Status: §13–18 ausentes (M-8). **O relatório mais exatamente citado do corpus** |
| **E06** | 1ª | profunda (14) | **MUITO ALTA** | Table IV byte-exata (56 valores); aritmética da coluna `Overall` correta; 3 citações longas verbatim; tamanho do HTML exato; classe de evidência declarada de saída. Autor independente (único com B01) |
| **D04** | 2ª* | profunda (22, por reparse) | **MUITO ALTA** | **Todos** os 22 números reproduzidos exatamente, incluindo os 31 padrões de índice e um caso (172/61/13) em que D04 está certo e minha contagem automática errada. 6/6 citações de linha exatas. Ressalva: método de contagem não declarado (ver §5) — epistêmico, não factual |
| **C04** | 2ª | profunda (18) | **MUITO ALTA** | 5 títulos de PR, issue #219, crate/versão/edition, bloco README verbatim, `rs:57` exato. Única deriva: L-3 |
| **B03** | 2ª | profunda (8) | **MUITO ALTA** | 4/4 citações de linha exatas em `graph.py`, `supervisor.py`, `embeddings.py` — incluindo `max_tool_calls=40` literal. O maior relatório do corpus (2.605 ln) escrito após retomada, e as citações sustentam |
| **E01** | 2ª | profunda (6, por reparse) | **ALTA** | 828 entradas, 104+9=113, 206 zips, 13 chaves a 100% — todos exatos; 113 YAMLs reparseados. Erro: 15 chaves, não 14 (M-6) |
| **D01** | 1ª | profunda (10, por reparse) | **ALTA** | 7/7 contagens de diretório exatas; grand total **4.052** exato. Erros: resumo 3.790 vs enumeração 3.793 (M-7); deriva de 1 linha |
| **D06** | 2ª | profunda (8, por reparse) | **ALTA** | 1.459 blobs / 1.452 YAML / readme 5 ln exatos; melhor declaração de método do corpus. Erro: censo é do glob, 5 arquivos de conteúdo fora, e a enumeração não soma (M-4) |
| **A06** | 2ª | profunda (10) | **ALTA** | 45 `SKILL.md`, 142 linhas do workflow, 13 padrões tier-2, 11 filtros, 8 workflows, **0 runs** de `release-integrity.yml` — todos exatos; separa presença de semântica corretamente. Erro: 13 vs 14 (M-2), já propagado |
| **A02** | 1ª | profunda (14) | **ALTA** | 16/16 tamanhos em bytes exatos, 5/5 contagens de linha (396 total), frontmatter, 10/10 irmãos 404. Erros: resumo 13 vs 16 (M-1); contagens de prosa por método não declarado (L-1) |
| **C01** | 1ª | profunda (16) | **ALTA** *(como `[DOC]`)* | Fidelidade documental excelente: todos os nomes de parâmetro e metadados (`ms.date`, `word_count` 3056) exatos. Erro: o "~43" não vem da página citada (M-3). Julgado pela classe correta: representa fielmente o documento, exceto no total |
| **D02** | 1ª | caminhos + 6 alvos | **ALTA** | 20/20 módulos do repo irmão existem; licença/push/arquivado exatos; diretório de testes e 51 corretos. Erro: padrão de nome ligeiramente mais estreito (L-2) |
| **B04** | 1ª | caminhos + 3 alvos | **ALTA** | 87/90 candidatos resolvidos; os 3 restantes são 1 glob e 2 ausências corretamente afirmadas, uma delas um script de build quebrado confirmado em `package.json` (I-3) |
| **E05** | 2ª | profunda (7) | **ALTA** | Citação verbatim byte-idêntica de duas abilities, inclusive um identificador malformado upstream preservado (I-1); transferência de repo corretamente reportada (I-2) |
| **C07** | 2ª | profunda (8) | **MÉDIA-ALTA** | Atribuição cross-repo correta e verificada (`catalog/artifacts.yaml`, 4 docs de C06 com tamanhos 26 KB/9 KB exatos, `CONCERNS.md:80-84` verbatim de C05). Herda o erro de 45 perfis de C06 na tabela de 3 vias (H-1) |
| **B01** | 1ª | profunda (8) | **MÉDIA-ALTA** | `add_edge`=0, `add_node`=8, DAG/0 ciclos, ausência de "planning agent" — todos confirmados; veredito arquitetural íntegro. Erro: 7 vs 8 arestas/roteadores, repetido (M-5); deriva de 1 linha |
| **C06** | 2ª | profunda (9) | **MÉDIA** | Abstenção exemplar em §289 (`UNVERIFIED` declarado). Mas a contagem central de conteúdo curado está errada e **repetida 7+ vezes**, contradita pela doc do próprio projeto (H-1) |
| **D08** | 2ª | caminhos + existência | **MÉDIA** | Repo e as 46 `.yml` conferem; o conjunto de ausências afirmadas confere contra a árvore. Não verifiquei conteúdo de regra |
| **C02** | 1ª | caminhos (142 cand.) | **MÉDIA** | 136/142 resolvidos; 6 restantes todos globs. Perfil de tags atípico (219 `[FATO]`, **0 `[DOC]`**, 1 citação de linha) não verificado em profundidade |
| **D05, D03, E03, E04, C05, C08** | mistas | caminhos + existência | **MÉDIA** | Integridade de citação de caminho verificada, repos e árvores confirmados; afirmações substantivas não resolvidas uma a uma |
| **B05, D07** | 1ª | existência + dimensionamento | **MÉDIA-BAIXA** *(não por erro encontrado)* | Repo confere (62 blobs, 1 star). Rebaixados por **falta de verificação minha** somada à anomalia de distribuição de tags (I-4): 4 e 7 `[INFERÊNCIA]` em 105 e 78 tags, mesmo autor. Não encontrei erro; também não posso afirmar ausência de erro |
| **A01, A03, A04, A05, B02** | 1ª | **não amostrados** | **NÃO AVALIADA** | Fora da amostra. Ausência de finding aqui **não é** evidência de correção |

\* D04 é formalmente primeira onda (salvo antes da interrupção), mas seu autor (agente 11) foi
interrompido validando números de linha e D06 é segunda onda; tratei o par como alvo prioritário.

---

## 10. Afirmações que não pude verificar, e o que faltou

Declaro o acesso ausente em cada caso, em vez de supor.

1. **Tudo que exige execução.** Política de execução dos MCP de Velociraptor (C05–C07), do osquery
   MCP (C08), comportamento real do harness (B01–B03), e se o benchmark E02 roda de fato.
   **Faltou:** servidor Velociraptor, host com osquery, chaves de API de LLM, e a decisão de política
   — correta — de não executar nada. Permanece `UNVERIFIED` como o registro de cobertura já previa.
2. **Conteúdo dos 206 `.zip` de E01 e do `sample.json` de 356 MB de E02.** Verifiquei a existência,
   a contagem (206) e o tamanho do `sample.zip` (11.403.483 bytes, exato). Mas a afirmação central de
   E01 — *"`tags: ["mordorDataset"]` em **2067/2067** registros, nenhum rótulo por evento"* — exigiria
   baixar e parsear os datasets. **Faltou:** ~0,5 GB de download e desempacotamento. Esta é a
   afirmação **mais consequente** do corpus que deixei sem verificação independente: toda a
   conclusão de "não dá para medir precision/recall por evento" repousa nela. Recomendo que a
   consolidação a marque como **fonte única, não re-verificada** — sobretudo porque E01 e E02 têm
   **o mesmo autor** (agente 13), de modo que o uso que E02 faz do corpus da OTRF **não** corrobora
   E01 independentemente.
3. **Conteúdo das 1.452 queries KQL de D06 e das 2.186 detecções de D05.** Verifiquei o censo de
   arquivos e de chaves de D06 por reparse; não re-executei as estatísticas sobre o *texto* das
   queries (`summarize` 56,4%, `join` 25,0%, `ago()` 68,7%), que D06 corretamente marca como
   indicativas. **Faltou:** tempo, não acesso — eram ~1.450 downloads adicionais.
4. **As 550 basenames duplicadas de D06 entre `Hunting Queries/` e `Solutions/*/Hunting Queries/`.**
   D06 declara explicitamente que não baixou os arquivos de destino, e o Telemetry Reviewer já
   gradua isso como "EXACT quanto a nomes, UNVERIFIED quanto a conteúdo". Concordo e não acrescento.
5. **Afirmações de C01 sobre comportamento de produto** (consumo de SCU, limites de linha do data
   lake, clientes suportados). São `[DOC]` e os verifiquei **como `[DOC]`** — isto é, confirmei que a
   documentação diz aquilo. Se o produto se comporta assim é inverificável sem tenant Sentinel.
   **Faltou:** ambiente Microsoft Sentinel/Defender.
6. **Os 5 relatórios não amostrados** (A01, A03, A04, A05, B02). **Faltou:** orçamento de amostra.
   Priorizei a segunda onda a 100% conforme instruído; A01 em particular é de prioridade máxima e
   merece uma passagem de evidência que eu não dei.
7. **Volatilidade de corpus ativo.** `SigmaHQ/sigma`, `elastic/detection-rules`,
   `Azure/Azure-Sentinel`, `splunk/security_content` e `splunk/attack_range` receberam push em
   **2026-10-13**, o mesmo dia da pesquisa, e eu medi horas depois. Para D01, D04 e D06 os números
   bateram exatamente, o que indica que a deriva foi nula no intervalo — mas qualquer re-medição
   futura divergirá, e isso não será erro dos relatórios. **Recomendo que o catálogo registre o
   commit/data de medição junto de cada censo**, sem o que nenhum desses números é reproduzível.

---

## 11. O que o catálogo consolidado deve gravar sobre confiabilidade

Dirigido a `01-capability-catalog.md`. Não faço recomendação sobre o projeto-base.

1. **O corpus é factualmente sólido. Grave isso.** Zero fabricações em ~900 caminhos e ~160
   afirmações resolvidas, em 28 de 33 relatórios. Caminhos de arquivo, nomes de função, campos,
   versões, datas e citações verbatim são confiáveis. Quando um relatório diz que leu um arquivo,
   ele leu. Isso não era garantido e é o achado mais importante aqui.

2. **Separe "total declarado" de "enumeração" ao citar qualquer contagem.** O único padrão de defeito
   recorrente é o resumo discordar da própria enumeração — 7 ocorrências, 6 autores, sempre com a
   enumeração correta. Operacionalmente: **ao transportar um número para o catálogo, prefira a
   enumeração do §5/§8 do relatório ao número do §1.** E corrija estes seis na origem:
   `.github/skills` = **16** arquivos (não 13); patterns de injeção de A06 = **14** (não 13);
   perfis DFIR de C06 = **46** (não 45); arestas condicionais de B01 = **8** (não 7); chaves de
   metadados da OTRF = **15** (não 14); regras Sigma ativas = **3.793** (não 3.790); ferramentas do
   Sentinel MCP = **44** enumeradas (não ~43).

3. **Propague as duas correções que já entraram em revisões de Fase 3.** "A grep for 13 phrases"
   aparece em `harness-architecture-review.md:163` e `security-review.md:501`/`:1722`: são **14**.
   E "45 perfis DFIR" entrou na tabela comparativa de 3 vias de C07: são **46**.

4. **Grave o grau epistêmico junto do número — e não confunda grau com acurácia.** Adote a distinção
   do Telemetry Reviewer (`EXACT` por parse vs `INDICATIVE` por regex/olho), mas registre também
   que, onde pude testar, um número `INDICATIVE` de D04 reproduziu-se **exatamente** — e num caso
   foi mais correto que meu próprio parse automático. Um `INDICATIVE` quer dizer "o método não foi
   declarado", não "o número é duvidoso". Rebaixar os números de D04 por isso seria um erro novo.

5. **Nenhum censo é reproduzível sem commit e data.** Cinco dos corpora medidos são ativos e tiveram
   push no dia da medição. Grave `<número> @ <repo>@<commit|data>` ou o catálogo envelhece em
   divergência silenciosa.

6. **Marque como fonte única não re-verificada, com destaque, a ausência de rótulo por evento em
   E01.** É a afirmação de maior consequência que não pude verificar (§10.2), e E01/E02 compartilham
   autor — o uso do corpus OTRF por E02 não a corrobora. Qualquer desenho de eval que dependa de
   "estes datasets não permitem precision/recall por evento" deveria fechar essa verificação
   primeiro; custa ~0,5 GB de download.

7. **Registre o perfil de tags como metadado de confiança, não só a conclusão.** C01 com 63% `[DOC]`
   é saudável para documentação; C02 com 219 `[FATO]` e **zero** `[DOC]`, e D07/B05 com 3,8% e 9,0%
   de inferência (mesmo autor), são distribuições que merecem um olhar de segunda passada que eu não
   dei. Um relatório que nunca infere sobre um repo de 62 blobs está ou excepcionalmente disciplinado
   ou subdeclarando juízo.

8. **Credite explicitamente as abstenções, para que continuem a aparecer.** C06 `:289`
   (`UNVERIFIED` + "não li os YAMLs" + o que fecharia a lacuna), E06 `:8` (classe de evidência
   declarada antes de qualquer afirmação), A06 `:134` (presença separada de semântica), E05 (um
   identificador upstream malformado preservado em vez de "corrigido"), B04 `:498` (um script de
   build inexistente nomeado como inexistente). Um catálogo que só registra defeitos ensina a
   esconder lacunas.

9. **Grave o status de E02 ao lado da sua qualidade.** Incompleto (§13–18 ausentes, com referência
   interna a uma §13 que não existe) **e** o relatório mais exatamente citado do corpus. As duas
   coisas são verdade e a segunda não cancela a primeira: as §§13–18 que faltam são justamente
   Weaknesses, Padrões Reutilizáveis e Final Assessment — o entregável de maior valor segundo o
   briefing. O que existe é confiável; o que falta, falta.

10. **Lição de desenho confirmada pela evidência.** O registro de cobertura já observa que relatórios
    irmãos não são evidência independente. A evidência agora mostra o mecanismo em ação: o erro de
    "45 perfis" atravessou de C06 para C07 (mesmo autor) sem resistência, e o de "13 frases"
    atravessou de A06 para duas revisões de Fase 3. **Erros de contagem propagam-se exatamente pelos
    canais onde o desenho já se sabia correlacionado.** A travessia de fronteira de autor
    (D07↔D01/D02) e a Fase 3 continuam a ser as únicas fontes de independência — e, neste review,
    foram elas que pegaram tudo o que foi pego.

---

*Revisor: Evidence Reviewer · Fase 3 · 2026-10-13. Nenhum arquivo além deste foi modificado.
Nenhum projeto externo foi executado. Nenhum segredo, token ou credencial consta deste relatório.*
