# Architecture Review — Fase 3

> Revisor: **Architecture Reviewer** (independente dos pesquisadores da Fase 2).
> Alçada: CAP-01..27 (orquestração/harness, ferramentas/MCP, dados/grafo); relatórios
> B01 (peso maior), B04, B05, B06, C06.
> Método: leitura dos 3 docs-base + verificação de pontos específicos em B01/C06 e no
> código do baseline (`CTI-pipeline/`). Inspeção estática apenas; nada modificado fora deste arquivo.
> Marcação: **[FATO]** (código/arquivo), **[DOC]** (alegação não verificada), **[INFER]** (minha leitura).
>
> **Tese central do review:** a vantagem competitiva do baseline é *auditabilidade + determinismo +
> "o LLM só acrescenta" + mínimo de framework* (`00-current-architecture.md §6`). A maioria das CAPs
> de maior pegada (grafo de execução, Neo4j, multiagente, RAG híbrido) troca essa vantagem por
> capacidade que os 6 PIRs ainda não exercem. Onde interrogo o catálogo, é quase sempre para
> **conter** adoção, não para pedir mais.

---

## Sumário de findings

| ID | Finding | Classe |
|---|---|---|
| F1 | Ligar `_stix_rel` é barato e local; adotar Neo4j é overkill e entrega *menos* que o relacional | **High** |
| F2 | Duas camadas isoladas = separação saudável, não dívida; o único seam de valor é leitura read-only do `cti.*` pelo agente | **High** |
| F3 | CAP-01 (StateGraph) NÃO deve substituir o pipeline linear de coleta; o catálogo conflaciona coleta batch com investigação sob demanda | **High** |
| F4 | Multiagente não se justifica no baseline por qualidade (B06: ganho é do modelo, zero ablação); subagente só por *isolamento* | **High** |
| F5 | Complexidade desnecessária nas CAPs propostas (RAG híbrido, bridge MCP, checkpointer durável, ontologia epistemológica cheia) | **Medium** |
| F6 | `except Exception` largo soma falha de programação e falha operacional no mesmo contador (lição B05/CV-13) | **Medium** |
| F7 | A fronteira determinístico/probabilístico (B04/CV-14) já é praticada; falta formalizá-la e aplicá-la ao campo `acao` | **Medium** |
| F8 | Não importar o fail-open em cadeia do B01 ao copiar seus padrões | **Informational** |

---

## F1 — "Grafo sem arestas": ligar o que já chega; **rejeitar Neo4j** — **High**

**Afirmação revisada.** CAP-22 ("entity resolution / MERGE idempotente") e a dívida nº 6 do baseline:
`_stix_rel` é coletado e descartado; CAP-20/CAP-22 sugerem que isso se resolve com o padrão de grafo
(B01 usa Neo4j + MERGE).

**Veredito.** Ligar as arestas é um conserto **limitado, local e de baixo risco**; adotar Neo4j é
**overkill e, pior, regressivo** — o grafo nativo do B01 entrega menos que o JOIN relacional que o
baseline já tem. A solução relacional (`entity_techniques`, `relationships`, pg_trgm) **é suficiente**
para os 6 PIRs.

**Evidência.**
- As arestas chegam: `src/collect/sources.py:659-661` emite `{"_stix_rel": {src, dst, tipo:"uses"}}`
  para cada relação `uses` do bundle ATT&CK. [FATO]
- Morrem na ingestão: `src/ingester/ingester.py:216-252` despacha `_vuln`/`_brand`/`_ransom`/`_report`/
  `_attack_technique`/`_entity`/`_desscoring` e **não tem ramo para `_stix_rel`**. [FATO]
- `SQL_ENTITY` (`ingester.py:145`) insere `(stix_type, nome, aliases, descricao, refs)` e **descarta o
  `_stix_id`** que `sources.py:657` carrega. `cti.entities` nem tem coluna `stix_id` — a chave estável
  gravada é `refs.mitre` (external_id, ex. G0096), não o STIX id (`intrusion-set--…`). [FATO]
- **Precisão que o catálogo não registra:** a aresta `uses` é `intrusion-set → attack-pattern`. Seu
  destino é uma técnica, não uma entidade — logo ela resolve para **`cti.entity_techniques`**
  (`schema.sql:162`, FK `id_entity`→entities + `tech_id`→attack_techniques), **não** para
  `cti.relationships` (`schema.sql:132`, que exige os dois lados em `entities`). É exatamente a aresta
  do **PIR-6** ("que TTPs os atores do meu setor passaram a usar"). [FATO/INFER]
- O grafo do B01 como contraexemplo: travessia de **1 salto só sobre `USES`**, `schema.cypher` com
  constraints/índices que **nada executa**, `MERGE` por id **não indexado**, ~20k `session.run` sem
  batch, e **injeção Cypher** por f-string de `label`/`rtype` vindos do bundle (B01 §5.8; weaknesses
  #10, #15; risco §14). O próprio relatório conclui que o KG do B01 é "pouco promissor" e que um grafo
  STIX-lite relacional com 7 regras SQL é **mais capaz** (B01 §13, último parágrafo). [FATO, B01]

**Por que relacional basta.** Todos os PIRs são consultas de 1–2 saltos (ator→técnica, ator→setor via
`setores_alvo`, cve→tech). `entity_techniques` resolve PIR-6 por JOIN; pg_trgm (`schema.sql:12,130`) já
cobre match difuso de nome de ator e typosquat. Neo4j só se paga em multi-hop / shortestPath / algoritmo
de grafo — que nenhum PIR usa. Adotá-lo adiciona um segundo store para operar, uma linguagem de query
nova, uma superfície de injeção (Cypher) e peso de licença/manutenção (CV-12), para comprar capacidade
não exercida. [INFER]

**Ação Fase 4.** Conserto mínimo e **sem mudança de schema**, resolvendo a aresta **na coleta** (onde
todos os STIX ids estão em escopo num único bundle): em `mitre_attack_sync`, construir o mapa
`stix_id → (nome do ator | external_id da técnica)` e emitir `_entity_technique` já resolvido
(nome do ator + `tech_id`), que o ingester grava em `cti.entity_techniques` reusando `UNIQUE(stix_type,
nome)` e `attack_techniques.tech_id (PK)`. Alternativa (se um dia precisar de arestas cross-bundle ou de
terceiros): adicionar `stix_id` + índice em `entities`, persistir `_entity._stix_id`, e resolver
`_stix_rel` em segunda passada na ingestão. **Adotar o *padrão* MERGE-por-alias do B01 (P18/P19),
não o Neo4j.** Marcar Neo4j como REJECT com reavaliação condicionada a um PIR multi-hop futuro.

---

## F2 — Duas camadas isoladas: separação **saudável**; único seam = leitura read-only do banco — **High**

**Afirmação revisada.** `00-current-architecture.md §1` e dívida nº 4: "duas camadas que não se
conhecem" apresentada como "a característica arquitetural mais importante" e listada entre as dívidas.

**Veredito.** A separação é **majoritariamente saudável e deve ser preservada** — é dívida apenas num
ponto específico. Fundir as camadas importaria justamente os anti-padrões que a pesquisa catalogou.

**Raciocínio.**
- Os dois lados têm modelos de execução incompatíveis: batch/cron, PIR-driven, aditivo, idempotente,
  *nunca falha em silêncio* (pipeline) × interativo, exploratório, sob demanda (agente). Enfiar a
  pipeline num harness agentic arrisca (a) injetar não-determinismo onde o valor é o `motivo` auditável
  do `asm_join.py`; (b) herdar fail-open num sistema de decisão (B01 §5.21, weakness #4); (c) custo/latência
  imprevisíveis. E **B06 mostra que orquestração não é onde está o ganho** (é o modelo) — então
  "agentificar" a coleta compra pouco. [INFER, ancorado em B01/B06]
- Mas a isolação total **desperdiça o ativo que cada lado constrói**: um IOC investigado na skill nunca
  vira `cti.events` (= "sem memória episódica", §3.3) e uma correlação do banco nunca dispara
  investigação. Isso é dívida real. [FATO, §5 dívida 4]

**O ÚNICO ponto de integração com mais valor e menos acoplamento:** dar à camada agentic um
**caminho de LEITURA read-only sobre `cti.*`** (um MCP server sobre as views `v_pir_*` / `correlations`
/ `entities`+`entity_techniques`). Menor acoplamento porque é read-only: nenhum gate de escrita, nenhuma
superfície de injeção, nenhuma mudança de schema na pipeline. Maior valor porque ataca de uma vez o "cada
sessão começa do zero" e **aterra o agente** no que a pipeline já sabe (é esse IOC já um evento? esse
ator já está ligado ao nosso setor?) — groundedness contra alucinação (CAP-33). [INFER]

O caminho inverso (investigação → grava eventos/relationships) tem acoplamento maior: exige gate de
escrita, proveniência e trata a superfície de prompt-injection. É o **segundo** seam, deliberadamente
adiado e separado — exatamente a lição C02/C07 (escrita = caminho explícito e gated, não solta).

**Ação Fase 4.** Especificar um MCP read-only sobre `cti.*` como o primeiro e único seam da arquitetura-
alvo; registrar o write-back como seam 2 condicionado ao gate humano. Não propor nenhuma fusão de
control-flow entre as camadas.

---

## F3 — CAP-01 (StateGraph) não substitui o pipeline linear de coleta — **High**

**Afirmação revisada.** CAP-01 (relevância ao baseline): *"Baseline tem pipeline linear de fases
(`run_intel.py`), não grafo. Lacuna real para investigação ramificada."*

**Veredito.** Concordo com a segunda frase e **discordo do enquadramento**: o catálogo **conflaciona
coleta batch com investigação sob demanda**. O pipeline linear aditivo é **superior** para coleta batch
e não deve virar StateGraph; o grafo só se justifica na investigação ramificada.

**Evidência.**
- O baseline já é uma máquina de estados linear auditável: `FASES_COLETA` percorrida por `for fase in
  fases` (`run_intel.py:41,268`) com invariantes aditivas (`run_intel.py:16-19`). Isso É o padrão P1/P2
  do B04 ("plano como constante do programa") — CAP-02 **confirma** a decisão, não pede troca. [FATO]
- O grafo do próprio B01 é **estritamente sequencial** (START→orchestrator→retrieval→writer→validator)
  com **uma** aresta condicional de retry; **sem** fan-out, map-reduce, `Send`, subgrafos ou roteamento
  dinâmico de nós (B01 §5.1). Um StateGraph que na prática é linear sobre a coleta só adiciona: uma
  dependência de framework (LangGraph, sem licença — CV-12), recompilação por request (B01 §5.1,
  weakness #6), e novas falhas (fail-open em cadeia §5.21; `trace` sem reducer §5.15). Zero ganho sobre
  um `for`. [FATO, B01]
- A parte do B01 que *tem* valor não é o DAG estático — é o **retry condicional** (validator→writer ×2)
  e o **loop ReAct** sobre tools, que só fazem sentido quando o próximo passo depende do resultado
  anterior (= investigação). [FATO, B01 §5.1/§5.3]

**Onde cada um cabe.**
- **Coleta batch:** loop linear aditivo (atual). Mantém idempotência, isolamento de falha e "vazio é
  inteligência". Não tocar.
- **Investigação sob demanda:** loop limitado (ReAct + critérios de parada **determinísticos** do B04 —
  `max_rounds`, threshold recomputado em Python, timeout wall-clock, fail-**closed**; ver `07 §B04`),
  não um DAG estático. A ramificação real ("é phishing de marca? → pivota cert/typosquat" vs "é C2? →
  pivota shodan/netflow") vive aqui.
- O seam entre os dois é **dado** (F2), não control-flow.

**Ação Fase 4.** Reescrever a relevância de CAP-01 separando os dois contextos. Marcar
"StateGraph no pipeline de coleta" como overkill. Especificar o loop de investigação com os 8 mecanismos
de parada do B04 em código (não em prompt — B06 mostra limite-no-prompt como anti-padrão).

---

## F4 — Multiagente: default é loop único; subagente só por **isolamento** — **High**

**Afirmação revisada.** CAP-01/B06 e a regra da missão (multi-agente não é automaticamente melhor).

**Veredito (cético).** Para o baseline, **nenhuma parte justifica subagentes por qualidade de análise**.
A base de evidência para benefício de decomposição em CTI é **zero medida**.

**Evidência.**
- B06: desempenho dominado pelo **modelo** (macro-F1 0,24→0,73, fator 3×) e por **reasoning effort**
  (low→medium +22%), **não** pela arquitetura multiagente; **zero ablação** isolando a decomposição; a
  avaliação "Mordor" do mesmo repo é falha (`precision` literalmente = `recall`) — `07 §B06`. [FATO, recomputado]
- B01 tem "4 agentes" mas são **nós puros** (`state → delta`), sem hand-off, sem protocolo de mensagem,
  sem supervisor que pule/repita nós (B01 §5.2). É um pipeline, não multiagente real — ou seja, nem o
  alvo "multiagente" da pesquisa demonstra multiagente. [FATO, B01]

**Único uso defensável de subagente** = **engenharia/segurança, não qualidade**:
1. **Isolamento de conteúdo não confiável:** sumarizar RSS de vendor / página escaneada num contexto
   separado cuja saída volta como *dado*, reduzindo a superfície de prompt-injection (CV-1, dívida nº 7).
2. **Partição de superfície de tools por risco** (O9/CAP-... ): um subagente de enriquecimento read-only
   que estruturalmente não alcança tools de escrita/destrutivas (o P0 do MISP vendorizado). Blast-radius,
   não inteligência.

A separação de concerns "planejar/executar/escrever/verificar" (B01 P1/P4) tem valor como **fases de um
único loop**, não como agentes com contextos próprios. Qualquer decomposição vendida como "análise
melhor" deve passar por ablação com o par macro/micro-F1 (CAP-34) antes de ser adotada. [INFER]

**Ação Fase 4.** Default da arquitetura-alvo = loop único instrumentado. Permitir subagente **apenas**
nos dois casos de isolamento acima, justificados por segurança/contexto, nunca por qualidade presumida.
Exigir ablação para qualquer proposta multiagente.

---

## F5 — Complexidade desnecessária nas CAPs propostas — **Medium**

**Veredito.** Para um banco que hoje roda ~5k linhas de stdlib (`00 §2.1`), estas CAPs são overkill
day-one; cada uma adiciona framework, store ou passo probabilístico que os PIRs não exercem.

| CAP | Por que é overkill agora | Evidência |
|---|---|---|
| **CAP-27** RAG híbrido + RRF | Baseline **não tem corpus a recuperar**; só vale "se houver corpus" (próprio catálogo). O "hybrid RAG" do B01 é 2 tools + regra de prompt, **sem RRF** (B01 §5.6). Adicionar Milvus/ES/pgvector antes de existir corpus é peso sem uso | B01 §5.6; CAP-27 |
| **CAP-11** bridge MCP→framework | O harness do Claude Code **já faz** descoberta/binding de MCP. Construir bridge próprio (FastMCP→Pydantic) só se justifica ao sair do Claude Code | `00 §3.1`; B01 §5.4 |
| **CAP-06** checkpointer durável no **batch** | Batch é re-executável e idempotente (`run_id` + upserts). Durabilidade só importa em investigação longa — e lá um `run_id`+linha Postgres (B01 O4) basta, sem checkpointer de LangGraph | `00 §2.3`; B01 §5.16/§13-O4 |
| **CAP-20/21** ontologia epistemológica **cheia** | Valiosa em conceito, mas a máquina 2-labels/7-tipos/3-arestas do B02 é demais day-one — e o B02 tem métricas publicadas contraditadas ~10× pelos CSVs versionados (CV-10/AP-7). Adotar só o **tipo** da aresta + default conservador de leitura sobre o `relationships.confidence`/`fonte` que já existe | `schema.sql:136,140`; `07 §B02` |

**Regra de coupling.** Qualquer CAP que **acople** as camadas (pipeline chamando MCP ao vivo;
investigação escrevendo direto nas tabelas sem gate) introduz acoplamento + injeção — rejeitar em favor
do seam read-only de F2. [INFER]

**Ação Fase 4.** No gap analysis, marcar essas CAPs como "adiar até gatilho" com o gatilho explícito
(ex.: RAG só quando existir corpus de relatórios; bridge só se sair do Claude Code).

---

## F6 — `except Exception` largo mistura falha de programação e operacional — **Medium**

**Afirmação revisada.** CV-13 (lição do B05: 3 incompatibilidades de construtor engolidas por
`except Exception` → fallback silencioso por 8 meses em módulo sem teste).

**Veredito.** Atinge o baseline diretamente, mas de forma **mais branda** que o B05 (o baseline mitiga
com "nunca falhar em silêncio"). O resíduo real: soma falha de programação e falha operacional no mesmo
`resumo["erros"]`.

**Evidência.** `run_intel.py` usa `except Exception` por desenho para isolar falha de fonte/fase
(`run_intel.py:68-72,139-142,164-166,181-184,198-201`) — correto como isolamento. Mas um
`TypeError`/`AttributeError` (erro de código) e um timeout de API (operacional) caem no mesmo contador,
então a classe de bug do B05 (assinatura incompatível tratada como "degradação transitória") **é
possível aqui** e passaria como erro operacional. O baseline não tem teste em `sources.py`/`asm_join.py`/
`ingester.py` (§5 dívida 5), o que é justamente onde o B05 se escondeu. [FATO/INFER]

**Ação Fase 4.** Separar em dois contadores (`erros_fonte` vs `erros_internos`) e deixar exceções de
programação (`TypeError`, `AttributeError`, `KeyError` em caminho controlado) propagarem ou irem a um
balde que **falha o CI**, não a um balde de degradação. Refinamento do B04: não deixar `CancelledError`/
`BaseException` ser engolido pelo `except Exception` (`07 §B04`).

---

## F7 — Formalizar a fronteira determinístico/probabilístico e aplicá-la a `acao` — **Medium**

**Afirmação revisada.** CAP-03/CV-14 ("o modelo mede, o código decide"), B04.

**Veredito.** Concordo integralmente; o baseline **já pratica** o padrão — o gap é só formalizá-lo e
estendê-lo ao campo hoje livre.

**Evidência.** `ai_relevance.py` faz o clamp determinístico do score (`max(0,min(100,int(r["score"])))`,
~:187) e as views ordenam por score **sem usá-lo como portão** (LEFT JOIN proposital, `ai_relevance.py:8-11`)
— é o padrão do B04 (recomputar `passed` de `score` em Python, ignorando o `passed` do LLM; `07 §CV-14`).
O que falta: o campo `acao` é **texto livre aceito como veio** (`00 §2.6`), sem menu fechado — exatamente
o que o B04 fecha com registro de opções + descarte de arg alucinado via `inspect.signature` (P3). [FATO]

**Ação Fase 4.** Transformar `acao` em enum fechado validado em código (menu fechado B04). Documentar a
invariante "o modelo mede; o código decide" como contrato explícito do `ai_relevance`.

---

## F8 — Não importar o fail-open em cadeia do B01 ao copiar seus padrões — **Informational**

**Veredito.** B01 é o alvo de maior peso e sua seção de padrões (P1-P20) é aproveitável, mas vem com um
anti-padrão sistêmico que **contradiz a filosofia do baseline** e não pode ser copiado junto.

**Evidência.** Fail-open em cadeia: parse falho do validador → `valid:true`; roteador default `True`; ES
em erro → `[]`; filtro de tools vazio → **todas** as tools (B01 §5.1, weakness #4, anti-padrões §12). Em
sistema de decisão de CTI o default seguro é o oposto — e o baseline já acerta ("erro de banco falha o
workflow", `run_intel.py:292`; "vazio é registrado separado", `:82-84`). Ao transplantar P1/P2/P6 do
B01, manter o default **fail-closed** do baseline. [FATO, B01]

**Ação Fase 4.** Ao citar padrões do B01 na arquitetura-alvo, anexar a nota "fail-closed" como invariante
inegociável.

---

## Divergências registradas (sem forçar consenso)

- **CAP-01 relevância ao baseline** (catálogo) × **F3** (este review): o catálogo chama o pipeline linear
  de "lacuna real"; eu sustento que é lacuna **só** para investigação sob demanda e **superior** para
  coleta batch. Evidência que decidiria: um PIR real que exija ramificação de control-flow *na coleta* —
  não encontrei nenhum nos 6 PIRs. Até lá, mantenho F3.
- Nenhuma divergência irresolvível entre os relatórios da minha alçada — B01/B04/B05/B06/C06 são
  mutuamente consistentes nos pontos que toquei.

## Limitações deste review

Inspeção estática. Não executei a pipeline nem os projetos externos. As linhas do baseline citadas foram
verificadas em disco nesta sessão (`sources.py`, `ingester.py`, `schema.sql`, `run_intel.py`); as de
`ai_relevance.py` são herdadas do baseline congelado (`00-current-architecture.md`), não reverificadas
linha a linha. Confiei nos relatórios B04/B05/B06 conforme sintetizados em `07-research-coverage.md`
(não reli os brutos); B01 e C06 foram lidos diretamente nas seções relevantes.
