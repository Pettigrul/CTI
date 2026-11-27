# 08 — Auditoria do ciclo completo de Threat Hunting

> **Data:** 2026-10-13 · **Fase 4** · Depende de: `00-current-architecture.md` (baseline),
> `01-capability-catalog.md`, `reviews/methodology-review.md`, `reviews/telemetry-review.md`,
> `reviews/detection-engineering-review.md`, `reviews/harness-architecture-review.md`,
> `reviews/security-review.md`.
>
> **Objetivo:** construir o modelo formal do ciclo de investigação e determinar, transição por
> transição, até onde o projeto atual consegue executá-lo — e **quem deveria executar cada etapa**.
>
> **Regra aplicada:** não presumir que toda etapa precisa de agente. Onde a etapa determinística é
> mais confiável, recomenda-se implementação convencional e diz-se por quê.

---

## 1. O modelo de 11 etapas e por que ele não é um pipeline

O enunciado propõe:

```
Threat Research → Hypothesis → Telemetry Mapping → Hunt Plan → Query Engineering →
Execution → Investigation → Evidence Validation → Detection Engineering → Reporting →
Knowledge Retention
```

A pesquisa externa obriga **três correções** nesse modelo antes de usá-lo como régua:

**Correção 1 — Telemetry Mapping precede e pode matar a hipótese.**
A ordem do enunciado coloca o mapeamento de telemetria *depois* da hipótese. A única referência do
corpus com gate capaz de abortar o hunt (A04) o coloca na fase *Prepare*, antes da execução, com a
justificativa citada textualmente: *"A hunt that dies on 'we don't log that' should die in Prepare,
not halfway through Execute"* (`threat-hunter/references/peak-framework.md`). O erro é
estrutural, não de gosto: A01 **proíbe** declarar janela, escopo e fontes no momento da hipótese e
**nunca as recolhe depois** — e é exatamente por isso que suas hipóteses não podem carregar
critério de refutação (M-02, M-04). Um ciclo que não reconverge telemetria antes de executar
produz hipóteses que nenhuma telemetria endereça.

**Correção 2 — Investigation não é uma etapa; é um laço.**
Tratar investigação como caixa única esconde a capacidade que define hunting. O corpus é
unânime no pior sentido: **reavaliação de hipótese é 0 de 11** (H2, harness review). B02 reexecuta
o mesmo agente com *"Look deeper for additional evidence patterns"* e nunca reformula; B03 exige
no prompt que a contradição seja anotada e **não reabre a triagem**; A02 é um DAG unidirecional
sem aresta de volta. O laço precisa ser modelado explicitamente, com limites, ou ele não existe.

**Correção 3 — falta a etapa 0 e a etapa 12.**
`Trigger` (o que originou o hunt) e `Scheduling/Re-hunt` (quando refazer) não aparecem no modelo do
enunciado. O corpus mostra que a ausência da etapa 0 é consequente: **`hunt_method` não existe
como campo em nenhum dos quatro corpora de hunt** (D01/D04/D05/D06), de modo que *qualquer
contagem de "hunts dirigidos a hipótese" seria fabricada* (M-14). Sem registro de gatilho não há
como medir se o programa de hunting é dirigido por inteligência ou por hábito.

### 1.1. Modelo corrigido (13 etapas, 1 laço)

```mermaid
flowchart TD
    T0["0 · TRIGGER<br/>CTI · KEV · gap de cobertura · red team · achado anterior"]
    T1["1 · THREAT RESEARCH<br/>internals × tradecraft (bifurcado)"]
    T2["2 · HYPOTHESIS<br/>comportamento + observável previsto"]
    T3["3 · TELEMETRY MAPPING<br/>fonte · tabela · campos · retenção"]
    G1{"GATE A<br/>telemetria existe,<br/>flui e é retida?"}
    T4["4 · HUNT PLAN<br/>janela · população (denominador) · critério de refutação · critério de parada"]
    T5["5 · QUERY ENGINEERING<br/>sobre seam de indireção, nunca índice literal"]
    G2{"GATE B<br/>query válida,<br/>limitada e parametrizada?"}
    T6["6 · EXECUTION<br/>orçamento · cap · cancelamento"]
    T7["7 · TRIAGE DE RESULTADO<br/>zero tipado: vazio ≠ não-executado ≠ sem-visibilidade"]
    T8["8 · INVESTIGATION LOOP<br/>pivô · correlação temporal · entidade"]
    G3{"GATE C<br/>hipótese sustentada,<br/>refutada ou inconclusiva?"}
    T9["9 · EVIDENCE VALIDATION<br/>proveniência · FP · verificação determinística"]
    T10["10 · DETECTION ENGINEERING<br/>só se o achado for repetível"]
    T11["11 · REPORTING<br/>veredito + escopo pesquisado + lacunas"]
    T12["12 · KNOWLEDGE RETENTION<br/>hipótese · query · baseline · FP · gap · desfecho"]
    T13["13 · SCHEDULE / RE-HUNT"]

    T0 --> T1 --> T2 --> T3 --> G1
    G1 -- "não: GAP é entregável" --> T11
    G1 -- "sim" --> T4 --> T5 --> G2
    G2 -- "não" --> T5
    G2 -- "sim" --> T6 --> T7 --> T8 --> G3
    G3 -- "refina pivô<br/>(dentro do orçamento)" --> T8
    G3 -- "hipótese errada<br/>(reformula)" --> T2
    G3 -- "conclui" --> T9 --> T10 --> T11 --> T12 --> T13
    T13 -. "novo ciclo" .-> T0

    style G1 fill:#5c3a00,color:#fff
    style G2 fill:#5c3a00,color:#fff
    style G3 fill:#5c3a00,color:#fff
    style T8 fill:#1a3a5c,color:#fff
    style T12 fill:#2d5016,color:#fff
```

As duas arestas de retorno de `GATE C` são a diferença entre hunting e consulta: **refinar pivô**
(mesma hipótese, nova pergunta) e **reformular hipótese** (a hipótese estava errada). O corpus
inteiro implementa **nenhuma das duas**.

---

## 2. Auditoria transição por transição

Para cada transição: quem executa, contrato, ferramenta, o que é probabilístico, o que é
determinístico, falhas, retry, escalonamento, artefato, auditoria — e **o estado no projeto atual**.

Legenda de estado no projeto: **AUSENTE** · **ANÁLOGO** (existe algo adjacente em CTI, não é a
capacidade) · **PARCIAL** · **PRONTO**.

### T0 → T1 · Trigger → Threat Research

| Dimensão | Resposta |
|---|---|
| Quem executa | Determinístico (watcher de feed) + humano para priorizar |
| Recebe | evento de CTI, CVE em KEV, lacuna de cobertura, achado de hunt anterior |
| Contrato | `trigger{id, kind, source_ref, observed_at, priority_inputs[]}` |
| Ferramenta | no projeto: `sources.py` (19 coletores), `cti.events`, MCP `gti`/`darknet` |
| Probabilístico | nada — **deve ser determinístico** |
| Determinístico | detecção de novidade (`dedup_hash`), filtro por PIR |
| Falhas | feed morto (modo de falha silencioso do CTI) |
| Retry | sim, idempotente |
| Escalonamento | humano prioriza o backlog |
| Artefato | linha de trigger persistida |
| Auditoria | `cti.runs` + `v_saude_fontes` |
| **Projeto** | **PARCIAL** — a coleta e a detecção de novidade existem e são boas; o que falta é o **campo de gatilho** ligando um achado a um hunt. Nada no corpus externo tem isso (M-14), então aqui não há nada a copiar: é construção. |

**Nota de desenho:** esta é a transição em que o projeto está mais perto de pronto, e é
contraintuitivo — o ativo não é agentic, é a pipeline determinística de 19 coletores com dedup
semântico e view de saúde de fonte. O gatilho de um programa de hunting contínuo é precisamente
"chegou inteligência nova e relevante", que é o produto que a pipeline já fabrica.

### T1 → T2 · Research → Hypothesis

| Dimensão | Resposta |
|---|---|
| Quem executa | LLM, com bifurcação imposta por estrutura |
| Recebe | escopo normalizado (nunca "o tópico cru") |
| Contrato | `research_report{internals[], tradecraft[], abuse_patterns[], citations[]}` → `hypothesis{…}` |
| Ferramenta | busca web + biblioteca de internals; MCP `mitreattack`, `gti` |
| **Probabilístico** | a síntese e a redação da hipótese |
| **Determinístico** | que ambos os lados foram pesquisados; que cada citação suporta ≥1 afirmação; que a hipótese tem 1 comportamento e os campos obrigatórios |
| Falhas | abrir pelo lado do atacante (modo de falha observado em A03); inventar fato e chamar de síntese (A01 admite: honor-system) |
| Retry | sim, por lado, dentro do orçamento de busca |
| Escalonamento | humano aprova a hipótese antes de gastar query |
| Artefato | research report + hipótese versionada |
| Auditoria | citações resolvíveis; orçamento de busca consumido |
| **Projeto** | **AUSENTE.** Nenhuma hipótese, nenhum research report. O que existe é enriquecimento de IOC. |

**Recomendação de divisão:** a bifurcação internals × tradecraft é a melhor ideia metodológica
disponível, **mas é fonte única (agente 1) e incorroborável por construção** — `grep "system
internals"` nos 33 relatórios atinge só A01 e A02 (M-05). Adotá-la é uma aposta justificada pelo
modo de falha que ela previne (observado em A03, outro autor), não por consenso. O que deve ser
**determinístico** é a imposição da separação e da cobertura, não o conteúdo.

### T2 → T3 → GATE A · Hypothesis → Telemetry Mapping → gate

| Dimensão | Resposta |
|---|---|
| Quem executa | LLM propõe fontes; **verificador determinístico decide** |
| Recebe | hipótese + observável previsto |
| Contrato | `telemetry_requirement[]{connector, table, fields[], normalization, retention_days, caveats}` |
| Ferramenta | descoberta de schema do SIEM (o ranking está em `telemetry-review.md`) |
| Probabilístico | mapear "observável previsto" → candidatos de fonte |
| **Determinístico** | **a tabela existe? os campos existem? o dado flui? a retenção cobre a janela?** |
| Falhas | assumir tabela por nome (A01 proíbe explicitamente e chama de assumption); `requiredDataConnectors` com lista vazia (53 casos em D06) |
| Retry | sim — fonte alternativa |
| **Escalonamento** | **GAP é entregável, não erro** — vai para o relatório e para a fila de engenharia de telemetria |
| Artefato | mapa de telemetria + lista tipada de gaps e assumptions |
| Auditoria | cada requisito com resultado da verificação e timestamp |
| **Projeto** | **AUSENTE.** Zero conexão de telemetria. `cti.sources` são feeds de inteligência; `cti.assets`/`asset_tech` dizem **o que existe, não o que é logado** — contribuição parcial para o denominador de população, não para cobertura. |

**O achado mais severo do corpus inteiro aplica-se aqui.** T-01: **nada em 14 referências consegue
responder "posso rodar este hunt aqui?"**. Os três corpora declaram pré-requisitos
(`requiredDataConnectors` 85,7%, `data_source` 100%, `integration` 100%) e **nenhum é validado
contra as tabelas da própria query**. D04 parseia ES|QL contra `esql.Schema({}, allow_missing=True)`
— campos inexistentes passam. Logo: **este gate não pode ser adotado de ninguém. É construção, e é
a construção de maior valor do roadmap.**

### T3 → T4 · Telemetry → Hunt Plan

| Dimensão | Resposta |
|---|---|
| Quem executa | LLM redige; schema impõe |
| Contrato | `hunt_plan{hypothesis_id, window{from,to,rationale}, population{selector, expected_count}, refutation_criterion, stop_criterion, budget{queries,rows,seconds,cost}}` |
| Probabilístico | justificativa da janela; escolha do seletor de população |
| **Determinístico** | presença dos campos; `window ≤ retention`; orçamento numérico |
| Falhas | janela sem justificativa; população sem denominador |
| Escalonamento | aprovação humana do plano (é aqui que custo é decidido) |
| Artefato | plano versionado |
| **Projeto** | **AUSENTE** |

**Aqui o corpus é prescritivo mas vazio:** A04 tem o melhor contrato de planejamento e **zero
instâncias** — nenhum hunt jamais registrado, e o `hypothesis-library.md` que deveria acumular
resultado **não tem campo de outcome**. B05 tem a única instância boa com contrato ruim. O catálogo
registra os dois sem somá-los (M-13). **Nenhuma referência é adotável inteira.**
População de hosts (o denominador) é especialmente órfã: o único mecanismo que calcula escopo no
corpus é `velo_preview_hunt_scope` (C06) — e é **controle de segurança, não artefato de
metodologia** (M-11).

### T4 → T5 → GATE B · Query Engineering

| Dimensão | Resposta |
|---|---|
| Quem executa | LLM gera; **validador determinístico aceita ou rejeita** |
| Contrato | `query{language, text, parameters[], time_window, result_limit, target_seam}` |
| Ferramenta | pySigma (validadores, pipelines, backends); schema real do SIEM |
| Probabilístico | redigir a lógica de detecção |
| **Determinístico** | parse/AST; campos existem no schema; valores **bindados**, não concatenados; janela declarada; limite presente; conversão por backend |
| Falhas | "converte limpo" ≠ "casa dado" — provado por três direções independentes (D02 arquitetura, D04 validação, **D07 empírico: a forma ES\|QL da detecção principal não dispararia na própria fixture do repo**, enquanto Sigma/KQL/SPL/LogScale disparam) |
| Retry | sim — rejeição do validador volta ao gerador com erro acionável |
| Escalonamento | query que excede orçamento estimado vai a humano |
| Artefato | query + veredito do validador + plano de execução |
| **Projeto** | **AUSENTE** (nenhuma linguagem de telemetria) |

**A decisão arquitetural que o corpus entrega aqui é a melhor do estudo e não é "gerar melhor":**
é **não deixar a query nomear o ambiente**. Splunk é o único modelo onde o hunt nunca nomeia um
índice — **2.186 de 2.186 detecções invocam uma macro** (macro → `data_sources/` → CIM), e é a
única disposição que *dá ao validador onde pisar* (T-04). A lição para §9.3 do enunciado:
schema-aware query generation não se resolve dando o schema ao modelo; resolve-se **interpondo um
seam de indireção que o ambiente possui** e validando contra ele.

Corolário de parametrização: **nenhum dos dois corpora de hunt tem `parameters[]` nomeados** —
nem os 143 hunts da Elastic nem as 1.245 queries do Sentinel são reutilizáveis como template sem
edição manual. Primitivos mais próximos existem fora deles (`|expand` do Sigma, macro `_filter`
do Splunk a 100%).

### T5 → T6 · Execution

| Dimensão | Resposta |
|---|---|
| Quem executa | **Gateway determinístico**, nunca o modelo direto |
| Contrato | o contrato de 9 elementos de `telemetry-review.md` |
| Probabilístico | **nada** |
| **Determinístico** | janela declarada obrigatória (**0/14 no corpus**); cap de linhas no protocolo que o chamador só pode baixar (2/14); timeout + cancelamento sempre executado (3/14); truncagem que declara o que omitiu (1/14) |
| Falhas | query custosa; resultado gigante; job órfão |
| Retry | com backoff; **nunca** ampliando escopo silenciosamente |
| Escalonamento | custo estimado acima do teto → humano |
| Artefato | `execution_record{query_id, rows, bytes, truncated, duration, cost, scanned_scope}` |
| Auditoria | invocação registrada antes do efeito |
| **Projeto** | **ANÁLOGO** — `ai_relevance` tem orçamento por rodada, gasto por prioridade determinística e **alarme de degradação >30% fallback**. É disciplina de orçamento de LLM, não de query. O padrão transfere; o alvo muda. |

**Duas regras negativas, confirmadas por dois revisores independentes a partir da mesma
evidência** (a única corroboração cruzada forte do estudo): **"visibilidade não é autorização"**
(as 35 tools `app-only` de C03 continuam chamáveis) e **"uma confirmação que o agente concede a
si mesmo não é confirmação"** (C05, cuja mensagem de erro ensina o próprio bypass).

### T6 → T7 · Triage de resultado — a etapa que o enunciado não tinha

| Dimensão | Resposta |
|---|---|
| Quem executa | determinístico |
| Contrato | `result_class ∈ {hits, empty_confirmed, not_executed, no_visibility, truncated, error}` |
| Probabilístico | nada |
| **Determinístico** | tudo |
| **Projeto** | **ANÁLOGO e é o ativo mais valioso que o projeto tem para hunting** — `run_intel.py:82-84` registra fonte vazia **separadamente** do erro, e a invariante "zero resultados ≠ sucesso" já está no código. |

**Justificativa de a etapa existir.** "Zero linhas" é o resultado mais comum de um hunt e o mais
fácil de ler errado. O corpus tipifica isso **1 vez em 14** (C02 `processed_events`, confirmado vs
não varrido). CALDERA tem o terceiro estado no lado ofensivo (`skipped_abilities` com `reason_id`,
E05 §8.5c). A metodologia exige quatro estados e a única formulação em código é de B03
(`UNKNOWN, not benign`, com `used_llm=False` e confiança limitada). **O projeto já tem o princípio;
falta-lhe o domínio onde aplicá-lo.**

### T7 → T8 → GATE C · Investigation loop

| Dimensão | Resposta |
|---|---|
| Quem executa | LLM dentro de orçamento imposto por código |
| Contrato | `pivot{from_entity, to_entity, reason, query_id}` acumulado em grafo de evidência |
| Probabilístico | escolher o próximo pivô; julgar suficiência |
| **Determinístico** | **contagem de iterações, queries, linhas, custo, tempo**; detecção de pivô repetido; encerramento ao esgotar orçamento |
| Falhas | laço infinito; deriva de escopo; confirmação de viés (o `threat_hunt()` de B01 rotula cada match com o próprio termo da busca — eco da suspeita do usuário) |
| Retry | é o laço |
| Escalonamento | orçamento esgotado sem veredito → humano |
| Artefato | trajetória completa de pivôs |
| Auditoria | cada iteração com entrada, saída e custo |
| **Projeto** | **AUSENTE.** O laço existe só como capacidade nativa do agente + a instrução em prosa "pare cedo se já houver evidência suficiente" (`SKILL.md:9`). Sem limite de iteração, consulta, custo ou tempo. |

**O corpus é inútil como modelo aqui e isso precisa ser dito:** ciclos 0/11, reducers 0/11,
paralelismo 0/11, reavaliação de hipótese 0/11, **orçamento sobrevivendo a resume 0/11**, e
"exibido-mas-não-imposto" em 6 de 11 referências — `MAX_ITERATIONS` impresso em Streamlit (B01),
`max_tool_calls` por principal nunca aplicado (B03). O laço iterativo de hunting **não tem
implementação de referência neste corpus**.

### T8 → T9 · Evidence Validation

| Dimensão | Resposta |
|---|---|
| Quem executa | determinístico verifica proveniência; LLM redige avaliação |
| Contrato | `evidence{id, source_query_id, raw_ref, entity_refs[], provenance, degraded, used_llm, confidence_ceiling}` |
| Probabilístico | juízo de relevância |
| **Determinístico** | toda afirmação referencia `execution_record` existente; nada citado sem origem; FP conhecido marcado sem apagar |
| Falhas | citação alucinada; correlação virando causalidade; FP silenciado |
| **Projeto** | **PARCIAL / forte em princípio** — `motivo` auditável por correlação, `benigno` marca sem apagar, `LIMITES.md` §2 **mede e declara** taxa alta de FP em match produto-sem-versão em vez de suprimir. O que falta é verificação da saída do LLM contra fonte (`00` §4.4). |

**Tipo com proveniência obrigatória é 1 em 11 no corpus.** A lição negativa de B01 é a mais
transferível de todas: quatro cascatas de fallback silenciosas fazem com que o analista **não
distinga "0 ameaças em tráfego real" de "3 ameaças em dados inventados"**. Correção: `provenance`
e `degraded` como campos obrigatórios do tipo de saída, sintético sempre opt-in.

### T9 → T10 · Detection Engineering

| Dimensão | Resposta |
|---|---|
| Quem executa | LLM redige regra; **determinístico valida, converte e testa** |
| Contrato | regra + `test{attack_data_ref, expected_fire, source, sourcetype}` |
| Ferramenta | pySigma + sigma-cli; `splunk/attack_data` para replay |
| **Determinístico** | schema, AST, conversão por backend, **replay contra telemetria com assert** |
| Falhas | regra que converte e não dispara (D07, empírico); regra que fixa valor visto uma vez |
| **Projeto** | **AUSENTE — e fora de escopo declarado** (`LIMITES.md` §8) |

**Pré-condição que o corpus não fornece:** o mapa **estímulo → evidência esperada**. Atomic Red
Team **não declara telemetria esperada e estruturalmente não pode** (`extra="forbid"`; `"Event ID"`
em 3 de 346 arquivos). Esse mapa existe só do lado da detecção, em `security_content`. Qualquer
eval que presuma "roda o atomic, vê se a regra disparou" está presumindo resolvido o passo mais
difícil.

### T10 → T11 → T12 · Reporting → Knowledge Retention

| Dimensão | Resposta |
|---|---|
| Contrato de relatório | `verdict ∈ {supported, refuted, inconclusive, not_tested}` + `searched_scope` + `gaps[]` obrigatórios |
| **Determinístico** | `CHECK (verdict <> 'inconclusive' OR missing_source IS NOT NULL)` (A04, adotado literalmente) |
| Artefato retido | hipótese, query, resultado, FP, baseline, gap, técnica, detecção criada, desfecho |
| **Projeto** | reporting **ANÁLOGO** (relatório de 5 seções com **"Lacunas" obrigatória**, `SKILL.md:114-120` — o padrão certo, no domínio errado); retenção **AUSENTE** (zero memória entre sessões) |

**Retenção é o grupo mais vazio do catálogo.** Nada impede re-rodar um hunt, e nada sabe que um
hunt foi rodado. `hypothesis-library.md` de A04 não tem campo de desfecho; B05 usa vocabulário
só-positivo (4 de 4 "Positive.", `status: closed`). **Conhecimento de hunting não é retido por
ninguém no corpus.**

---

## 3. Placar do ciclo no projeto atual

| # | Etapa | Estado | Ativo reaproveitável existente |
|---|---|---|---|
| 0 | Trigger | **PARCIAL** | 19 coletores, `dedup_hash`, `v_saude_fontes`, PIRs |
| 1 | Threat Research | **ANÁLOGO** | MCP `gti`, `mitreattack`, `darknet`; fluxo de ator |
| 2 | Hypothesis | **AUSENTE** | — |
| 3 | Telemetry Mapping | **AUSENTE** | `cti.assets` (o que existe, não o que é logado) |
| A | **Gate de telemetria** | **AUSENTE** | — |
| 4 | Hunt Plan | **AUSENTE** | `pirs.yaml` (requisito, não plano) |
| 5 | Query Engineering | **AUSENTE** | — |
| B | **Gate de query** | **AUSENTE** | — |
| 6 | Execution | **ANÁLOGO** | orçamento + alarme de degradação do `ai_relevance` |
| 7 | **Triage de resultado** | **ANÁLOGO (forte)** | "zero ≠ sucesso" já em código |
| 8 | Investigation loop | **AUSENTE** | pivôs em prosa na skill |
| C | **Gate de veredito** | **AUSENTE** | — |
| 9 | Evidence Validation | **PARCIAL** | `motivo`, `benigno` marca sem apagar, `LIMITES.md` |
| 10 | Detection Engineering | **AUSENTE** (fora de escopo declarado) | — |
| 11 | Reporting | **ANÁLOGO (forte)** | relatório com "Lacunas" obrigatória |
| 12 | Knowledge Retention | **AUSENTE** | MISP retém IOC de caso, não conhecimento |
| 13 | Schedule / Re-hunt | **PARCIAL** | cadência real do Actions (para coleta) |

**Leitura:** o projeto cobre as **bordas** do ciclo (trigger, triagem de resultado, validação de
evidência, reporting) com princípios maduros, e o **miolo** (hipótese → telemetria → plano → query
→ laço) não existe. Isso é coerente com um projeto de CTI: as bordas do hunting são as bordas da
inteligência. O miolo é o que depende de telemetria — exatamente o que `LIMITES.md` §8 excluiu.

---

## 4. Interrupções, interfaces ausentes e dependências implícitas

1. **A interrupção central:** a hipótese não tem como alcançar a telemetria, porque não há
   telemetria. Nenhum contrato atravessa T2→T3 porque T3 não existe. Toda discussão de "agentic
   hunting" neste projeto é vazia antes dessa dependência ser resolvida.
2. **Interface ausente pipeline ↔ harness:** um IOC investigado na skill não vira evento em
   `cti.events`; uma correlação do banco não dispara investigação. As duas camadas não se
   conhecem (`00` §2). O ciclo de hunting precisa das duas e não pode ser construído sobre a
   fratura.
3. **Dependência implícita de curadoria:** sem `profile.yaml`, `cti.correlations` é vazia e **todos
   os PIRs com ela** (`LIMITES.md` §1). O gatilho do hunting herda essa dependência.
4. **Grafo sem arestas:** `entity_techniques` nunca é escrita, logo a view do PIR-6 retorna vazio
   por construção. Correlação de entidade e travessia ator→técnica — necessárias em T8 — não têm
   base.
5. **Perda de contexto entre sessões:** sem memória, T12 não alimenta T0. O ciclo não fecha.
6. **Prosa onde precisa de código:** aprovação humana, limite de iteração e política de escopo
   existem como instrução em linguagem natural, que o modelo pode ignorar. Pela polaridade de R1,
   um controle sem artefato impositor é **DECLARED**, não implementado.

---

## 5. Onde NÃO usar agente

Conclusão que o enunciado pede explicitamente, e que a evidência sustenta com força incomum.

| Etapa | Veredito | Razão com evidência |
|---|---|---|
| T0 trigger | **determinístico** | detecção de novidade é hash; o projeto já faz melhor do que qualquer referência do corpus |
| GATE A telemetria | **determinístico** | 14 referências falham nisto por delegarem a juízo; a verificação é consulta de catálogo |
| GATE B validação de query | **determinístico** | é o achado de D02 inteiro; pySigma tem inventário de validadores pronto |
| T6 execução | **determinístico** (gateway) | o modelo não deve poder escolher não aplicar um cap |
| T7 triagem de resultado | **determinístico** | classificação de 6 estados não precisa de inferência |
| Contabilidade do laço T8 | **determinístico** | 6/11 referências "exibem sem impor" justamente por deixarem isso ao modelo |
| Verificação de proveniência T9 | **determinístico** | "toda afirmação referencia um `execution_record`" é checagem de integridade referencial |
| Conversão/teste de detecção T10 | **determinístico** | pySigma + replay; "converte" ≠ "dispara" já custou uma detecção real em D07 |
| T1 research (síntese) | **LLM** | leitura e síntese de prosa é exatamente a tarefa |
| T2 redação de hipótese | **LLM** com schema imposto | geração de linguagem sob contrato |
| T5 redação de query | **LLM** com validador | geração sob verificação |
| T8 escolha de pivô | **LLM** com orçamento | é julgamento sob incerteza |
| T11 redação de relatório | **LLM** sobre fatos copiados do estado | prosa em volta de números que ele não escolheu |

**Regra geral derivada:** o LLM **propõe**; o código **dispõe, conta e registra**. É a tese de B03
("the model reasons, code decides") e é a única do corpus que sobrevive à leitura de código — com
a ressalva de que, uma vez sólido o motor de política, a superfície de ataque migra inteira para a
**projeção estado→entrada**, que em B03 tem 14 linhas, três defeitos e **nenhum teste**, e que é
**ausente em 11 de 11** (controle A-12).

---

## 6. Checkpoint

- [x] Modelo formal construído e corrigido em 3 pontos com evidência
- [x] 13 etapas + 3 gates + 2 arestas de retorno modeladas
- [x] Cada transição auditada em 11 dimensões
- [x] Estado do projeto atual por etapa, com ativo reaproveitável nomeado
- [x] Interrupções, interfaces ausentes e dependências implícitas listadas
- [x] Divisão determinístico × probabilístico decidida com justificativa por etapa
- [x] Declarado: o laço iterativo de hunting **não tem implementação de referência no corpus**
