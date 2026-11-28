# Modelos de cadeia de ataque, estados epistêmicos e formatos de artefato de intrusão

Data: 2026-11-27 · Ticket: #35 (mapa #1) · Ticket de decisão que esta pesquisa alimenta: #37, "Reconstrução de cadeia de ataque: capacidade, composição e grafo de intrusão" · Etapa: pesquisa. Este documento não decide nada.

Rótulos:
- `[FATO]`: lido na fonte primária nesta sessão.
- `[DOC]`: só o abstract ou a página oficial resumida.
- `[EXTERNO]`: resumo de busca, sem verificação.
- `[INFERÊNCIA]`: conclusão deste documento.

Nenhum dado de `cases/` aparece aqui. Fontes de difícil acesso:
- O PDF do Diamond Model na DTIC e o ICD 203 no site do DNI recusaram acesso automatizado (HTTP 403 e "Access Denied"). Li as cópias do Wayback Machine, indicadas na §10.
- A página citada é a do PDF.

---

## 1. Pergunta

Como os modelos públicos de cadeia de ataque representam três coisas?
- A progressão **não linear**: ramos, paralelismo, repetição, vários vetores e várias entidades.
- As **lacunas de observação**.
- O **estado epistêmico** de cada passo: observado, inferido, hipotético ou não observável.

Os modelos são Cyber Kill Chain, Unified Kill Chain, táticas do ATT&CK, Diamond Model com activity threads, Attack Flow e STIX 2.1.

Também perguntamos que formatos estruturados existem para grafo de intrusão, attack path, timeline e narrativa, e o que cada um preserva de evidência, confiança e alternativa. Por fim, como a literatura de narrativa de ataque por LLM evita preencher etapa ausente e evita inferir causalidade só pela proximidade temporal.

A base é a diretiva do operador de 2026-11-27, §1–2: os onze estados epistêmicos e as dezesseis fases pedidas.

## 2. Já coberto pela pesquisa anterior

Não se repete aqui:
- **T6 R9-10, STIX 2.1:** a tipologia `observed-data` / `sighting` / `note` / `opinion` / `grouping`, a `confidence` 0–100 como propriedade comum e o `incident` como esqueleto.
- **T6 R9-13, Attack Flow:** o schema 2.0.0, os objetos `attack-action`, `attack-asset`, `attack-condition` e `attack-operator`, e o CLI `validate`/`mermaid`/`graphviz`/`matrix`.
- **T6 R9-14, Navigator:** técnica sem `score` é *unscored*, diferente de `0`.
- **T6 R9-11/12, CASE/UCO e PROV-O:** o vocabulário de proveniência das arestas do ledger.
- **T2 R5-05 a R5-07, SherAgent, ProvSeek e HunterAgent:** "Unconstrained LLM agents fabricate causal links violating OS physics" e o verificador por colisão de identificadores. O R5-02, DiagGuard, traz "afirmação causal fora do esquema".
- **T2 §3, ACH:** evidência mista em humanos.
- **C8 do catálogo v0** já exige distinguir ordem temporal, correlação e causalidade.

**Correções à T6:**
- A T6 diz que o Attack Flow não tem confiança por ação. No esquema próprio isso é verdade. Mas a especificação da linguagem adota a `confidence` comum do STIX **em cada objeto**, com uma escala de sete termos em que 0 é "Speculation" (§3.5). E o Builder v4 marca toda ação gerada por IA como "AI Generated" até revisão (§3.5).
- O enum `scope` tem 7 valores no schema JSON e 5 na documentação da linguagem. É uma divergência interna da fonte.

**Delta desta pesquisa:**
- (a) Como cada modelo trata não linearidade e lacuna, lido no texto original.
- (b) Os estados epistêmicos que cada modelo oferece, comparados com os onze da diretiva.
- (c) A STIX Incident Extension, que a T6 deixou como UNVERIFIED.
- (d) O mapeamento das dezesseis fases para UKC e ATT&CK v20, onde a tática Defense Evasion já não existe.
- (e) Riscos e mitigações de narrativa por LLM fora do que a T2 já cobriu.

## 3. Achados por modelo

### 3.1 Cyber Kill Chain (Hutchins, Cloppert e Amin, Lockheed Martin, 2011)

Fonte: https://www.lockheedmartin.com/content/dam/lockheed-martin/rms/documents/cyber/LM-White-Paper-Intel-Driven-Defense.pdf

- `[FATO]` **Linear por definição.** É uma cadeia porque "any one deficiency will interrupt the entire process" (§3.2). As sete fases são reconnaissance, weaponization, delivery, exploitation, installation, C2 e actions on objectives. Movimento lateral fica **dentro** de actions on objectives: "the intruders may only desire access to the initial victim box for use as a hop point to compromise additional systems and move laterally" (§3.2, fase 7).
- `[FATO]` **Reconstrução para trás.** "Based on detection in a given phase, analysts can assume that prior phases of the intrusion have already executed successfully" (§3.4, "Intrusion Reconstruction"). O próprio modelo autoriza inferir as fases anteriores a partir de uma detecção tardia.
- `[FATO]` **Síntese de intrusões mitigadas.** Para uma intrusão bloqueada cedo, "synthesize what might have happened should future intrusions circumvent the currently effective protections" (§3.4, Fig. 4). É uma continuação hipotética, nomeada como tal.
- `[FATO]` **Várias intrusões.** O modelo trata várias intrusões pela *campaign analysis*, a correlação entre kill chains por indicadores comuns (§3.5). Não trata ramos dentro de uma intrusão.
- `[INFERÊNCIA]` A regra do §3.4 mistura duas afirmações de força diferente:
  - "*alguma* entrega ocorreu", que é necessária pela lógica;
  - "*esta* entrega ocorreu", que é uma hipótese sobre o como.

  Um harness que a aplique sem separar as duas preenche a etapa ausente. Isso sugere um estado próprio, "necessário mas não observado", distinto de "hipótese de mecanismo".

### 3.2 Unified Kill Chain (Paul Pols, 2017; white paper revisto em PDF de 2023)

Fonte: https://www.unifiedkillchain.com/assets/The-Unified-Kill-Chain.pdf

- `[FATO]` **Fases.** São 18, agrupadas em três objetivos intermediários (§3.1):
  - **In**: Reconnaissance, Resource Development, Delivery, Social Engineering, Exploitation, Persistence, Defense Evasion, C&C.
  - **Through**: Pivoting, Discovery, Privilege Escalation, Execution, Credential Access, Lateral Movement.
  - **Out**: Collection, Exfiltration, Impact, Objectives.
- `[FATO]` **Não linearidade declarada.** As fases ocorrem na ordem "in which they typically, but not necessarily, occur" (§4.1). E "individual attack phases may be bypassed, occur more than once or occur out of sequence" (§5).
- `[FATO]` **Laços.**
  - In é "a loop": o atacante troca de tática até conseguir o foothold (§3.2).
  - Through é "a loop until the required access to critical assets is obtained", repetido por segmento de rede (§3.3).
  - Out pode ser "continuously or periodically", também um laço (§3.4).
- `[FATO]` **Kill chain por ataque e por ator.** Há uma kill chain *attack specific*, com fases "in the right order as observed", e uma *actor specific*, que é o subconjunto da UKC observado no repertório de um ator (§4.1).
- `[FATO]` **Regra de colapso.** Atividades entrelaçadas viram a fase mais específica. Exploitation usada para Execution só para obter Privilege Escalation "can all be described as Privilege Escalation" (nota 1 do §3.1).
- `[FATO]` **Renomeações.** Weaponization virou Resource Development (ATT&CK v8) e Target Manipulation virou Impact (ATT&CK v4) (nota 2 do §3.1).
- `[INFERÊNCIA]` A UKC é um **vocabulário de fases com semântica de laço**, não um modelo de dados. Não tem campo de confiança, de evidência nem de lacuna. A regra de colapso da nota 1 perde informação: três técnicas viram uma fase. Ela conflita com a exigência da diretiva de preservar cada etapa com evidência própria.

### 3.3 MITRE ATT&CK (Enterprise, conteúdo v20.1)

Fontes: https://attack.mitre.org/tactics/enterprise/ e o *Design and Philosophy* (2020), https://attack.mitre.org/docs/ATTACK_Design_and_Philosophy_March_2020.pdf

- `[FATO]` **Táticas são tags.** "Tactics represent the 'why'", e uma técnica é "associated or tagged with one or more tactic categories depending on the different results that can be achieved" (*Design and Philosophy* §3.3). Na tabela de dados, "(sub-)Techniques can be used to perform one or multiple tactics" (§4.1).
- `[FATO]` **Ordem.** A página de táticas não afirma ordem. O *Design and Philosophy* separa ATT&CK dos "adversary lifecycles" como a CKC, que servem para processos de alto nível. Esses modelos "are not effective at conveying [...] how one action relates to another" (§4.1.3). O ATT&CK também não traz essa relação: ele não modela sequência.
- `[FATO]` **Táticas na v20.1.** São 15. **Defense Evasion não existe mais**:
  - `TA0005` agora se chama **Stealth** ("hide and conceal their actions, appearing as normal behavior"; criada em 2018-10-17, modificada em 2026-05-12);
  - `TA0112` **Defense Impairment** ("break security mechanisms, pipelines, and tooling so defenders can't see or trust what's happening") foi criada em 2026-04-14.
  - `[INFERÊNCIA]` Defense Evasion foi dividida em duas. A página não diz isso explicitamente.
- `[FATO]` **Multitática.** T1078 Valid Accounts está em Stealth, Persistence, Privilege Escalation e Initial Access. T1055 Process Injection está em Stealth e Privilege Escalation. T1090 Proxy, incluindo T1090.001 Internal Proxy, está só em Command and Control (páginas das técnicas, v20.1).
- `[FATO]` **Guia de mapeamento da CISA** (jan/2023), https://www.cisa.gov/sites/default/files/2023-01/Best%20Practices%20for%20MITRE%20ATTCK%20Mapping.pdf:
  - "If there is insufficient detail to identify an applicable technique, analysts will be limited to mapping to the tactic level".
  - Erros catalogados: "Leaping to Conclusions. Prematurely deciding on a mapping based on insufficient evidence", com o exemplo de portas 80/443 mapeadas para T1071.001 sem confirmar HTTP; e "Missed Opportunities", com o exemplo de VPN externa que implica T1078 só se houver evidência de credencial legítima.
  - Vieses de relatório, incluindo "Visibility bias".
  - E: "Note gaps in intelligence and why they occur [...] make defenders aware that the mapping is not complete".
- `[INFERÊNCIA]` O ATT&CK dá **o porquê** de cada passo, nunca **a posição** dele.
  - Uma técnica com quatro táticas exige que o harness escolha a tática pela finalidade observada naquele passo, como pede a CISA, e registre a escolha.
  - Como a v20 renomeou e dividiu uma tática, qualquer mapeamento guardado precisa registrar a versão do ATT&CK.

### 3.4 Diamond Model e activity threads (Caltagirone, Pendergast e Betz, 2013)

Fonte: DTIC ADA586960. Li a cópia do Wayback Machine do PDF original em activeresponse.org.

- `[FATO]` **Evento com lacunas.**
  - O evento é a unidade, e "most features are expected to be unknown and completed only after the initial discovery" (§4, p. 8).
  - Cada feature, core ou meta, tem "an associated confidence value". O valor é "left purposefully undefined" e pode ser "itemized as a sub-tuple", por exemplo como confiança da conclusão analítica junto com a acurácia da fonte (p. 8).
  - "Any empty features are now identified knowledge gaps which should encourage additional pivoting" (p. 10).
- `[FATO]` **Resultado.** O resultado pode ser documentado como "⟨Success, Failure, Unknown⟩" (§4.5.3, p. 16).
- `[FATO]` **Fases.**
  - O Axioma 4 diz que toda atividade tem duas ou mais fases executadas "in succession" (p. 15).
  - Mas "there has been no consensus or evidence that there exists a set of phases satisfying the characterization of all malicious activity". O usuário pode definir "non-essential phases" (p. 16).
  - A fase de cada evento "is not essential to maintain knowledge and correlate events" (nota 7).
- `[FATO]` **Activity thread.** É "a directed phase-ordered graph where each vertex is an event and the arcs [...] identify causal relationships" (§8, p. 30).
  - Cada arco leva a 4-tupla **⟨Confidence, And/Or, Hypothetical/Actual, Provides⟩** (p. 35):
    - *Confidence* é a confiança "in the existence of a causal relationship";
    - *And/Or* diz se o caminho é necessário ou alternativo;
    - *Hypothetical/Actual* "distinguishes a hypothesized arc from an actual arc [...] supported by evidence";
    - *Provides* é o recurso que x fornece a y.
  - Na Tabela 2, o arco A é "Low / And / Actual". O arco I é "Low / And / Hypothesis", com "Access to email contact list" (p. 33).
- `[FATO]` **Aresta é causal, não temporal.** "arc(x, y) is defined if and only if the adversary successfully executed event y because of event x and event x directly preceded y" (p. 35).
- `[FATO]` **Não linearidade.**
  - "Phases can contain more than one event and arcs can even go 'backwards' to describe an iterative process" (p. 34).
  - Há vários arcos de entrada e de saída por evento (p. 35).
  - Threads "horizontais" ligam pares adversário–vítima: pivô e movimento lateral entre vítimas. Na Figura 6, o Thread3 tem "Adversary?", um adversário desconhecido.
- `[FATO]` **Lacuna e hipótese como procedimento** (§8.2, p. 37–38):
  - A *vertical correlation* serve para "identifying knowledge gaps, filling those gaps with new knowledge, and establishing causal relationships".
  - A organização por fase serve para achar lacunas "where activity should have occurred but no knowledge of such exists".
  - O método alternativo usa o meta-feature *resources*: "ask how the adversary is fulfilling the required resources for each event generating the necessary hypotheses".
  - As hipóteses são "documented in the activity thread and necessarily differentiated from other events", porque "more dangerously, [there is] the lack of differentiation between hypothesis and fact".
  - O evento 9 é hipotetizado porque nenhum evento observado fornece o endereço e o papel do alvo exigidos pelo evento 10. Ele é testável: "evidence can be gathered (e.g., host event logs) to determine if it occurred".
  - Para escolher entre hipóteses, o modelo sugere ponderação de evidência, ACH, navalha de Occam medida como "the number of resources an event requires and how many of those are fulfilled" (nota 19) e conservadorismo.
- `[FATO]` **Activity-attack graph.** "Attack graphs identify and enumerate paths an adversary could take while activity threads define the paths an adversary has taken". Sobrepor os dois "highlights attacker preferences alongside alternative paths" (§8.3, p. 39–40).
- `[FATO]` **Adversary process.** É um subgrafo "elastic", em que "other events can exist between them" na correspondência, ou "strict" (§8.1, p. 36). Serve para casar threads sem exigir ordem estrita.
- `[INFERÊNCIA]` De todos os modelos lidos, o Diamond é o que mais se aproxima da diretiva:
  - hipótese separada de fato **por aresta**;
  - aresta definida por causalidade, não por adjacência;
  - lacuna como estado nomeado, gerada por *requires/provides* em vez de preenchida;
  - possível (attack graph) separado de ocorrido (thread).

  Mas não tem formato de dados publicado nem referência a evidência por elemento: o "supported by evidence" é texto. E não distingue "não observado" de "não observável".

### 3.5 MITRE Attack Flow (CTID; schema STIX 2.0.0; Builder v4)

Fontes: https://github.com/center-for-threat-informed-defense/attack-flow, commit `5f904bb` de 2026-11-16, arquivos `docs/language.rst`, `docs/changelog.rst`, `docs/generation.rst` e `stix/attack-flow-schema-2.0.0.json`.

- `[FATO]` **Versões.**
  - O formato de dados continua sendo o schema STIX 2.0.0.
  - O Builder v3.0 (julho de 2025) trouxe o formato de arquivo `.afb` v3 e importação de STIX. A v3.2 (maio de 2026) atualizou para ATT&CK 19.1.
  - A v4.0 trouxe "AI-assisted flow generation", tags, mitigação e detecção, e as vistas presentation, treemap, tactic table, timeline, matrix e IOC table (`changelog.rst`).
  - Os objetos `x-detection` e `x-mitigation` são customizados (`language.rst`).
- `[FATO]` **Semântica da seta: dependência de efeito.**
  - "When one action is chained to another, the latter depends on the effects of the former, i.e. the second one can only execute when the first one completes successfully".
  - Enquanto a ação executa, o efeito é "indeterminate".
  - Uma *condition* "always selects one path", `on_true_refs` ou `on_false_refs`. Um *operator* AND/OR "joins multiple attack paths together by aggregating multiple effects" (§Effects).
  - A `attack-condition` representa "some possible condition, outcome, or state that could occur". Sem `on_false_refs`, o fluxo para.
- `[FATO]` **Paralelismo e vários vetores.** Há `start_refs` múltiplos. `effect_refs` aceita lista, o que dá *fan-out*. O operador OR modela vetores alternativos e o AND modela pré-condições conjuntas (`language.rst`).
- `[FATO]` **Confiança por objeto.** A `confidence` é "STIX common property that establishes the confidence in the correctness of the data in a particular object, e.g. in a particular attack-action".
  - A escala é: Speculation (0), "purely speculative or hypothetical, e.g. the author imagines a what-if scenario"; Very Doubtful (1–20); Doubtful (21–40); Even Odds (41–60); Probable (61–80); Very Probable (81–99); Certainty (100) (§Confidence).
  - A doc reconhece que "it is often difficult or impossible to estimate confidence to that level of precision".
- `[FATO]` **Fontes por ação.** `external_references` vai no flow ou "on attack-action objects for fine-grained sourcing". `execution_start` e `execution_end` são opcionais (`language.rst`).
- `[FATO]` **Geração por IA.**
  - O fluxo gerado marca cada objeto com Confidence "AI Generated" até validação item por item.
  - O prompt oficial para chat pede:
    - "a conservative, evidence-based approach";
    - "Only infer tactics, techniques, branching, or relationships when the report strongly supports them; inferred content should be lower confidence than explicit evidence";
    - "Use verbatim source excerpts for action descriptions";
    - "Preserve source-grounded branching with attack-condition/attack-operator objects when explicit" (`generation.rst`).
- `[INFERÊNCIA]` O Attack Flow representa bem ramos, paralelismo e alternativas, mas tem limites:
  - O estado epistêmico se reduz a **um número** de confiança. Não há flag observado × hipótese por aresta como no Diamond: a seta nem é objeto, é uma referência.
  - Não há "não observado" nem "lacuna".
  - A `attack-condition` expressa o *possível* do ponto de vista do atacante ("could occur"), não a incerteza do analista.
  - Repetição de etapa só se modela duplicando ações: não há laço.
  - Serve como **vista exportada** de um grafo mais rico, não como formato de trabalho.

### 3.6 STIX 2.1 (OASIS, núcleo)

Fonte: https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html

Só o delta sobre a T6:
- `[FATO]` "Observed Data is not an intelligence assertion, it is simply the raw information without any context for what it means" (§4.14). Por outro lado, "A Sighting denotes the belief that something in CTI [...] was seen". A *evidência* de um sighting é o `observed-data` (§5.2, §4.14).
- `[FATO]` **Quem viu.** "Omitting the where_sighted_refs property does not imply that the sighting was seen by the object creator" (§5.2). Quem viu é dado explícito, não suposição.
- `[FATO]` **Relações.** As genéricas são `derived-from`, `duplicate-of` e `related-to` ("non-specific relationship [...] when none of the other predefined relationships are appropriate") (§3.7). O núcleo **não tem relação causal nem de precedência** entre ações. Por isso o Attack Flow existe como extensão.
- `[FATO]` **Grouping.** Ele "explicitly asserts that the referenced STIX Objects have a shared context" e "might represent a set of data that, in time, given sufficient analysis, would mature to convey an incident". O contexto `suspicious-activity` está no vocabulário (§4.4, §10.6).
- `[FATO]` **Confiança.** "If the confidence property is not present, then the confidence of the content is unspecified" (§3.2).
  - O Apêndice A mapeia 0–100 para várias escalas, entre elas a "DNI Scale [ICD 203]": Almost No Chance 0–9, Very Unlikely 10–19, Unlikely 20–39, Roughly Even 40–59, Likely 60–79, Very Likely 80–89, Almost Certain 90–100.
  - O ICD 203 fixa outras faixas: 01–05, 05–20, 20–45, 45–55, 55–80, 80–95 e 95–99% (§D.6.e.(2)(a); ver §3.8 deste documento).
- `[INFERÊNCIA]` O STIX usa **um só eixo** (`confidence`) e o mapeia para termos de *probabilidade* do ICD 203. O ICD 203 proíbe combinar "confidence level" e "degree of likelihood" na mesma frase (§D.6.e.(2)(b)). As faixas do Apêndice A também não coincidem com as do ICD 203. Para o ticket #3, sobre o vocabulário de confiança, isso pesa contra adotar a `confidence` do STIX como o único eixo.

### 3.7 STIX Incident Core Extension 2.1 (rascunho, 2025-03-07)

Fonte: https://oasis-open.github.io/cti-stix-common-objects/Incident_Extension_Suite.html. É extensão do repositório *common objects*, não parte do padrão 2.1.

- `[FATO]` **Objetos.**
  - `event` tem `status` obrigatório, `start_time`/`end_time` com `*_fidelity`, `goal`, `sighting_refs`, `next_event_refs` e `changed_objects`.
  - `task` tem `outcome`.
  - `impact` tem sete subtipos.
  - O incidente leva `determination` e `investigation_status`.
- `[FATO]` **Estado do evento** (`event-status-enum`):
  - `ongoing`;
  - `occurred`;
  - `not-occurred` ("did not take place, but it was previously expected to");
  - `pending` ("not yet been started or observed, but it is projected [...] any time or sequence values for pending activities should be treated as an estimation or projection");
  - `undetermined` ("has not been determined or is not shareable").
- `[FATO]` **Paralelismo.** Em `next_event_refs`, "There can be more than one if they take place in parallel". O `goal` é "The assumed goal". Quando `start_time` falta, "it is assumed to be unknown". A fidelidade do timestamp vai de `second` a `year`.
- `[FATO]` **Determinação do incidente:** `blocked`, `confirmed`, `failed-attempt`, `false-positive` e `suspected`. "The value of this property SHOULD be suspected until enough information is available to provide a well researched result".
- `[FATO]` **Perda de confidencialidade:** `confirmed-loss`, `contained`, `exploited-loss`, `suspected-loss`, `unknown` e `none`. O `none` vale "not compromised **based on the investigation that was performed**". Na integridade, `none` é "There is **no evidence** of destruction or modification" e `unknown` é "It is unknown if [...] has occurred".
- `[FATO]` **Vocabulário de tipo de evento.** O `event-type-ov` inclui `insufficient-data` ("Not enough data is available to assess this event"), `failed` e pares sucesso/tentativa (`exploit` / `exploit-attempt`).
- `[INFERÊNCIA]` É o padrão público mais próximo dos onze estados da diretiva: separa ocorrido, projetado, não ocorrido e indeterminado, e amarra a negação à investigação feita. Os limites:
  - `undetermined` mistura "não determinado" com "não compartilhável";
  - não há "não observável" nem "lacuna de telemetria";
  - a aresta `next_event_refs` não tem tipo (causal ou temporal) nem confiança própria;
  - é rascunho.

### 3.8 ICD 203, Analytic Standards (DNI, 2015, emendado em 2022)

Fonte: https://www.dni.gov/files/documents/ICD/ICD-203.pdf. Li a cópia do Wayback.

- `[FATO]` **Separar informação de premissa e julgamento.** "Clearly distinguish statements that convey underlying intelligence information [...] from statements that convey assumptions or judgments". As premissas devem ser explícitas "when they serve as the linchpin of an argument or when they bridge key information gaps". Os produtos devem "explain the implications for judgments if assumptions prove to be incorrect" (§D.6.e.(3)).
- `[FATO]` **Alternativas.** "Identify and assess plausible alternative hypotheses" e "indicators that, if detected, would affect the likelihood of identified alternatives" (§D.6.e.(4)).
- `[FATO]` **Incerteza.** O produto deve "note causes of uncertainty (e.g., type, currency, and amount of information, knowledge gaps [...])". Há sete termos de probabilidade com faixas. Confiança e probabilidade não se combinam na mesma frase (§D.6.e.(2)(a)–(b)).
- `[INFERÊNCIA]` O ICD 203 dá a regra para o caso exato da etapa ausente: a premissa que **atravessa uma lacuna** tem de ser explícita, com a implicação de estar errada. É o equivalente analítico do "Hypothetical" do Diamond.

### 3.9 Outros formatos lidos

- **VERIS 1.4.0** (https://github.com/vz-risk/veris, `verisc.json`, commit `dba30b0` de 2026-10-14):
  - `[FATO]` O registro é agregado por incidente (actor, action, asset, attribute) e **não tem sequência de eventos**.
  - `[FATO]` A `timeline` guarda durações (`compromise`, `exfiltration`, `discovery`, `containment`), cada uma com unidade em {Seconds … Years, `Never`, `NA`, `Unknown`}.
  - `[FATO]` A `confidence` do incidente fica em {High, Medium, Low, None}. Há 63 enumerações com o valor `Unknown`, e o campo `discovery_method` existe.
  - `[INFERÊNCIA]` Bom modelo de "desconhecido" como valor de primeira classe em todo campo, inclusive na timeline. Inútil como grafo.
- **Timesketch** (https://timesketch.org/guides/user/import-from-json-csv/):
  - `[FATO]` Os campos obrigatórios de um evento de timeline são `message`, `datetime` e `timestamp_desc`, este último um "String explaining what type of timestamp it is", por exemplo `file created`.
  - `[INFERÊNCIA]` O `timestamp_desc` lembra que um evento tem vários tempos de semânticas diferentes (criado, modificado, logado). Sem ele, a ordem de uma timeline mistura relógios. Confiança e causalidade estão fora do formato.
- **BloodHound / OpenGraph** (https://bloodhound.specterops.io/resources/edges/overview.md):
  - `[DOC]` A aresta é uma relação cuja direção "always indicates the direction of attack or privilege", e cada tipo de aresta declara se é *traversable* para o cálculo de caminho.
  - `[INFERÊNCIA]` O BloodHound representa caminhos **possíveis** de privilégio, não atividade observada. É o "attack graph" do Diamond (§3.4) e a base natural do *blast radius potencial*, que a diretiva separa do observado.
- **MISP** (https://github.com/MISP/misp-taxonomies, `estimative-language/machinetag.json`, versão 5):
  - `[FATO]` A taxonomia `estimative-language` tem **dois predicados separados**:
    - `likelihood-probability`, com sete valores de `almost-no-chance` (0) a `almost-certain` (95);
    - `confidence-in-analytic-judgment`, com `low` (0), `moderate` (55) e `high` (95).
  - `[EXTERNO]` As "Analyst Data" (notes, opinions e relationships entre elementos) entraram na 2.4.186 (2024-03-06) e são convertidas para STIX `note`/`opinion` pelo misp-stix desde 2025-02 (https://www.misp-project.org/2024/03/06/MISP.2.4.186.released.html).
  - `[INFERÊNCIA]` No registro oficial do harness, o MISP já separa probabilidade e confiança como pede o ICD 203. O STIX não separa.

## 4. Não linearidade: comparação

| Modelo | Ramos | Paralelismo | Repetição | Vários vetores | Várias entidades | Ordem |
|---|---|---|---|---|---|---|
| CKC | não | não | não, só entre intrusões | não, a campanha liga intrusões | não | fixa e obrigatória `[FATO]` §3.2 |
| UKC | implícito | não modelado | **laços In, Through e Out** `[FATO]` | troca de tática no laço In | não modelado | "typically, but not necessarily"; fases puladas, repetidas e fora de ordem `[FATO]` |
| ATT&CK | n/a | n/a | n/a | n/a | n/a | **nenhuma**: tática é tag `[FATO]` |
| Diamond | arcos múltiplos, AND/OR | vários arcos por evento | arcos "backwards" e vários eventos por fase `[FATO]` | OR = rota alternativa | threads verticais por vítima e horizontais entre vítimas | por fase, mas fase não essencial; arco = causal e direto `[FATO]` |
| Attack Flow | `attack-condition` true/false; OR | `start_refs` e `effect_refs` múltiplos | só duplicando a ação `[INFERÊNCIA]` | vários `start_refs`, OR | `attack-asset` | dependência de efeito `[FATO]` |
| STIX núcleo | — | — | `count` e `number_observed` | — | relações entre SDOs | sem precedência `[FATO]` |
| STIX Incident ext. | — | `next_event_refs` "in parallel" `[FATO]` | eventos distintos | — | `changed_objects`, `impact` | `next_event_refs` sem tipo |

`[INFERÊNCIA]` Só o Diamond e o Attack Flow são grafos de verdade, e eles são complementares:
- o Diamond carrega o estado epistêmico na aresta;
- o Attack Flow tem formato validável e lógica AND/OR/condição.

A UKC dá a semântica de laço que nenhum dos dois expressa. O ATT&CK é ortogonal: rotula o porquê de cada nó.

## 5. Estado epistêmico: os onze estados da diretiva contra os modelos

| Estado (diretiva §1) | Quem o representa, e como | Lacuna |
|---|---|---|
| Evento observado | STIX `observed-data` ("not an intelligence assertion"); Diamond evento "Actual"; Incident `event.status = occurred` + `sighting_refs` `[FATO]` | — |
| Relação comprovada | Diamond arco "Actual", "supported by evidence", + confiança; Attack Flow seta + `confidence` alta `[FATO]` | nenhum padrão exige o **mecanismo** (linhagem, sessão) como campo `[INFERÊNCIA]` |
| Correlação temporal | **ninguém** como tipo. O Diamond a exclui da aresta (arco exige "because of") `[FATO]` | ausente em todos |
| Correlação entre entidades | STIX `related-to`; Diamond *horizontal correlation*; correlações do MISP `[FATO]` | sem distinção entre "mesma entidade" e "entidade relacionada" |
| Inferência analítica | STIX `note`/`opinion`; ICD 203 "judgment"; Diamond confiança < alta `[FATO]` | — |
| Hipótese | Diamond evento e arco "Hypothesis" `[FATO]`; Attack Flow `confidence = 0` "Speculation" `[FATO]`; Incident `pending` (projetado) `[FATO]`; ICD 203 alternativas | só o Diamond a separa **por aresta** |
| Atividade suspeita | STIX `grouping` com contexto `suspicious-activity`; Incident `determination = suspected` `[FATO]` | nível de incidente, não de passo |
| Atividade não observada | Diamond *knowledge gap* (feature ou fase vazia) `[FATO]`; Incident `undetermined`; VERIS `Unknown`; Navigator *unscored* (T6) | nenhum diz **por que** não foi observada |
| Atividade não observável | **ninguém** como estado. A CISA pede "note gaps [...] and why they occur" `[FATO]` | ausente em todos |
| Lacuna de telemetria | **ninguém** nestes modelos. O DeTT&CT (T6) cobre a cobertura, não o passo | ausente em todos |
| Conclusão inconclusiva | Incident `undetermined` e `event-type insufficient-data`; Diamond resultado `Unknown`; VERIS `Unknown` `[FATO]` | — |
| (extra) não ocorreu | Incident `not-occurred`; `none` "based on the investigation that was performed" / "no evidence" `[FATO]` | — |

`[INFERÊNCIA]` Três dos onze estados não têm representação em nenhum modelo público lido: correlação temporal como tipo de aresta, não observável e lacuna de telemetria. Os três são justamente os que separam "não vimos" de "não aconteceu". Para modelá-los, o harness não tem padrão para adotar, e o terreno é a consciência de telemetria (C12, #36). O modelo de confiança também diverge:
- o Diamond deixa a confiança indefinida, mas a decompõe em fonte × conclusão;
- o STIX e o Attack Flow usam um único número de 0 a 100;
- o MISP e o ICD 203 separam probabilidade e confiança.

## 6. Formatos estruturados e o que preservam

| Artefato da diretiva §2 | Formato público | Evidência | Confiança | Alternativas | Lacuna |
|---|---|---|---|---|---|
| Cadeia ou attack path observado | Attack Flow 2.0 (STIX) | `external_references` por ação; `command_ref` → Process SCO | `confidence` por objeto, escala de 7 termos | OR, `attack-condition` | não |
| Grafo com hipótese e lacuna | Diamond activity thread (sem formato de dados) | texto | 4-tupla no arco; confiança por feature | AND/OR; Hypothesis | *knowledge gap* nomeado |
| Caminho possível / blast radius potencial | BloodHound OpenGraph; activity-attack graph do Diamond | n/a: modela privilégio | n/a | todos os caminhos possíveis | n/a |
| Grafo de entidades e evidências | STIX bundle (SDO + SCO + SRO + `sighting`/`observed-data`) | `observed-data` como evidência do `sighting` | `confidence` única | `opinion` | não |
| Timeline de incidente | STIX Incident ext. (`event`, `next_event_refs`) | `sighting_refs` | só no nível de objeto | `pending` / `not-occurred` | `undetermined`, fidelidade do tempo |
| Timeline forense | Timesketch / Plaso (`datetime`, `timestamp_desc`, `message`) | o próprio evento | não | não | não |
| Matriz ATT&CK | Navigator v4.5 (T6) | `metadata`/`links` | `score` | não | *unscored* |
| Registro agregado de incidente | VERIS 1.4 | não | High/Medium/Low/None | não | `Unknown` em 63 enums |
| Narrativa | sem formato padrão. O DFIR Report usa seção por tática (T6 R9-05) | prosa | prosa | prosa | prosa |

`[INFERÊNCIA]` Nenhum formato público junta grafo, estado epistêmico por aresta e referência a evidência por elemento. Os mais ricos em semântica (Diamond) não têm formato. Os que têm formato (Attack Flow, STIX) reduzem a epistemologia a um número. Isso favorece, para o #37, um contrato interno do harness do qual Attack Flow, Navigator, Mermaid e timeline sejam **vistas exportadas**, como a T6 §3.4 já sugeria para a visualização.

## 7. As dezesseis fases da diretiva contra UKC, ATT&CK v20.1 e CKC

| Fase (diretiva) | UKC (nº) | ATT&CK v20.1 | CKC | Ambiguidade |
|---|---|---|---|---|
| Reconhecimento | Reconnaissance (1) | TA0043 Reconnaissance | Reconnaissance | Quase sempre fora da telemetria interna. Só fontes externas veem `[INFERÊNCIA]` |
| Preparação / infra adversária | Resource Development (2) | TA0042 Resource Development | Weaponization (parcial) | A Weaponization da CKC é acoplar payload, não montar infraestrutura `[FATO]` §3.2. A infra observável é da fronteira externa (C10) `[INFERÊNCIA]` |
| Vetor de entrada | Delivery (3), Social Engineering (4) | **sem tática**: é a técnica dentro de TA0001 (ex.: phishing) | Delivery | O vetor é atributo da técnica de acesso inicial, não fase. O ATT&CK funde vetor e acesso `[INFERÊNCIA]` |
| Acesso inicial | **sem fase**: In = Delivery + Social Engineering + Exploitation | TA0001 Initial Access | Exploitation / Installation | T1078 Valid Accounts está em 4 táticas `[FATO]`. Conta válida pode ser acesso inicial, persistência, privesc ou Stealth |
| Execução | Exploitation (5) no In; Execution (12) no Through | TA0002 Execution | Exploitation | A UKC põe Execution só no Through e colapsa exploração + execução + privesc na mais específica `[FATO]` nota 1 |
| Pós-exploração | Through + Out (agrupamento) | **sem tática** | Actions on Objectives | É agrupamento, não fase. Não deveria ser nó do grafo `[INFERÊNCIA]` |
| Persistência | Persistence (6) | TA0003 Persistence | Installation | — |
| Elevação de privilégio | Privilege Escalation (11) | TA0004 Privilege Escalation | — | T1055 está em Stealth e Privilege Escalation `[FATO]`. A CISA manda escolher a tática pela finalidade `[FATO]` |
| Evasão | Defense Evasion (7) | **TA0005 Stealth + TA0112 Defense Impairment** | — | A v20 dividiu a tática `[FATO]`/`[INFERÊNCIA]` §3.3. Mapeamentos antigos para "Defense Evasion" precisam de reclassificação. Defense Impairment (quebrar telemetria) **é também causa de lacuna de observação** `[INFERÊNCIA]` |
| Acesso a credenciais | Credential Access (13) | TA0006 | — | — |
| Descoberta | Discovery (10) | TA0007 | — | — |
| Movimento lateral | Lateral Movement (14); Pivoting (9) | TA0008; pivô por túnel = T1090.001 em **C2** `[FATO]` | Actions on Objectives `[FATO]` | O Pivoting da UKC não tem tática ATT&CK. No CKC, o lateral é "ação no objetivo" |
| Coleta | Collection (15) | TA0009 | Actions on Objectives | — |
| C2 | C&C (8), no **In** | TA0011 | C2 | Na UKC o C2 pertence ao foothold. No ATT&CK ele perpassa a intrusão |
| Exfiltração | Exfiltration (16) | TA0010 | Actions on Objectives | — |
| Impacto | Impact (17); Objectives (18) | TA0040 | Actions on Objectives | A CISA cita a confusão Impact × indicator removal (T1485 × T1070.004) `[FATO]`. O Objectives da UKC não tem equivalente no ATT&CK |

`[INFERÊNCIA]` Das dezesseis fases, doze mapeiam 1:1 para tática do ATT&CK. Quatro não mapeiam:
- **vetor de entrada:** atributo de técnica;
- **pós-exploração:** agrupamento;
- **preparação/infra:** observável quase só de fora;
- **evasão:** agora são duas táticas.

E há duas fontes de ambiguidade estrutural:
- técnicas multitática, que forçam escolher a tática por passo e com justificativa;
- a regra de colapso da UKC, que conflita com a preservação por etapa.

A ordem da tabela não é a ordem de um ataque: a UKC e o Diamond afirmam que fases são puladas, repetidas e voltam.

## 8. Narrativa e reconstrução por LLM: riscos e mitigações publicadas

Delta sobre a T2 (R5-02, R5-05 a R5-07):

**Riscos medidos**
- `[DOC]` **Kramer et al. (Google), SOUPS 2025.** São 18 analistas e 50 incidentes reais. O LLM sozinho produz resumos que "omit critical details in 35% of cases and/or inject factual inaccuracies in 42% of cases". Com o analista no laço, o resultado melhora. https://www.usenix.org/conference/soups2025/presentation/kramer
- `[FATO]` **DeepFaith (Phan, Nguyen e Bauschert), arXiv 2607.24348.** O relatório de incidente APT é gerado de campos tipados (estágio, timestamps-chave, subgrafo saliente). As afirmações são extraídas e casadas com os fatos, e o relatório é regenerado se F < 0,8.
  - Comparado ao LLM sem controle: fidelidade 0,68 → 0,92; afirmações sem suporte 0,32 → 0,08; consistência temporal 0,60 → 0,88. Esses números são do abstract, que conferi.
  - Na análise de 200 relatórios, os eventos alucinados caem de 21,4% para 6,1% e os erros temporais de 25,8% para 11,2%. Isso veio de leitura parcial do HTML por subagente.
  - O sistema não cita IDs de evidência nem se abstém. https://arxiv.org/abs/2607.24348
- `[FATO]` **CyberClear, arXiv 2609.32424.** É um benchmark de proveniência de cadeia APT.
  - O "Strict Judge" usa o maior prefixo correto K/N e penaliza U, as **ações sem suporte acrescentadas** (2N/(2N+U)). Um passo inventado quebra o prefixo.
  - Na ablação, tirar a memória de evidência leva o escore de 0,634 para 0,558.
  - A "execution validation" deles reexecuta técnicas em sandbox. É coleta **ativa** e não cabe nas regras de engajamento do harness. https://arxiv.org/abs/2609.32424
- `[FATO]` **"Stalled, Biased, and Confused" (Riddell et al.), FORGE '26, arXiv 2601.22208.** É do domínio de RCA em nuvem. É a única taxonomia lida que separa:
  - "temporal misordering" (RF-04);
  - "spurious causal attribution" (RF-05);
  - "fabricated evidence" (RF-01).

  Propõe "temporal ordering validators" e "evidence sufficiency checks", mas não os testa. https://arxiv.org/abs/2601.22208
- `[DOC]` **ANCHOR, arXiv 2609.36494.** Nomeia dois modos de falha sobre proveniência: "unsupported attack interpretations of routine activity" e evidência dispersa no tempo atribuída ao estágio errado. Como mitigação, usa baseline do normal e filas de evidência com fronteiras temporais. https://arxiv.org/abs/2609.36494
- `[FATO]` **AttackSeqBench, arXiv 2503.03170.** As perguntas "No" nascem da negação de preposições temporais ("before" vira "only after"). Responder "Não" exige vencer o "helpful-only bias".
  - O RAG frequentemente **piora**. Em 100 erros do GPT-4o com RAG, 32% vêm de dependência excessiva do conteúdo recuperado. https://arxiv.org/abs/2503.03170
- `[DOC]` **Mezzi, Massacci e Tuma, arXiv 2503.23175.** Em 350 relatórios completos de CTI, os LLMs são "inconsistent and overconfident". https://arxiv.org/abs/2503.23175

**Mitigações publicadas**
- `[FATO]` **Estágio ausente fica neutro, não preenchido: HOLMES**, IEEE S&P 2019, arXiv 1810.01594. Pré-LLM. "If no TTP occurs in stage i, we set S_i=1". Um cenário foi detectado "even when a critical APT step is missing (initial compromise)". A correlação é por "information flow and causality", não por timestamp. https://arxiv.org/abs/1810.01594
- `[FATO]` **Verificador separado do gerador: TTPrint**, arXiv 2605.25836. O verificador recebe só o trecho localizado e a definição oficial do ATT&CK. Sem a verificação, a precisão cai 26,6 pontos (82,15 → 55,55). https://arxiv.org/abs/2605.25836
- `[FATO]` **Grounding por identificador: OCR-APT**, arXiv 2510.15188, estendido do CCS 2025. Um IOC só é mantido se aparece no documento-fonte do subgrafo. Mas a validação cobre IOCs, **não passos nem arestas narradas**. https://arxiv.org/abs/2510.15188
- `[FATO]` **Esquema fechado: AttacKG+**, arXiv 2405.04753. Usa as táticas do MITRE e a ontologia STIX. A ordem temporal sai do texto reescrito pelo próprio LLM, **sem verificação**: é um contraexemplo. https://arxiv.org/abs/2405.04753
- `[DOC]` **Abstenção por limiar de consistência: Hammar, Alpcan e Lupu**, NOMS 2026, arXiv 2602.05279. Vale para planejamento de resposta, não para narrativa. https://arxiv.org/abs/2602.05279
- `[FATO]` **Confiança rebaixada até revisão humana: Attack Flow Builder v4** (§3.5). Tudo nasce "AI Generated". O prompt manda inferir só com suporte forte, com confiança menor que a do explícito, e usar trecho verbatim.
- `[FATO]` **Guidance oficial.**
  - O NIST AI 600-1 (2024) define confabulação e alerta para "confabulated logic or citations that purport to justify" uma resposta errada. Recomenda "Review and verify sources and citations in GAI system outputs" (MS-2.5-003). https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf
  - O application card do Microsoft Security Copilot admite "ungrounded content [...] unsupported conclusions" e declara citação de fonte e log de passos como mitigação, sem métrica pública. https://learn.microsoft.com/en-us/copilot/security/security-copilot-application-card
  - O agente de triagem do Google SecOps mostra "supporting data" e a timeline dos passos, sem aviso de acurácia. https://docs.cloud.google.com/chronicle/docs/secops/triage-agent

**O que a literatura não resolve** `[INFERÊNCIA]`
- Nenhum trabalho com LLM lido tem estado explícito "passo inferido / hipótese" separado de "observado". A separação existe no Diamond (2013), sem implementação.
- Não há benchmark de segurança que isole o erro *post hoc ergo propter hoc*. O RF-05 da Riddell et al. é o mais próximo, e é de outro domínio.
- Não há checagem automática de que a evidência citada sustenta **a aresta**, e não só o nó.
- Os verificadores costumam usar o mesmo modelo do gerador.
- A avaliação é quase toda sobre DARPA TC ou laboratório.

## 9. Implicações para o harness

Tudo nesta seção é `[INFERÊNCIA]`. A decisão é do #37.

1. **O contrato do grafo de intrusão não tem padrão pronto para adotar.** O mais próximo é uma combinação:
   - do Diamond: arco com ⟨confiança, AND/OR, hipótese/real, provê⟩, aresta só se causal e direta, lacuna nomeada, *possível* separado de *ocorrido*;
   - da STIX Incident ext.: estado do evento `occurred/pending/not-occurred/undetermined`, fidelidade do timestamp, negação amarrada à investigação feita;
   - do STIX núcleo: `observed-data` não é afirmação e `sighting` é crença;
   - do ICD 203: premissa que atravessa lacuna é explícita.

   Attack Flow, Navigator, Mermaid e timeline seriam vistas exportadas desse contrato.
2. **Estado epistêmico e confiança são dois campos.** Estado é *que tipo de afirmação é*: observado, relação comprovada, temporal, inferido, hipótese e outros. Confiança é *quanto se acredita*. Diamond, ICD 203 e MISP separam os dois; STIX e Attack Flow os fundem num número. Isso interessa ao #3.
3. **A aresta precisa de tipo de base.** O tipo diz se a aresta é mecanismo/causal (linhagem, sessão, *provides*), co-ocorrência temporal ou entidade compartilhada. Precisa também de referência a evidência. A proximidade temporal só gera aresta do tipo "correlação temporal" e nunca é promovida a causal sem mecanismo, que é a regra do C8 com a definição de arco do Diamond. Nenhum modelo público tem o tipo "temporal", então o harness o definiria.
4. **Lacuna sem preenchimento pelo mecanismo *requires/provides*** (Diamond §8.2; efeitos do Attack Flow). "O passo Y requer o recurso R e nenhum passo observado o provê" gera duas coisas:
   - (a) uma lacuna nomeada, com o dado que a fecharia;
   - (b) hipóteses de mecanismo com estado "hipótese".

   A regra de reconstrução para trás da CKC (§3.1) entra só como "necessário, não observado", nunca como passo concreto. No escore de uma cadeia, o estágio ausente fica neutro (HOLMES), não inferido.
5. **"Não observado" ≠ "não observável" ≠ "lacuna de telemetria"** precisa de base própria, que vem de C12/#36. Defense Impairment (TA0112) é ao mesmo tempo técnica adversária e causa de lacuna. Um nó desse tipo deveria poder rebaixar a força das ausências a jusante.
6. **Fase é tag múltipla e versionada, não posição.** Guardar a tática ATT&CK escolhida por passo, com justificativa de finalidade (CISA) e versão do ATT&CK (a v20 dividiu Defense Evasion). Usar a UKC só como vocabulário de laços e agrupamentos (In/Through/Out) e não aplicar a regra de colapso da nota 1. "Vetor de entrada" e "pós-exploração" seriam atributo e agrupamento, não nós.
7. **Possível × observado.** O activity-attack graph do Diamond e o BloodHound separam o caminho que o adversário *poderia* tomar do que *tomou*. O *blast radius potencial* da diretiva é o primeiro; o *escopo de comprometimento observado* é o segundo. Isso sugere duas perguntas com critérios de suficiência diferentes. É insumo para decidir se "escopo de comprometimento" continua composição de C7 + C8 + C12 + C14 ou vira capacidade.
8. **Composição ou capacidade.** Os modelos lidos não definem uma pergunta de "reconstrução de cadeia" que C7 (relações), C8 (sequência), C12 (visibilidade) e C14 (julgamento) não cubram. Cobrem, porém, dois procedimentos com critério de parada próprio:
   - a *vertical/horizontal correlation* do Diamond: fechar lacunas dentro de uma vítima e entre vítimas;
   - a classificação de cada entidade de fronteira como comprometida, não comprometida ou desconhecida, com base de visibilidade.

   É o ponto a decidir no #37.
9. **Narrativa por LLM.**
   - O gerador não escreve aresta sem referência a evidência.
   - Um verificador separado, com entrada restrita a evidência + definição, aceita ou rebaixa a aresta (TTPrint).
   - Todo conteúdo inferido nasce com estado "hipótese" e confiança abaixo da do explícito, até revisão (Attack Flow v4).
   - Mais RAG não substitui verificação (AttackSeqBench).
   - O teste de avaliação natural é o do CyberClear: penalizar passo sem suporte. A validação ativa dele fica fora.

## 10. Fontes e cobertura

| Fonte | Acesso | Cobertura |
|---|---|---|
| Hutchins, Cloppert, Amin, *Intelligence-Driven Computer Network Defense...* (Lockheed Martin, 2011) | https://www.lockheedmartin.com/content/dam/lockheed-martin/rms/documents/cyber/LM-White-Paper-Intel-Driven-Defense.pdf | §3.2–3.5 lidos |
| Pols, *The Unified Kill Chain* (white paper; PDF de 2023-02) | https://www.unifiedkillchain.com/assets/The-Unified-Kill-Chain.pdf | inteiro |
| MITRE ATT&CK Enterprise tactics, v20.1 | https://attack.mitre.org/tactics/enterprise/ ; TA0005, TA0112, T1078, T1055, T1090 | páginas resumidas por WebFetch |
| MITRE, *ATT&CK Design and Philosophy* (2020) | https://attack.mitre.org/docs/ATTACK_Design_and_Philosophy_March_2020.pdf | §3.3, §4.1 |
| CISA, *Best Practices for MITRE ATT&CK Mapping* (2023-01) | https://www.cisa.gov/sites/default/files/2023-01/Best%20Practices%20for%20MITRE%20ATTCK%20Mapping.pdf | passos 3–4, erros, vieses, ICS §3 |
| Caltagirone, Pendergast, Betz, *The Diamond Model of Intrusion Analysis* (2013) | DTIC ADA586960 (https://apps.dtic.mil/sti/pdfs/ADA586960.pdf, 403); lido em https://web.archive.org/web/2019id_/https://www.activeresponse.org/wp-content/uploads/2013/07/diamond.pdf | §4, §4.5, §8 inteiros |
| MITRE CTID Attack Flow | https://github.com/center-for-threat-informed-defense/attack-flow (commit `5f904bb`) | `language.rst`, `changelog.rst`, `generation.rst`, schema 2.0.0 |
| OASIS STIX 2.1 OS | https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html | §3.2, §3.7, §4.4, §4.14, §5.2, §10.6, Apêndice A |
| OASIS Incident Core Extension 2.1 (rascunho, 2025-03-07) | https://oasis-open.github.io/cti-stix-common-objects/Incident_Extension_Suite.html | §2.1–2.4, §4.4, §5 |
| ODNI, ICD 203 (2015, emendado em 2022) | https://www.dni.gov/files/documents/ICD/ICD-203.pdf (bloqueado); lido em https://web.archive.org/web/2024id_/https://www.dni.gov/files/documents/ICD/ICD-203.pdf | §D.6 inteiro |
| VERIS 1.4.0 | https://github.com/vz-risk/veris (commit `dba30b0`) | `verisc.json`, `verisc-enum.json` por script |
| Timesketch, import JSON/CSV | https://timesketch.org/guides/user/import-from-json-csv/ | página |
| BloodHound, edges overview | https://bloodhound.specterops.io/resources/edges/overview.md | página, `[DOC]` |
| MISP taxonomies, `estimative-language` v5 | https://github.com/MISP/misp-taxonomies | arquivo |
| Literatura LLM (§8) | links na própria seção | ver os rótulos por item. A leitura foi parcial e feita por subagente; os números de DeepFaith e Kramer et al. foram conferidos no abstract nesta sessão |

**Não coberto:**
- RapSheet (S&P 2020): o PDF não estava acessível, só resumo de busca.
- ATLAS (USENIX Sec 2021): só resumo de busca.
- Um paper específico de geração de Attack Flow por LLM com medida de alucinação: não encontrado.
- A Incident Extension v1.0: substituída pela 2.1.
- Grafos de proveniência e chaves de correlação em telemetria ficam para o #36.
