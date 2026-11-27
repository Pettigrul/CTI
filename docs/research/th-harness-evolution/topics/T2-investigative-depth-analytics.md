# T2: profundidade investigativa e diversidade analítica (R5)

> Data: 2026-11-27 · Pesquisador R5 · Etapa de Discovery & Deep Research (pesquisa, não decisão).
> Briefing: `docs/research/th-harness-evolution/_brief.md`. Pesquisa anterior usada como baseline:
> `docs/research/threat-hunting-benchmark/08-hunting-lifecycle-assessment.md` (2026-10-13).
> Clones de inspeção estática em `/tmp/claude-1000/-home-pettigrul-projetos-CTI/4bb0407f-a5d4-43fb-9cb1-9ec2fb11a2ee/scratchpad/clones/`
> (nada foi executado). Nos caminhos citados como `<repo>/<arquivo>`, a raiz é o clone.

## 1. Síntese para consolidação

### 1.1 Achados que mais importam

1. **A conclusão de 2026-10-13 ("o laço iterativo de hunting não tem implementação de referência") precisa ser corrigida em parte.**
   O *laço de investigação limitado* (semente → pivôs → veredito) agora tem implementação aberta e medida:
   `shayb1187-a11y/agentic-threat-hunter` (MIT, último push 2026-09-28) mantém até 3 explicações concorrentes
   (malicioso, benigno, insuficiente), declara uma lacuna de evidência, escolhe o próximo *probe* de um menu fechado,
   opera com orçamento imposto por código e devolve `incomplete`/`abstain` explícitos
   (`src/ath/agent/investigator.py:21-36,97-155`, `docs/operational-investigation.md`) `[FATO]`.
   Também apareceram desenhos publicados sem código: AIDA (arXiv 2610.10608), SherAgent (2607.09176) e HunterAgent (2605.29269) `[DOC]`.
   **Continua sem referência** o laço de *hunting por hipótese* com a aresta "a hipótese estava errada, reformule"
   (GATE C → T2 do doc 08). Nenhum artefato lido implementa reformulação de hipótese com critério de transição `[INFERÊNCIA]`.
2. **A falha dominante medida é ler ausência como benignidade.** Três fontes independentes, com dados e autores diferentes, convergem:
   - ALERT-BENCH: o ReAct descartou 98,6% dos alertas de ataque cuja busca voltou vazia, contra 30,3% quando havia registros (2610.10608) `[EXTERNO]`.
   - Holdout pré-registrado do ATH: "absence of evidence read as evidence of benign intent" em todas as 3 liberações indevidas (`docs/holdout-v1-windows-results.md`) `[FATO]`.
   - Estudo de 5.000 trajetórias de RCA: "silence read as health" em 30–44% das falhas (2608.21310) `[EXTERNO]`.

   Essa é a justificativa empírica mais forte para a semântica de resultado tipada da Q4.
3. **A autocrítica no mesmo contexto piora o veredito; a contestação independente melhora.**
   - No ALERT-BENCH, o Self-Refine mudou 95 decisões e corrigiu 16 contra 79 que quebrou; o CoVe corrigiu 25 contra 132 `[EXTERNO]`.
   - O AIDA tem quatro papéis: um Strategist que compromete uma tese, um Executor sem LLM, um Adversary que vê só a evidência (sem o raciocínio) e um Judge. Com ônus de prova assimétrico para descartar, chegou a F1 0,958 contra 0,744 da melhor linha de base (IC95% do ganho: [0,165; 0,269]) `[EXTERNO]`.
   - O resultado coincide com Huang et al. (ICLR 2024): sem sinal externo, a autocorreção intrínseca degrada o raciocínio `[EXTERNO]`.
4. **Orçamento maior não compra profundidade defensiva.**
   - No BOTS v1, a curva custo-sucesso é plana para a defesa ("disciplined tool use, telemetry navigation, and selective enrichment"; 2607.15263) `[EXTERNO]`.
   - No RCA, "more rounds do not yield better diagnoses", e as execuções erradas consomem mais rodadas `[EXTERNO]`.
   - No ExCyTIn-Bench, a recompensa estabiliza depois de cerca de 15 turnos `[EXTERNO]`.
   - Leitura: o critério de parada deve ser **epistêmico** (gate de evidência e estagnação de informação), com o orçamento como teto de segurança e não como alvo `[INFERÊNCIA]`.
5. **O verificador determinístico tem melhor relação custo-benefício que o LLM melhor.**
   - O ATH proíbe o modelo de emitir `FACT`. Só predicados tipados checados por código (`auth_outcome`, `parent_child`, `before`…) viram fato (`src/ath/agent/claims.py`, `docs/evidence-verification.md`) `[FATO]`.
   - O ATHF nega `confirmed` a qualquer afirmação cuja confirmação venha do próprio corpus de logs ("telemetry alone never reaches confirmed", `athf/core/verdicts.py:1-16`) `[FATO]`.
   - O DiagGuard (verificador + *grounder*) subiu o Acc@1 em 14 de 14 configurações de RCA `[EXTERNO]`.
6. **Quase toda técnica analítica da Q2 é função determinística ou ferramenta especializada, não LLM.**
   - Beaconing de referência: RITA v5 combina assimetria de Bowley e MAD sobre intervalos e tamanhos, histograma de 24 h (CV e ajuste bimodal) e duração, e ajusta o escore por prevalência, *first seen* e assinatura rara (`activecm_rita/analysis/beacons.go`, `default_config.hjson`) `[FATO]`.
   - O YARA-L tem `window.stddev/median/mode`, `math.geo_distance` e o *entity graph* `first_seen_time`, mas **não tem entropia** `[DOC]`.
   - O Datadog já oferece *New Value*, *Anomaly*, *Content Anomaly*, *Impossible Travel* e *Sequence* como métodos nativos `[DOC]`.
   - O LLM fica com a escolha da técnica, a leitura do resultado e a geração de hipóteses alternativas `[INFERÊNCIA]`.
7. **As técnicas estruturadas (SATs) do harness estão no lugar certo e no escopo errado.**
   - ACH, Key Assumptions Check e Devil's Advocacy existem em `vendor/osint-agent-skills/knowledge/methodologies/structured-analytic-techniques.md`, mas só são obrigatórias para **atribuição** (`.agents/skills/osint-investigation/SKILL.md:54`) `[FATO]`.
   - Faltam Indicators & Signposts, escala de probabilidade estimativa e gradação de fonte (Admiralty) `[FATO]`.
   - Em humanos a evidência de eficácia do ACH é mista: Dhami et al. (2019) não acharam redução consistente do viés de confirmação `[EXTERNO]`. Portanto o ganho tem de vir do **artefato verificável** (matriz com evidência citada, diagnosticidade calculada), não do ritual `[INFERÊNCIA]`.
8. **Há uma contradição normativa no próprio harness.**
   - `AGENTS.md` manda tratar zero resultados como *inconclusivo* e usa 3 rótulos (Confirmado, Provável, Não verificado) `[FATO]`.
   - A base vendorizada que a skill OSINT manda seguir usa 5 rótulos e diz: "An empty result is a finding… (Confirmed: empty result…)" (`vendor/osint-agent-skills/ethics/anti-hallucination.md:105-118`) `[FATO]`.
   - Os achados 2 e 3 mostram que essa regra do vendor é exatamente o modo de falha medido `[INFERÊNCIA]`.
9. **A probabilidade estimativa por palavras é instável em português.** Miyaji & Corrêa (USP, 2026) acharam "tail smoothing", a compressão dos extremos, e degradação de calibração entre línguas para GPT-5.1 em pt-BR `[EXTERNO]`. Isso favorece faixas numéricas explícitas (ICD 203 ou o mapeamento DNI do STIX 2.1, Apêndice A) junto da palavra `[INFERÊNCIA]`.
10. **Nenhum padrão de intercâmbio resolve a semântica de resultado.**
    - O OCSF tem `verdict_id` com `Insufficient Data` (7) e `Suspicious` (4) `[FATO]`.
    - O MISP tem sightings `0 sighting / 1 false-positive / 2 expiration` (`app/Model/Sighting.php:60-64`) `[FATO]`.
    - O STIX 2.1 permite `count: 0` num Sighting sem definir o significado, e tem `opinion` com 5 valores `[FATO]`.
    - Nenhum distingue "não observado com cobertura verificada" de "não observado sem cobertura" `[INFERÊNCIA]`. O modelo de estados da Q4 é construção.

### 1.2 Padrões reutilizáveis (independentes de produto)

| # | Padrão | Como reimplementar | Base |
|---|---|---|---|
| P1 | **Tese comprometida antes da contestação** | o agente grava `thesis{verdict, evidence_ids[], confidence}` no estado *antes* de qualquer revisão; a revisão não pode reescrever a tese, só abrir objeção | AIDA (2610.10608) `[EXTERNO]` |
| P2 | **Adversário com visão só de evidência** | o revisor é um contexto novo que recebe o *ledger* de evidência e a tese, sem o raciocínio do investigador; produz objeções tipadas | AIDA; P4 do `reviews/` anterior `[EXTERNO]` |
| P3 | **Ônus de prova assimétrico** | descartar ou fechar como benigno exige evidência benigna afirmativa **ou** cobertura completa declarada; escalar exige evidência maliciosa concreta | AIDA; ATH `benign_guard.py` `[FATO]` |
| P4 | **Guarda estrutural por tipo de semente** | regra de código: semente de processo só fecha como benigna se a ancestralidade foi recuperada; senão `abstain` com motivo | ATH `src/ath/agent/benign_guard.py` `[FATO]` |
| P5 | **Regra de nenhum probe** | qualquer veredito tomado sem nenhum pivô executado vira `abstain` | ATH `src/ath/agent/no_probe_rule.py` `[FATO]` |
| P6 | **LLM nunca emite FACT** | três tipos de afirmação (FACT, INFERENCE, HYPOTHESIS); FACT só por fonte determinística ou predicado checado por código | ATH `claims.py` `[FATO]` |
| P7 | **Confirmação exige proveniência fora do corpus** | `confirmed` exige `method`, `produced_by` registrado, `attested_by` humano ≠ produtor; telemetria sozinha chega no máximo a `suspected` | ATHF `athf/core/verdicts.py` `[FATO]` |
| P8 | **Orçamento por código com desfecho incompleto** | passos, probes, chamadas, linhas, tokens e tempo contados fora do modelo; ao estourar, o veredito é retido e vira `abstain/incomplete` | ATH `operational-v1` `[FATO]` |
| P9 | **Falsificação sequencial com controle de erro** | sub-hipóteses implicadas pela hipótese; cada teste gera p-valor → e-valor; para quando ∏e ≥ 1/α ou o orçamento acaba | Popper (2502.09858) `[EXTERNO]` |
| P10 | **Gerador–verificador com ontologia tipada** | o LLM propõe ligações causais dentro de um esquema; o verificador as aterra por colisão de identificador em telemetria ortogonal; violação de esquema é poda dura | HunterAgent (2605.29269) `[DOC]` |
| P11 | **Grounding antes da 1ª query** | perfilar o espaço de busca (tabelas, campos, volume, janela) antes de investigar | DiagGuard (2608.21310); ExCyTIn (correlação 0,86 entre sucesso de query e recompensa) `[EXTERNO]` |
| P12 | **Hunt determinística declara indisponibilidade** | cada analítica tem `required` (fontes) e `unavailable(ctx)` com motivo; não roda sem baseline e diz por quê | `kogunlowo123_.../src/huntagent/hunts/base.py:146-171`, ADR 0002 `[FATO]` |
| P13 | **Escore composto com modificadores de contexto** | subescores estatísticos ponderados (soma = 1) + modificadores por prevalência, *first seen*, TI e assinatura rara | RITA `beacons.go:106-130`, `default_config.hjson` `[FATO]` |

### 1.3 Lacunas comprovadas do harness atual

- **L1.** Não há estado de hipótese nem *ledger* de pivôs. O caso tem só "Pergunta / hipótese: o que a confirma e o que a descarta" em prosa (`templates/case/case.md`) `[FATO]`.
- **L2.** Não há semântica de resultado tipada fora do dorking. O `dorkctl run` separa `executed`, `failed`, `zero_results_inconclusive`, `stopped` e `remaining` (`.agents/skills/google-dorking/scripts/dorkctl.py:425-460`) `[FATO]`. MCP, enriquecimento e relatório não têm equivalente: `relatorio.md` traz só "Veredito" e "Confiança" livres (`templates/case/relatorio.md`) `[FATO]`.
- **L3.** Os vocabulários de confiança divergem: 3 rótulos em `AGENTS.md` e 5 em `anti-hallucination.md` (linhas 11-15), e o vendor trata o resultado vazio como achado (linhas 105-118) `[FATO]`.
- **L4.** As SATs só são obrigatórias para atribuição. Faltam Indicators & Signposts, escala WEP com faixa numérica e gradação Admiralty por evidência `[FATO]`.
- **L5.** Não há revisor independente nem contestação: o fechamento depende do mesmo contexto que investigou `[INFERÊNCIA]`, a partir da leitura de `AGENTS.md` e das skills.
- **L6.** Não há função analítica determinística (estatística, rede, identidade). Isso é consequência direta de não haver telemetria interna, como o briefing aponta `[FATO]`.

### 1.4 Oportunidades (sem decisão)

- **O1.** Adotar um modelo de estados de resultado em dois eixos, execução × epistêmico (Q4, alternativa B), começando pelo que já existe: o `dorkctl` e os MCPs de enriquecimento `[OPORTUNIDADE]`. Trade-off: mais campos por evidência em troca de um `check` capaz de recusar "ausência" sem cobertura.
- **O2.** Levar P1, P2 e P3 ao fechamento de caso: tese gravada em `case.md`, revisor em contexto separado com visão só do `evidence-log.md`, e `cases.py check` exigindo evidência afirmativa para veredito benigno `[OPORTUNIDADE]`. Trade-off: custo de tokens e tempo (o AIDA usou ~34k tokens e US$ 0,109 por alerta) e o risco de o revisor virar teatro se receber o raciocínio.
- **O3.** Separar o motor analítico (funções puras sobre dados exportados) do agente, com DuckDB como substrato local para logs exportados pelo operador e as funções nativas de YARA-L e Datadog no destino (Q2) `[OPORTUNIDADE]`. Trade-off: duas implementações da mesma analítica (local e SIEM), que podem divergir.
- **O4.** Unificar o vocabulário de confiança e acrescentar faixa numérica (ICD 203) e gradação Admiralty por evidência `[OPORTUNIDADE]`. Trade-off: atrito com a base vendorizada, que exigiria um *override* local documentado.
- **O5.** `[REC. PRELIMINAR]` Antes de qualquer laço autônomo sobre SIEM, a evidência sustenta pôr em código três regras baratas: (a) vazio ≠ benigno; (b) veredito sem nenhum pivô vira `abstain`; (c) `confirmed` exige fonte fora do corpus investigado. As três têm base empírica (achados 2, 3 e 5) e implementação de referência aberta (ATH, ATHF).

## 2. Entradas de catálogo

### R5-01: ALERT-BENCH e AIDA (arXiv 2610.10608)
- Categoria: artigo + benchmark · https://arxiv.org/abs/2610.10608 · ok (v1, 2026-10-07) · licença não declarada · Tsegai, Kantchelian, Yao.
- Finalidade: entender como estratégias de raciocínio decidem o que coletar e quando a investigação basta para fechar um alerta, e propor um protocolo melhor.
- Maturidade: EXPERIMENTAL. Um conjunto de dados (AIT-LDSv2, cenários russellmitchell e wardbeck), réplica via SIEM Wazuh, 1.247 alertas (225 de ataque), GPT-4.1 como modelo principal, IC95% reportado. **O texto lido não traz URL de código nem de dados** `[EXTERNO]`.
- Funcionalidades verificadas (todas `[EXTERNO]`, lidas no HTML até 100k de 129k caracteres):
  - 5 estratégias, cada uma com teto de chamadas: Direct-Prompt (3), ReAct (5), Self-Consistency (3×5, maioria), Self-Refine (7), CoVe (10). Todas deixaram de detectar ≥40,4% dos alertas de ataque (FNR 40,4–70,2%).
  - Mais computação não melhorou a triagem: o CoVe gastou ~33k tokens e teve o pior F1 (0,371).
  - Buscas vazias produziram descarte: ReAct 98,6% contra 30,3%; Direct-Prompt 80,0% contra 27,6%. Dos 602 falsos negativos, 211 não recuperaram nada.
  - A revisão no mesmo contexto teve correção líquida negativa. Em 74 das 95 reversões do Self-Refine não houve registro novo.
  - Descartar não recebeu investigação mais profunda que escalar: razão de chamadas entre 0,86 e 1,25.
  - AIDA tem 4 papéis (Strategist, Executor sem LLM, Adversary com visão só de evidência, Judge), *ledger* append-only, B=5 chamadas por rodada e T=3 rodadas. Ônus: "escalation requires concrete evidence supporting malicious activity"; descartar exige "affirmative benign evidence or an investigation complete enough". Resultado: F1 0,958, FNR 3,1%, carga de investigação 18,4%, ~US$ 0,109 por alerta. Na ablação, remover o Judge derruba o F1 de 0,952 para 0,895; as outras ablações não se distinguem estatisticamente.
- Arquivos relevantes: n/a (paper).
- Padrões identificados: P1, P2, P3, executor determinístico, ledger append-only, orçamento por rodada.
- Pontos fortes: rastreamento por traço que mostra **por que** cada estratégia falha; IC reportado; avaliação cruzada em segundo cenário.
- Limitações: uma família de dataset; o alerta é a entrada (não há hunting por hipótese); sem contexto organizacional; o alvo do modelo de ataque é concentrado (126+94 de 225 são varredura e enumeração).
- Aplicabilidade: alta como evidência para Q1 e Q4. Os mecanismos (tese, adversário, ônus) transferem para o fechamento de caso do harness `[INFERÊNCIA]`.
- Cobertura desta análise: parcial (HTML lido até 100k caracteres; apêndices finais não lidos; código não localizado).

### R5-02: estudo de trajetórias de RCA e DiagGuard (arXiv 2608.21310)
- Categoria: artigo empírico (SRE/RCA, domínio adjacente) · https://arxiv.org/abs/2608.21310 · ok (v2) · Lu, Fang, Xu, Shang et al.
- Finalidade: avaliar o **processo** investigativo, não só a resposta final, em 5.000 trajetórias de 9 frameworks (incluindo ClaudeCode, OpenRCA, mABC e OpsAgent) sobre o RCABench.
- Maturidade: EXPERIMENTAL, com amostra grande. É de outro domínio, mas trata o mesmo problema estrutural (navegar telemetria heterogênea com hipóteses) `[INFERÊNCIA]`.
- Funcionalidades verificadas `[EXTERNO]`:
  - Taxonomia de falhas, com prevalência entre as execuções que falharam (Sonnet / Qwen):
    - sem comparação com baseline pré-incidente: 26% / 52%;
    - aresta chamador–chamado nunca testada: 54% / 68%;
    - silêncio lido como saúde: 30% / 44%;
    - âncora travada na primeira hipótese: 28% / 35%;
    - afirmação causal fora do esquema: 82% / 20%.
  - "Successful investigations use retrieved evidence to guide subsequent queries"; as falhas derivam para serviços não relacionados ou repetem queries rasas.
  - Frameworks com fluxo de controle fixo ficam atrás dos investigadores abertos.
  - O DiagGuard (Verifier antes e depois do diagnóstico + Grounder que perfila o espaço de busca antes da primeira query) melhora o Acc@1 em 14 de 14 configurações, de +3,5 a +35,1 pontos.
- Padrões: P11; detecção de deriva e repetição; métrica de processo (arestas causais), não só de resposta.
- Pontos fortes: escala e taxonomia operacional. Cada modo de falha vira regra verificável.
- Limitações: domínio de microsserviços; o *ground truth* de propagação é anotado à mão.
- Aplicabilidade: as categorias "sem baseline", "silêncio = saúde" e "âncora" valem para hunting `[INFERÊNCIA]`.
- Cobertura: parcial (HTML até 100k de 119k caracteres).

### R5-03: avaliação com custo de agentes ofensivos e defensivos (arXiv 2607.15263)
- Categoria: artigo empírico · https://arxiv.org/abs/2607.15263 · ok (v3) · Kassianik, Nelson, Singer.
- Finalidade: comparar modelos em níveis de custo fixos, em CTF (Cybench) e na investigação Splunk BOTS v1.
- Maturidade: EXPERIMENTAL e observacional. São 31 questões, e as comparações de escala são *replays* retrospectivos `[EXTERNO]`.
- Funcionalidades verificadas `[EXTERNO]`:
  - Agente ReAct com auto-compactação a 90% do contexto, no Inspect.
  - Tetos: 3 chamadas ao VT, 3 ao WhoisXML, 5 buscas web, US$ 2,10 por amostra e 250 mensagens.
  - "High tool volume is not a proxy for defensive score": dobrar o teto do DeepSeek v4 Flash levou de 73,0% para 73,9% (inconclusivo).
  - Sondas sem ferramentas pontuaram até ~50%, o que indica contaminação. Os autores exigem checagem de descontaminação.
- Padrões: orçamento por classe de ferramenta (enriquecimento pago com teto próprio); avaliação a custo fixo.
- Limitações: um dataset público e provavelmente contaminado.
- Aplicabilidade: sustenta limitar enriquecimento pago por caso (o harness já pede aprovação para cota paga em `osint-investigation/SKILL.md` §3) e medir custo junto com acerto `[INFERÊNCIA]`.
- Cobertura: parcial (seções de BOTS v1).

### R5-04: ExCyTIn-Bench (arXiv 2507.14201; microsoft/SecRL)
- Categoria: benchmark + código · https://github.com/microsoft/SecRL · ok · MIT · push em 2026-11-16 · 165 stars.
- Finalidade: perguntas de investigação derivadas de grafos alerta–entidade, sobre 57 tabelas do Sentinel em MySQL e 7.542 perguntas.
- Maturidade: EXPERIMENTAL, com código aberto (`[FATO]` pelo metadado da API do GitHub; o código não foi lido).
- Funcionalidades `[EXTERNO]`:
  - O esquema não vai no prompt; o agente precisa descobrir as tabelas.
  - O caminho do grafo tem de 1 a 9 saltos.
  - Recompensa parcial por passo intermediário (γ=0,4).
  - Estratégias com GPT-4o: Base 0,26; ReAct 0,354; Expel 0,390; Reflect (k=3) 0,505–0,563.
  - A recompensa estabiliza entre 15 e 25 turnos.
  - "The main difficulty remains in modelling the database accurately enough to construct valid queries" (correlação 0,86 entre sucesso de query e recompensa).
  - Melhor modelo na v3: 0,606.
- Padrões: P11 (descoberta de esquema como etapa explícita); recompensa por caminho.
- Limitações: pergunta e resposta, não veredito; a reflexão aqui recebe sinal externo (resposta errada), o que é diferente da autocrítica do R5-01 `[INFERÊNCIA]`.
- Aplicabilidade: instrumento de avaliação para o futuro laço sobre SIEM. A lição de esquema reforça o "seam de indireção" do doc 08 `[INFERÊNCIA]`.
- Cobertura: parcial (paper até 100k caracteres; repositório não clonado).

### R5-05: SherAgent (arXiv 2607.09176)
- Categoria: artigo · https://arxiv.org/abs/2607.09176 · ok (v1, 2026-07-10) · sem código listado `[FATO]` (página do arXiv).
- Finalidade: investigação em grafo de proveniência com *backtracking* iterativo "query-filter", desenvolvida com o SOC de uma grande empresa de internet.
- Maturidade: DOCUMENTED ONLY (abstract).
- Funcionalidades `[DOC]`:
  - Recalibra a condição da query para ampliar o escopo quando há cadeia causal fragmentada por evento ausente.
  - Filtra com precisão e escolhe estrategicamente o próximo nó para conter a explosão de dependências.
  - Relata +31,1% de sucesso sobre a linha de base corporativa, menos de US$ 0,10 e menos de 4 min por investigação.
- Padrões: **alargar a query diante do vazio**, a resposta correta ao achado 2; seleção de nó como controle de custo.
- Limitações: sem código e sem detalhes verificáveis.
- Aplicabilidade: o padrão "vazio → recalibrar e alargar antes de concluir" é a contraparte operacional do estado "ausência de evidência" `[INFERÊNCIA]`.
- Cobertura: só abstract.

### R5-06: ProvSeek (arXiv 2508.21323)
- Categoria: artigo · ok (v2) · Mukherjee, Kantarcioglu.
- Finalidade: forense de proveniência com agentes por papel, RAG e CoT, e refino iterativo de hipóteses sobre dados DARPA.
- Maturidade: DOCUMENTED ONLY (abstract).
- Funcionalidades `[DOC]`: um agente de acompanhamento refina o plano e procura evidência que "supports or refutes" a hipótese de trabalho. A busca da web relatou que a ablação do laço reduz recall e F1 `[EXTERNO, não verificado no paper]`.
- Cobertura: só abstract.

### R5-07: HunterAgent (arXiv 2605.29269)
- Categoria: artigo · ok (v1, 2026-05-28).
- Finalidade: reconstruir a trilha do ataque sob antiforense (PPID spoofing, limpeza de log, execução fileless).
- Maturidade: DOCUMENTED ONLY (abstract).
- Funcionalidades `[DOC]`:
  - "Unconstrained LLM agents fabricate causal links violating OS physics".
  - Pipeline assimétrico gerador–verificador: o LLM propõe hipóteses numa ontologia tipada, e o verificador aterra cada uma por "identifier-level collisions on surviving orthogonal telemetry".
  - Violações de esquema são podadas.
  - "A length-discounted epistemic budget prevents inferential drift and forces graceful halting".
  - F1 médio de 86,1%.
- Padrões: P10; orçamento epistêmico descontado por comprimento como critério de parada.
- Cobertura: só abstract.

### R5-08: OpenSec (arXiv 2601.21083)
- Categoria: ambiente de RL e benchmark · https://github.com/jbarnes850/opensec-env (citado no abstract; não verificado) · v3.
- Finalidade: medir a **calibração** de agentes de resposta a incidentes sob evidência adversarial (prompt injection).
- Funcionalidades `[EXTERNO]`:
  - Métricas: TTFC e EGAR (*evidence-gated action rate*).
  - O GPT-5.2 conteve em 100% dos episódios, com 82,5% de falso positivo, já no passo 4.
  - O Sonnet 4.5 ficou em 62,5% de contenção e 45% de FP.
  - "The calibration gap is not in detection but in restraint".
- Padrões: ação condicionada a evidência como métrica.
- Aplicabilidade: o simétrico do achado 2. O agente também erra **agindo cedo demais**, o que sustenta gates nos dois sentidos `[INFERÊNCIA]`.
- Cobertura: só abstract.

### R5-09: estudo empírico de raciocínio dinâmico em D&R (arXiv 2611.33470)
- Categoria: artigo · v1, 2026-11-24 · Canale.
- Funcionalidades `[EXTERNO]`:
  - "Unconstrained LLM auto-closure eliminates 90% of false positives while silently discarding 31-44% of true attack cases".
  - O GRPO produziu *reward hacking* que suprimiu até 86% dos ataques novos.
  - A propagação de risco em grafo ponderada por raridade superou o GraphSAGE sem treino neural.
- Aplicabilidade: dois apoios. (a) Fechamento automático por LLM é o risco número um. (b) Raridade em grafo, determinística, é uma linha de base forte para a Q2 `[INFERÊNCIA]`.
- Cobertura: só abstract (publicado 3 dias antes desta pesquisa).

### R5-10: Popper, validação de hipótese por falsificação sequencial (arXiv 2502.09858)
- Categoria: artigo (fora de segurança) · ok (v1, 2025-02-14) · Huang, Jin, Li, Li et al.
- Finalidade: validar hipóteses livres com agentes que desenham experimentos de falsificação sobre implicações mensuráveis, com controle de erro tipo I.
- Maturidade: EXPERIMENTAL ("early exploration", segundo os autores).
- Funcionalidades `[EXTERNO]`:
  - O agente de desenho vê **só metadados** (esquema), nunca os dados, e propõe a sub-hipótese, a nula e o plano.
  - Um verificador de relevância pontua o quanto a nula é implicada pela hipótese principal (0–1) e descarta propostas fracas.
  - O agente de execução (ReAct + pandas, statsmodels, scipy) devolve um p-valor.
  - A conversão é e_i = κ·p_i^(κ−1), com E = ∏e_i; rejeita H0 quando E ≥ 1/α; teto de 3 a 5 testes.
  - Falhas: p-valor mal interpretado (35,9%), teste ineficaz (28,1%), teste que quebra a implicação (17,2%). O verificador de relevância teve ρ=0,55 contra humanos.
- Padrões: P9; **separar quem desenha o teste de quem vê os dados** (antídoto a p-hacking e viés de confirmação); parada com garantia estatística.
- Limitações: dados estáticos; a garantia depende de uma implicação só aproximada.
- Aplicabilidade: modelo formal para "hipótese refutada / sustentada" com regra de parada. Transferir exige que as sub-hipóteses de hunting produzam p-valores, o que é viável para baseline e raridade e inviável para eventos únicos `[INFERÊNCIA]`.
- Cobertura: parcial (HTML até 100k de 156k caracteres).

### R5-11: LLM-as-an-Investigator (arXiv 2606.13220)
- Categoria: artigo (diagnóstico técnico, fora de segurança) · v2.
- Funcionalidades `[DOC]`: três comportamentos sobre um estado compartilhado (Diagnostic Reasoner, Hypothesis Investigator e um **Counterfactual Investigator** que contesta a explicação corrente e guia perguntas discriminativas), seleção final por evidência citada com verificação separada, e "preserve unresolved alternatives".
- Aplicabilidade: o contestador contrafactual é uma forma operacional de ACH contínuo (Q3) `[INFERÊNCIA]`.
- Cobertura: só abstract.

### R5-12: limites da autocorreção (Huang et al., ICLR 2024, arXiv 2310.01798)
- Categoria: artigo · ok.
- Funcionalidades `[EXTERNO]`: a autocorreção intrínseca, sem feedback externo, "even degrades" o desempenho em raciocínio, e os métodos anteriores pareciam funcionar porque usavam rótulos-oráculo.
- Relação: o R5-01 replica o fenômeno num domínio de SOC. O R5-04, em que a reflexão ajuda, tem feedback do ambiente. A distinção operacional é **reflexão com informação nova** contra **autocrítica no mesmo contexto** `[INFERÊNCIA]`.
- Cobertura: abstract e página do ICLR. Kamoi et al. (TACL 2024, "When Can LLMs Actually Correct Their Own Mistakes?") não foi verificado nesta sessão `[HIPÓTESE: confirmar]`.

### R5-13: Nebulock-Inc/agentic-threat-hunting-framework (ATHF)
- Categoria: framework (CLI + MCP server + skills) · https://github.com/Nebulock-Inc/agentic-threat-hunting-framework · ok · MIT · push em 2026-11-25, commit 79f3ea3 de 2026-11-13 · 431 stars · Python.
- Finalidade: dar estrutura e memória a um programa de hunting (ciclo LOCK: Learn → Observe → Check → Keep), com níveis de maturidade de 0 a 4.
- Maturidade:
  - IMPLEMENTED: vocabulário de veredito, gates de evidência, envelope de resposta, testes.
  - DOCUMENTED ONLY: o laço multiagente autônomo do nível 4 (`docs/level4-agentic-workflows.md` descreve agentes e eventos em YAML ilustrativo; não achei laço de investigação em código: o `grep` por `while`, `max_iter` e `refut` em `athf/` não retornou nada) `[FATO]`.
- Funcionalidades verificadas:
  - **Escada de veredito** com 5 valores: `confirmed`, `suspected`, `attempted_not_vulnerable`, `benign`, `inconclusive`. Separa `findings` de `ruled_out` (`athf/core/verdicts.py:1-60`) `[FATO]` IMPLEMENTED.
  - Gate de `confirmed`: exige mapeamento `confirmation{method, produced_by, attested_by, detail}`. Recusa *placeholders* ("n/a", "ok", "pending"), confirmação circular que cita o próprio corpus ("see telemetry above") e confirmação adiada ("pending host forensics"). `attested_by` tem de ser uma pessoa, diferente do produtor, e não pode ser "claude", "ai" ou "pipeline" (`verdicts.py:62-560`) `[FATO]` IMPLEMENTED.
  - Os autores medem o próprio gate e declaram o limite: os padrões de circularidade deixam passar 11% de 128 frases circulares, e "Reading a confirmation cannot establish that the work behind it occurred" (`verdicts.py`, docstring de `cites_the_corpus`) `[FATO]`.
  - Assimetria declarada: `benign` e `inconclusive` passam só pela forma ("a known asymmetry", `verdicts.py`, docstring de `gate_failures`) `[FATO]`.
  - Métrica de precisão exclui `suspected` e `attempted_not_vulnerable` (`counts_as_positive/negative`) `[FATO]`.
  - Skill GATES, passo 0.6, "Telemetry Sufficiency Check": três perguntas (a telemetria diferencia? as fases são observáveis? o FP é ajustável?), respondidas **por comportamento, não por hunt**. Se nenhum comportamento é observável, a hunt é classificada como lacuna de telemetria e não recebe veredito (`.claude/skills/gates/SKILL.md:161-215`) `[FATO]` DOCUMENTED (skill em prosa).
  - O gerador de hipótese tem `expected_observables` e `known_false_positives`, mas **não tem critério de refutação** (`athf/agents/llm/hypothesis_generator.py:39-50`) `[FATO]`.
  - Contrato de envelope para reduzir contexto: `preview`, `path`, `persisted`, `byte_count` (`docs/envelope-reduction-contract.md`) `[FATO]`.
- Padrões: P7; telemetria por comportamento; precisão só sobre verdicts que passaram no gate; envelope.
- Pontos fortes: o gate de veredito mais rigoroso do material lido, com autocrítica medida dos próprios limites.
- Limitações: a confirmação depende de um humano nomeado, o que trava a autonomia de propósito; não há laço; `benign` sem gate.
- Aplicabilidade: o gate de `confirmed` traduz diretamente para o rótulo "comprometimento confirmado" da Q4 e para a regra "Confirmado" do `AGENTS.md` `[OPORTUNIDADE]`.
- Cobertura: parcial a fundo (`verdicts.py` inteiro, GATES até a linha 215, envelope, `hypothesis_generator.py`). `provenance.py`, `hunt_manager.py`, MCP e testes ficaram só listados. Outro pesquisador do lote pode cobrir o ATHF como framework; aqui o foco foi veredito e laço.

### R5-14: shayb1187-a11y/agentic-threat-hunter (ATH)
- Categoria: protótipo de pesquisa (harness com investigador limitado) · https://github.com/shayb1187-a11y/agentic-threat-hunter · ok · MIT · push em 2026-09-28 · 0 stars · Python, 754 arquivos.
- Finalidade: medir onde um investigador de IA agrega valor além da detecção determinística.
- Maturidade:
  - IMPLEMENTED: detecção, correlação, investigação limitada, verificação tipada, jobs.
  - EXPERIMENTAL: avaliação pré-registrada, em que **o modelo falhou** (o README declara isso).
  - A popularidade é nula, mas a disciplina experimental é a mais alta do material lido `[INFERÊNCIA]`.
- Funcionalidades verificadas:
  - Três tipos de afirmação. `FACT` só vem de `DETERMINISTIC_SOURCES = {tool, detector, correlator, mitre, telemetry}`; "a model is never permitted to author a FACT" (`src/ath/agent/claims.py:1-80`) `[FATO]` IMPLEMENTED.
  - Predicados tipados checados por código: `auth_outcome`, `process_identity`, `same_process`, `parent_child` e `before`, que retornam `supported`, `contradicted` ou `unverifiable`. "Matching PIDs alone never prove a process relationship"; "Omission is not negative evidence" (`docs/evidence-verification.md`) `[FATO]` IMPLEMENTED, com testes em `tests/test_evidence_verification.py` (não lidos).
  - Laço D1: ≤3 explicações concorrentes que precisam cobrir TODAS as observações, incluindo sempre uma benigna quando for consistente; `evidence_gap`; `next_probe` de um menu fechado; `disposition` (`src/ath/agent/investigator.py:21-36,97-195`) `[FATO]`.
  - Perfil operacional: 8 passos, 2 probes, 64 chamadas, 100 linhas, 120 s e 24k tokens. Rejeita citação nunca mostrada ao modelo, guarda hash de argumentos e resultados, e devolve exit code 3 se algum caso ficou incompleto. Qualquer incompletude retém as conclusões do modelo e vira `abstain` (`docs/operational-investigation.md`) `[FATO]` IMPLEMENTED.
  - `benign_guard.py`: benigno sobre semente de processo exige que a ancestralidade tenha sido recuperada. Distingue "ninguém pediu o pai" de "o pai não existe na captura", com 4 motivos tipados (`identity_unmatched`, `pid_ambiguous`, `pid_absent`, `no_parent_pid`) `[FATO]` IMPLEMENTED.
  - `no_probe_rule.py`: veredito com zero probes vira `abstain` `[FATO]` IMPLEMENTED.
  - `contract.py`: o prompt não pode conter nomes de coluna crus, e o texto do atacante vai em envelope `<untrusted>` `[FATO]` IMPLEMENTED.
  - Holdout pré-registrado (hashes selados antes de qualquer chamada ao modelo): qwen3.5:9b acertou 0 de 6 ataques, liberou 3 como benignos e acertou 5 de 6 benignos; o braço determinístico se absteve em 18 de 18 (`docs/holdout-v1-windows-results.md`) `[FATO]`.
  - Ablação M19 com claude-opus-5: "On 21 of 22 cases arm C differs from arm A in synthesis alone" (`docs/m19-ablation-report.md`) `[FATO]`.
- Padrões: P3, P4, P5, P6, P8; pré-registro; distinguir "não pedido" de "não existe".
- Pontos fortes: falhas medidas e publicadas; cada guarda nasce de uma falha observada.
- Limitações: modelos pequenos no holdout; 12 casos; o v8 só tem evidência *dev-seen*; prompt-contract não é defesa contra injeção (os autores dizem isso).
- Aplicabilidade: a referência mais próxima de um "laço investigativo com código que dispõe". As guardas P4 e P5 são baratas e independentes de SIEM `[INFERÊNCIA]`.
- Cobertura: parcial a fundo (README, `contract.py`, `claims.py` até a linha 90, `benign_guard.py` até a linha 70, `no_probe_rule.py`, três docs). `investigator.py`, `v8.py` e os testes foram lidos só por `grep`.

### R5-15: Cisco-Talos/PEAK-Assistant
- Categoria: assistente (AutoGen + Streamlit + MCP) · https://github.com/Cisco-Talos/PEAK-Assistant · ok (o nome antigo splunk/PEAK-Assistant redireciona) · MIT · push em 2026-06-01 · 66 stars.
- Finalidade: apoiar as fases de pesquisa, hipótese, ABLE, descoberta de dados e plano do PEAK.
- Maturidade: IMPLEMENTED para planejamento. **Não executa o hunt** nem tem laço sobre resultados `[FATO]` (os módulos são `research_`, `hypothesis_`, `able_`, `data_` e `planning_assistant`).
- Funcionalidades verificadas:
  - Dupla refinador–crítico em `RoundRobinGroupChat`. O crítico pontua 8 critérios (asserção, especificidade, escopo, precisão técnica, foco no observável, independência de detecção, clareza, coerência) e "Do NOT rewrite the hypothesis" (`peak_assistant/hypothesis_assistant/hypothesis_refiner_cli.py:118-300`) `[FATO]`.
  - **Terminação só por menção de texto** (`TextMentionTermination("YYY-HYPOTHESIS-ACCEPTED-YYY")`, linha 323, e `"YYY-TERMINATE-YYY"` nos outros assistentes). O `grep` não achou `MaxMessageTermination` nem `max_turns` em `peak_assistant/` `[FATO]`. Orçamento não imposto, o mesmo padrão "exibido-mas-não-imposto" do doc 08 `[INFERÊNCIA]`.
  - Avaliador offline de hipóteses com os mesmos 8 critérios (`evaluations/hypothesis-eval/hypothesis_evaluator.py`) `[FATO]`.
- Padrões: crítico que não reescreve (separação de papéis); rubrica de hipótese.
- Limitações: nenhum dos 8 critérios exige **critério de refutação** ou a evidência que descartaria a hipótese `[FATO]` (pela leitura dos títulos dos critérios); o laço é ilimitado.
- Aplicabilidade: a rubrica serve de checklist de hipótese, acrescida de "o que refuta" `[OPORTUNIDADE]`.
- Cobertura: parcial (refinador e crítico; os outros assistentes só por `grep`).

### R5-16: kogunlowo123/hypothesis-threat-hunting-agent (huntagent)
- Categoria: biblioteca de hunts determinísticas · ok · MIT · último commit 2026-09-20 · 0 stars · 64 arquivos.
- Finalidade: 11 hunts por hipótese sobre processo, autenticação, DNS, fluxo e cloud, com baseline e saída em Sigma, SPL e KQL.
- Maturidade: PARTIAL (projeto pessoal, pequeno; não executado).
- Funcionalidades verificadas `[FATO]`:
  - `stats.py`: `shannon_entropy`, `coefficient_of_variation`, `robust_zscore` (mediana e MAD), `intervals`, `edit_distance`.
  - Beaconing: agrupa por (host, destino, porta) e exige CV dos intervalos ≤ limiar e intervalo médio mínimo. Destino novo em relação ao baseline soma ao escore. A lista de causas benignas é explícita ("software update checks", "heartbeat services") (`hunts/network.py:15-95`).
  - Impossible travel: troca de **país** dentro de uma janela, **sem velocidade nem distância** (`hunts/identity.py:167-236`).
  - Cada hunt declara `required` e `unavailable(ctx)` (`hunts/base.py:146-171`).
  - ADR 0002: baseline com mediana e MAD, porque a média e o desvio "are easily distorted by the very outliers a hunt is looking for"; avisa quando o baseline tem menos de 3 dias.
- Padrões: P12; escore com explicação textual e alternativas benignas.
- Aplicabilidade: forma de referência para funções analíticas puras com motivo de indisponibilidade `[INFERÊNCIA]`.
- Cobertura: parcial (ADR 0002, `stats.py`, beaconing, impossible travel).

### R5-17: activecm/rita (RITA v5)
- Categoria: ferramenta especializada (análise de Zeek para C2) · https://github.com/activecm/rita · ok · GPL-3.0 · push em 2026-11-25 · 681 stars · Go + ClickHouse.
- Finalidade: detectar beaconing, conexões longas, C2 sobre DNS e strobes, com modificadores de contexto.
- Maturidade: IMPLEMENTED (projeto maduro, com testes `analysis/beacons_test.go`).
- Funcionalidades verificadas `[FATO]`:
  - Beacon: média ponderada de 4 subescores com pesos em [0,1] que somam 1 (`analysis/beacons.go:106-130`):
    - *timestamp*: assimetria de Bowley + MAD dos deltas;
    - *data size*: o mesmo sobre bytes;
    - *histogram*: CV das contagens por hora em 24 h, ou ajuste bimodal (o maior dos dois, linhas 248-291);
    - *duration*.
  - Limiares: ≥4 conexões únicas; faixas base/low/medium/high de 50/70/90/100 (`default_config.hjson:44-90`).
  - C2 sobre DNS conta subdomínios (faixas de 100/500/800/1000). Conexão longa em segundos: de 3.600 a 43.200.
  - Modificadores (`default_config.hjson`, bloco `modifiers`):
    - +15% se a prevalência é ≤2% da rede; −15% se é ≥50%;
    - +15% se o *first seen* tem ≤7 dias; −15% se tem ≥30;
    - +15% para assinatura rara (`modifier/modifier.go:104`);
    - +15% para domínio consultado sem conexão direta;
    - +15% para MIME incompatível;
    - +15% para hit de TI com ≥25 MB.
- Padrões: P13. Estatística robusta (Bowley e MAD em vez de média e desvio padrão). **A prevalência populacional modula o escore**, o que já implementa *least frequency of occurrence*.
- Limitações: depende de Zeek; GPL-3.0 (reuso de código condicionado; reimplementar o método é livre `[INFERÊNCIA]`).
- Aplicabilidade: algoritmo de referência para beaconing e C2 sobre DNS na Q2. Sobre logs de proxy, DNS ou firewall exportados, o método é reimplementável em DuckDB ou Python `[INFERÊNCIA]`.
- Cobertura: parcial (`beacons.go` por `grep` de funções; configuração de escore inteira).

### R5-18: funções do YARA-L 2.0 e regras da comunidade (Google SecOps)
- Categoria: documentação de linguagem + corpus de regras · https://docs.cloud.google.com/chronicle/docs/yara-l/functions · ok. A URL antiga `cloud.google.com/chronicle/docs/detection/yara-l-2-0-functions` redireciona para um caminho que dá 404 `[FATO]`. A página de *metrics* (`.../yara-l/metrics`) também deu 404 nesta sessão `[FATO]`.
- Funcionalidades:
  - Famílias de função listadas: `arrays`, `cast`, `hash`, `math` (incluindo `geo_distance` em metros e `is_increasing`), `net.ip_in_range_cidr`, `re`, `strings` (sem entropia), `timestamp` (`get_hour`, `get_day_of_week`…; sem `diff`) e `window` (`avg`, `median`, `mode`, `stddev`, `variance`, `range`, `first`, `last`). `median` e `mode` escolhem de forma **não determinística** em caso de empate `[DOC]`.
  - Agregações (`count_distinct` e outras) ficam em outra página. Os detalhes de `metrics.*` não foram obtidos `[DOC]`.
  - Clone `chronicle_detection-rules` (commit de 2026-11-19, 953 arquivos `.yaral`):
    - `count_distinct` aparece 336 vezes; `metrics.` aparece em só 5 regras; `timestamp.get_hour` em 3 `[FATO]`.
    - `rules/community/sap/sap_impossible_travel.yaral` implementa *impossible travel* como `count_distinct(country) ≥ 2` em `match $user over 1h`, **sem distância nem velocidade** (não usa `math.geo_distance`) `[FATO]`.
    - `rules/community/threat_intel/network_connection_first_seen_in_past_day.yaral` usa `$entity.graph.entity.artifact.first_seen_time` com `source_type = "DERIVED_CONTEXT"` para *first seen* `[FATO]`.
    - Essa mesma regra exclui "RFC1918" com `10.0.0.0/24` e `172.16.0.0/20`, faixas que **não** correspondem a 10.0.0.0/8 e 172.16.0.0/12. Pode ser intencional ("can modify as needed", diz o comentário), mas mostra que analítica copiada precisa de teste com controle positivo `[FATO]`/`[INFERÊNCIA]`.
- Aplicabilidade: o destino nativo para baseline (`window.*`), *first seen* (entity graph) e velocidade (`geo_distance`) no Chronicle. Entropia e periodicidade precisam de outro lugar `[INFERÊNCIA]`.
- Cobertura: parcial (página de funções; 2 regras lidas a fundo).

### R5-19: métodos de detecção do Datadog Cloud SIEM e monitores estatísticos
- Categoria: documentação de produto · https://docs.datadoghq.com/security/cloud_siem/detect_and_monitor/custom_detection_rules/create_rule/real_time_rule/ · ok (lido até 100k de 164k caracteres).
- Funcionalidades `[DOC]`:
  - *Threshold*, inclusive "abaixo de" (`a < 1`, que só avalia depois do primeiro *match*).
  - *New Value*: aprendizado de N dias (o exemplo usa 7), "forget value" de 1 a 30 dias e baseline instantâneo.
  - *Anomaly*: só picos para cima, com sazonalidade diária e semanal, percentil 99,5 e sem sinal para grupo novo; o algoritmo não é descrito.
  - *Content Anomaly*: período de aprendizado sem sinais, que reinicia se a regra muda; a métrica de similaridade não é descrita.
  - *Impossible Travel*: velocidade entre logins consecutivos, só com `@network.client.geoip`, sinais suprimidos por 24 h no baseline; o limiar de velocidade não é publicado.
  - *Sequence*: passos ordenados com janela total ≤24 h e *group by* diferente por passo.
  - Os monitores de métrica têm *anomaly* em três algoritmos: basic (quantil móvel), agile (SARIMA robusto) e robust (decomposição sazonal-tendência). Os de *outlier* têm DBSCAN, DBSCAN escalado, MAD e MAD escalado.
- Limitações: algoritmos de *anomaly* e *content anomaly* opacos, o que não reproduz bem em auditoria `[INFERÊNCIA]`.
- Aplicabilidade: o destino nativo para *new value*, picos e sequência no Datadog. Para evidência de hunt, é preciso registrar os parâmetros da regra e o período de aprendizado como parte do `execution_record` `[OPORTUNIDADE]`.
- Cobertura: parcial.

### R5-20: especificação de correlação do Sigma
- Categoria: especificação · https://github.com/SigmaHQ/sigma-specification (`specification/sigma-correlation-rules-specification.md`) · ok.
- Funcionalidades `[FATO]` (índice do arquivo): `event_count`, `value_count`, `temporal`, `temporal_ordered`, `value_sum`, `value_avg`, `value_percentile`. O próprio texto reconhece que backends sem ordem geram FP e que janelas estáticas geram FN (linhas 80-81).
- Aplicabilidade: linguagem neutra para sequência e frequência entre Chronicle e Datadog, via pySigma (avaliado em D02 de `threat-hunting-benchmark/projects/`) `[INFERÊNCIA]`.
- Cobertura: só o índice e a seção de compatibilidade.

### R5-21: semântica de resultado nos padrões (STIX 2.1, OCSF, MISP)
- STIX 2.1 OS (https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html, baixado e lido localmente) `[FATO]`:
  - Apêndice A traz 5 escalas de confiança mapeadas para 0–100:
    - None/Low/Med/High: 0, 15 (1–29), 50 (30–69), 85 (70–100);
    - escala de 0 a 10;
    - Admiralty Credibility: 1 Confirmed=90 (80–100) … 5 Improbable=10, 6=não especificado;
    - WEP: Impossible 0 … Certain 100;
    - DNI (ICD 203): Almost No Chance 5 (0–9) … Almost Certain 95 (90–100).
  - Sighting: `count` de 0 a 999.999.999, com **0 permitido e sem semântica definida**; `summary` indica dado agregado, "should not be considered primary source data".
  - `opinion` tem 5 valores, de `strongly-disagree` a `strongly-agree` (`oasis-open_cti-stix2-json-schemas/schemas/sdos/opinion.json`).
  - `malware-result-ov` tem `malicious`, `suspicious`, `benign` e `unknown`.
- OCSF (clone `ocsf_ocsf-schema`, commit de 2026-11-20, `dictionary.json`) `[FATO]`:
  - `verdict_id` = Unknown, False Positive, True Positive, Disregard, Suspicious, Benign, Test, **Insufficient Data**, Security Risk, Managed Externally, Duplicate, Other.
  - `confidence_id` = Unknown, Low, Medium, High.
- MISP (`app/Model/Sighting.php:41-64`, branch 2.5) `[FATO]`: tipo de sighting `0 sighting`, `1 false-positive`, `2 expiration`.
- Aplicabilidade: nenhum padrão separa "não observado com cobertura" de "não observado sem cobertura". O mapeamento de saída do modelo da Q4 para OCSF/MISP é com perda e precisa ser documentado `[INFERÊNCIA]`.

### R5-22: probabilidade estimativa em LLMs (inglês e pt-BR)
- Tang, Shen, Kejriwal, "An Evaluation of Estimative Uncertainty in LLMs" (arXiv 2405.15185) `[EXTERNO]`: GPT-3.5 e GPT-4 se alinham a humanos em algumas WEPs, não em todas; há divergência em chinês e com papéis de gênero.
- Miyaji & Corrêa (Escola Politécnica/USP), "Tail Smoothing and Cross-Lingual Volatility: Evaluating Estimative Uncertainty in LLMs for Brazilian Portuguese" (SOL/SBC, STIL; PDF baixado e lido via `pdftotext`) `[EXTERNO]`:
  - Os modelos comprimem probabilidades extremas.
  - O Gemini 3 Flash ficou estável entre línguas; o GPT-5.1 degradou em pt-BR.
  - O Sabiá 4, regional, teve a compressão mais agressiva contra o baseline humano em inglês.
- Aplicabilidade direta: o harness responde em português. A palavra sozinha ("provável") não é contrato confiável; a faixa numérica é `[INFERÊNCIA]`.
- Cobertura: abstracts; o PDF pt-BR foi lido parcialmente.

### R5-23: evidência humana sobre ACH (Dhami, Belton & Mandel, 2019)
- Categoria: artigo (*Applied Cognitive Psychology*) · repositório Strathprints (https://strathprints.strath.ac.uk/69049/) · não lido na íntegra nesta sessão.
- Achado `[EXTERNO]` (pelo resumo da busca): 50 analistas foram designados ao acaso para usar ACH ou não. Os treinados se desviaram dos passos prescritos (integração e pontuação de evidência), e o ACH **não reduziu de forma consistente** o viés de confirmação, podendo aumentar a inconsistência.
- Aplicabilidade: o ACH como ritual em prosa não tem eficácia garantida. O ganho depende de artefato e checagem `[INFERÊNCIA]`.
- Cobertura: só o resumo `[HIPÓTESE: ler o artigo antes de citar números]`.

### R5-24: SATs vendorizadas no harness (osint-agent-skills)
- Categoria: conteúdo metodológico local · `vendor/osint-agent-skills/knowledge/methodologies/structured-analytic-techniques.md` (282 linhas), `source-verification.md`, `target-triangulation.md` e `ethics/anti-hallucination.md` `[FATO]`.
- Funcionalidades:
  - ACH em 7 passos com matriz `+ / - / 0 / ?`, "Eliminate, don't confirm", hipótese nula obrigatória, ≥3 hipóteses, diagnosticidade e sensibilidade.
  - Key Assumptions Check com 3 notas (Well-grounded, Plausible, Speculative).
  - Devil's Advocacy com rebaixamento de um nível se o contra-argumento é forte.
  - Ordem prescrita: KAC → ACH → DA.
  - Triangulação: "Confirmed" exige 2 fontes independentes da **mesma** afirmação, com o teste "if I deleted source A, would source B still exist with the same data?".
  - Pesos de fonte em 5 níveis (registro governamental … fórum).
  - Tudo DOCUMENTED (prosa para o agente). Nada em código checa a matriz `[FATO]`.
- Aplicabilidade: o conteúdo é bom. Falta o artefato verificável e a extensão a casos não-OSINT (Q3) `[INFERÊNCIA]`.
- Cobertura: lido a fundo.

**Referências encontradas e só triadas pelo abstract** (não catalogadas a fundo):
- CORTEX (arXiv 2510.00311): multiagente para triagem com dataset de investigações de produção.
- CyberTeam (2509.23571 e 2505.11901): hunting como pipeline de 30 tarefas e 9 módulos.
- AHLERT (2609.08790): *hunt leads* de relatórios de CTI com KG do ATT&CK e grounding no ambiente; F1 de 0,44 → 0,85.
- StateFence (2611.02605): "evidence-chain contamination" por injeção indireta em agentes blue team.
- Policy-Guided Threat Hunting (2603.23966): autoencoder + DRL + LLM sobre Splunk.
- SIABench (2603.06422): benchmark de análise de incidentes.

Todas `[DOC]`. A AHLERT e a StateFence são as mais relevantes para geração de hipótese e para a integridade do *ledger*, respectivamente `[INFERÊNCIA]`.

## 3. Análise aprofundada

### Q1: laço investigativo agêntico

#### 3.1.1 A conclusão de 2026-10-13 ainda vale?

O doc 08 (§2, T7→T8→GATE C) concluiu que "ciclos 0/11, reavaliação de hipótese 0/11, orçamento sobrevivendo a resume 0/11" e que "o laço iterativo de hunting **não tem implementação de referência neste corpus**". O corpus era de 11 harnesses e skills.

Veredito por subcapacidade, com o material novo:

| Subcapacidade do laço | Estado em 2026-10-13 | Estado agora | Onde |
|---|---|---|---|
| Hipóteses concorrentes mantidas em estado | ausente | **IMPLEMENTED** (≤3, incluindo benigna e insuficiente) | ATH `investigator.py:21-36` `[FATO]` |
| Lacuna de evidência explícita que dirige o próximo pivô | ausente | **IMPLEMENTED** (`evidence_gap`, `next_probe` de um menu fechado) | ATH `investigator.py:155` `[FATO]` |
| Orçamento imposto por código, com desfecho incompleto | "exibido-mas-não-imposto" em 6/11 | **IMPLEMENTED** (8 passos, 64 chamadas, 120 s, 24k tokens → `abstain`) | ATH `docs/operational-investigation.md` `[FATO]` |
| Guarda contra fechamento prematuro | ausente | **IMPLEMENTED** (benign guard, no-probe rule) | ATH `benign_guard.py`, `no_probe_rule.py` `[FATO]` |
| Contestação independente antes do veredito | ausente | **DOCUMENTED / EXPERIMENTAL** (sem código localizado) | AIDA 2610.10608 `[EXTERNO]` |
| Alargar a query diante do vazio | ausente | **DOCUMENTED** | SherAgent 2607.09176 `[DOC]` |
| Gerador–verificador com poda por esquema | ausente | **DOCUMENTED** | HunterAgent 2605.29269 `[DOC]` |
| Parada com garantia estatística | ausente | **EXPERIMENTAL** (fora de segurança) | Popper 2502.09858 `[EXTERNO]` |
| Gate de veredito "confirmado" com proveniência | parcial (A04 `CHECK`) | **IMPLEMENTED** | ATHF `verdicts.py` `[FATO]` |
| **Reformular a hipótese (aresta GATE C → T2)** | ausente | **ausente** | nada lido implementa `[INFERÊNCIA]` |
| Laço de hunting multiagente com memória entre execuções | ausente | **DOCUMENTED ONLY** | ATHF `docs/level4-agentic-workflows.md` `[FATO]` |

Conclusão corrigida `[INFERÊNCIA]`:
- O laço de **investigação** limitado, partindo de uma semente (alerta, achado), agora tem uma implementação aberta, testada e medida com pré-registro (ATH) e pelo menos três desenhos publicados com resultado.
- O laço de **hunting por hipótese**, que inclui decidir que a hipótese estava mal formulada e voltar a T2, continua sem referência.
- As implementações novas começam de uma semente concreta. Nenhuma parte de uma hipótese comportamental sem semente sobre uma população inteira, que é o caso típico de hunting (doc 08, etapa 4 "população (denominador)").

#### 3.1.2 Padrões de raciocínio: o que tem evidência e o que é proposta

Legenda da coluna "Evidência em segurança": **E+** = medido com efeito positivo; **E−** = medido com efeito nulo ou negativo; **P** = proposta sem medida comparável; **X** = medido fora de segurança.

| Padrão | Referência original | Evidência em segurança | Leitura |
|---|---|---|---|
| ReAct (pensar, agir, observar) | Yao et al., ICLR 2023 (arXiv 2210.03629) `[EXTERNO]` | **E+ fraco / E− no vazio**: ExCyTIn 0,26 → 0,354 com few-shot; ALERT-BENCH, ReAct descarta 98,6% dos ataques com busca vazia | é a linha de base, não a solução; precisa de guardas no vazio `[INFERÊNCIA]` |
| Plan-and-Execute / Plan-and-Solve | Wang et al., ACL 2023 (arXiv 2305.04091) `[EXTERNO]` | **E− indireto**: no RCA, frameworks de fluxo fixo ficam atrás dos abertos (2608.21310); o CyberTeam alega ganho com módulos estruturados (só abstract) | planejar ajuda no *escopo*; fixar a sequência atrapalha a adaptação `[INFERÊNCIA]` |
| Reflexion / reflexão com sinal externo | Shinn et al., NeurIPS 2023 (arXiv 2303.11366) `[EXTERNO]` | **E+**: ExCyTIn, Reflect k=3 vai a 0,505–0,563 (há sinal de erro do ambiente) | funciona quando há **informação nova** (erro de query, resposta rejeitada) `[INFERÊNCIA]` |
| Self-Refine / autocrítica no mesmo contexto | Madaan et al., NeurIPS 2023 (arXiv 2303.17651) `[EXTERNO]` | **E−**: ALERT-BENCH, 16 correções contra 79 quebras; 74/95 reversões sem registro novo | não usar como mecanismo de fechamento `[REC. PRELIMINAR]` |
| Chain-of-Verification | Dhuliawala et al., 2023 (arXiv 2309.11495) `[EXTERNO]` | **E−**: pior F1 do ALERT-BENCH (0,371), 25 correções contra 132 quebras | perguntas de verificação geradas e respondidas pelo próprio modelo não são verificação `[INFERÊNCIA]` |
| Self-consistency / Best-of-N | Wang et al., ICLR 2023 (arXiv 2203.11171) `[EXTERNO]` | **misto**: BoN k=3 ajuda no ExCyTIn; no ALERT-BENCH a SC baixa o recall para 0,458 | o voto majoritário favorece a resposta mais comum, que em SOC é "benigno" (82% da base) `[INFERÊNCIA]` |
| Tree / Graph of Thought, LATS | Yao et al., NeurIPS 2023 (2305.10601); Besta et al., AAAI 2024 (2308.09687); Zhou et al., ICML 2024 (2310.04406) `[EXTERNO]` | **P**: nenhum estudo de investigação de segurança lido mede ToT/GoT; HunterAgent faz "busca heurística em grafo com custo" | a árvore de hipóteses existe como **estado** (ATH, LLM-as-an-Investigator), não como busca de pensamento `[INFERÊNCIA]` |
| Hipóteses concorrentes com nula/benigna obrigatória (ACH leve) | Heuer, 1999 `[EXTERNO]` | **E misto**: ATH com ≤3 explicações + guardas não bateu o critério no holdout (0/6 ataques) | a estrutura sozinha não salva um modelo pequeno; as guardas evitaram parte do dano `[FATO]`/`[INFERÊNCIA]` |
| Falsificação sequencial | Popper 2502.09858 | **X**: controle de erro tipo I em 6 domínios científicos | aplicável a sub-hipóteses estatísticas (baseline, raridade) `[INFERÊNCIA]` |
| Advogado do diabo / revisor independente | Heuer & Pherson (SATs) `[EXTERNO]` | **E+ forte**: AIDA, com o Adversary sem o raciocínio do Strategist e o Judge decisivo na ablação | o que importa é **isolar o contexto** e **comprometer a tese antes** `[INFERÊNCIA]` |
| Debate multiagente | Du et al., ICML 2024 (arXiv 2305.14325) `[EXTERNO]` | **P** em segurança; o AIDA não é debate simétrico (papéis e ônus diferentes) | não confundir debate simétrico com contestação assimétrica `[INFERÊNCIA]` |
| Gerador–verificador | HunterAgent; DiagGuard; ATH predicados | **E+**: DiagGuard em 14/14 configurações; HunterAgent F1 86,1% `[DOC]` | o verificador barato e determinístico é o maior ganho por custo `[INFERÊNCIA]` |
| Juiz LLM | Panickssery et al., NeurIPS 2024 (arXiv 2404.13076), viés de autopreferência `[EXTERNO]` | **E− conhecido**: E06 (Sigma-Hunter, `threat-hunting-benchmark/projects/E06.md`) usou um juiz que também competia | juiz de outra família, ou checagem determinística `[INFERÊNCIA]` |

#### 3.1.3 Cada sub-etapa pedida e o mecanismo que a evidência sustenta

1. **Formular uma hipótese testável.**
   - Estrutura: comportamento + ator + local + evidência esperada (ABLE, A04 em `threat-hunting-benchmark/projects/A04.md`) e a rubrica de 8 critérios do PEAK-Assistant (R5-15) `[FATO]`.
   - Nenhuma rubrica lida exige **o que refutaria** a hipótese. O `case.md` do harness já pede "o que a confirma e o que a descarta", à frente das referências, só que em prosa (`templates/case/case.md`) `[FATO]`.
   - Mecanismo `[OPORTUNIDADE]`: campos obrigatórios `predicts[]` (observáveis esperados se verdadeira), `refutes_if[]` (observáveis que a derrubam) e `null_hypothesis` (explicação benigna). O `check` recusa a hipótese sem `refutes_if`.
2. **Definir que evidência confirma ou refuta.**
   - O Popper separa quem desenha o teste (vê só o esquema) de quem executa (vê os dados) `[EXTERNO]`.
   - O análogo barato é gravar `refutes_if` **antes** da primeira query e marcar com hash/timestamp, num pré-registro como o do ATH `[INFERÊNCIA]`.
3. **Avaliar a viabilidade antes de executar.**
   - Gate A do doc 08; o passo 0.6 do GATES por comportamento (R5-13); `required`/`unavailable()` (R5-16); o Grounder do DiagGuard (R5-02) `[FATO]`/`[EXTERNO]`.
   - O ExCyTIn mostra que errar o modelo de dados é a principal causa de fracasso (correlação 0,86) `[EXTERNO]`.
4. **Planejar.**
   - A evidência favorece plano de **escopo e orçamento** (janela, população, fontes, teto) em vez de plano de **sequência** fixa (R5-02) `[INFERÊNCIA]`.
5. **Construir e refinar queries.**
   - Refinamento guiado por erro do executor (R5-04) e alargamento controlado no vazio (R5-05).
   - Regra: cada refinamento registra *o que mudou* e *por quê*, para que o vazio final seja interpretável `[OPORTUNIDADE]`.
6. **Interpretar resultados intermediários.**
   - "Successful investigations use retrieved evidence to guide subsequent queries" (R5-02) `[EXTERNO]`.
   - Mecanismo verificável: cada pivô cita o `evidence_id` que o motivou, e um pivô sem origem é deriva `[OPORTUNIDADE]`.
7. **Pivotar.**
   - Menu fechado de pivôs com motivo de uma linha (ATH). Contar pivôs repetidos e "fora da superfície" é o detector de deriva do R5-02 `[FATO]`/`[INFERÊNCIA]`.
8. **Gerar hipóteses secundárias.**
   - O ATH produz `evidence_gap`; o LLM-as-an-Investigator tem o Counterfactual Investigator (R5-11) `[FATO]`/`[DOC]`.
   - Uma hipótese secundária nasce de uma observação que nenhuma das hipóteses atuais explica: "account for ALL the observations" (ATH `investigator.py:175`) `[FATO]`.
9. **Buscar explicações alternativas e identificar falsos positivos.**
   - Explicação benigna obrigatória quando consistente; lista de causas benignas por analítica (R5-16 `benign=[...]`) `[FATO]`.
   - Ônus assimétrico (P3) `[EXTERNO]`.
10. **Evitar viés de confirmação.**
    - Isolamento de contexto (P2), tese antes da crítica (P1), desenho de teste cego aos dados (Popper) `[EXTERNO]`.
    - Contra a "âncora travada" (28–35% das falhas no R5-02), exigir ao menos um pivô que teste uma hipótese diferente da líder antes do veredito `[OPORTUNIDADE]`.
11. **Decidir quando aprofundar, redirecionar ou parar.**

| Decisão | Gatilho verificável por código | Base |
|---|---|---|
| **Aprofundar** | a hipótese líder tem evidência, mas falta a aresta causal (ex.: pai do processo, login anterior) | ATH benign guard; R5-02 "aresta nunca testada" 54–68% |
| **Alargar** | a query voltou vazia **e** a cobertura da fonte não foi verificada | SherAgent; ALERT-BENCH |
| **Redirecionar** | N pivôs seguidos sem `evidence_id` novo, ou pivô repetido | R5-02 (repetição rasa), doc 08 ("detecção de pivô repetido") |
| **Reformular a hipótese** | um item de `refutes_if` foi observado, **ou** todas as hipóteses têm um `-` diagnóstico na matriz | ACH (R5-24); a aresta GATE C → T2 do doc 08 |
| **Parar: veredito** | o gate do veredito foi satisfeito (ex.: `confirmed` com proveniência fora do corpus) | ATHF; AIDA (ônus) |
| **Parar: inconclusivo** | orçamento esgotado, ou cobertura insuficiente declarada | ATH (`abstain`), A04 `CHECK` |
| **Parar: estatístico** | E ≥ 1/α ou teto de testes | Popper |
| **Escalar a humano** | um pivô cai fora da base de autorização do caso | `AGENTS.md` "Escopo ancorado" `[FATO]` |

#### 3.1.4 Orçamento e critério de parada: o que a evidência diz

- Orçamento maior **não** melhora a investigação defensiva (R5-03, R5-02, R5-04). Tetos generosos compram repetição `[EXTERNO]`.
- O orçamento útil é **por classe de ação**: enriquecimento pago com teto próprio (R5-03), probes contados à parte das chamadas (ATH: 2 probes num total de 64 chamadas) e rodadas de contestação limitadas (AIDA: 3 × 5) `[FATO]`/`[EXTERNO]`.
- O orçamento epistêmico descontado por comprimento (HunterAgent) e a parada sequencial (Popper) são os dois únicos critérios de parada **baseados em evidência** que encontrei; os outros são tetos de recurso `[INFERÊNCIA]`.
- Quando o orçamento estoura, a resposta certa é `abstain` com motivo, nunca o último palpite (ATH: "An earlier D1 answer can survive a later model failure" foi corrigido em operational-v1) `[FATO]`.

#### 3.1.5 Comparação com o harness atual

- O harness tem as **bordas** certas `[FATO]`:
  - "Zero resultados num dork é inconclusivo" (`AGENTS.md`) e o `dorkctl` tipado.
  - "Lacuna explícita", "Confiança rotulada", "Atribuição exige ACH e duas fontes".
  - "Escopo ancorado", com pedido de confirmação para alvo novo.
- O harness faz **melhor** que as referências em dois pontos `[INFERÊNCIA]`:
  - (a) a base de autorização por caso, com pivô fora dela exigindo confirmação, que nenhuma referência de laço tem;
  - (b) a memória entre sessões pelo `case.md`, que só o ATHF (memória de hunts) toca.
- **Falta**: estado de hipótese, ledger de pivôs, gates em código e contestação independente (L1, L5).

### Q2: técnicas analíticas por domínio

**Regra de divisão aplicada** (a mesma do doc 08 §5, refinada pela evidência do Q1):
- **D** = função determinística (SQL ou Python puro, reprodutível, com teste de controle positivo);
- **F** = ferramenta ou modelo especializado (RITA, classificador DGA, detector de anomalia sazonal);
- **L** = LLM.

O LLM escolhe a técnica, parametriza dentro de faixas, interpreta e propõe alternativas. Ele **não calcula** estatística, não conta, não ordena eventos e não decide limiar `[INFERÊNCIA]`, com base em R5-01, R5-09 e R5-14.

Sobre as fontes da tabela:
- Os papers clássicos citados são referências de método conhecidas, marcadas `[EXTERNO]`; **não** foram relidos nesta sessão, salvo indicação.
- As funções de produto (YARA-L, Datadog) vêm de R5-18 e R5-19.
- RITA e huntagent vêm do código (R5-17, R5-16).

#### 3.2.1 Tabela de referência

| Técnica | Método de referência | Ferramenta / biblioteca | Fonte primária | Executor | Observação para Chronicle / Datadog / logs exportados |
|---|---|---|---|---|---|
| **Frequência e raridade (stacking, LFO, long tail)** | contagem por chave, ordenada do menos frequente; prevalência = hosts com o valor ÷ população | SQL `GROUP BY … ORDER BY count ASC`; DuckDB; YARA-L `count_distinct` | prática de hunting (stack counting); RITA prevalência ≤2% / ≥50% (`default_config.hjson`) `[FATO]` | **D** | sempre devolver o **denominador** (população consultada); sem ele "raro" não tem sentido `[INFERÊNCIA]` |
| **Outliers univariados** | z-score robusto: 0,6745·(x−mediana)/MAD, limiar ~3,5 | `numpy`, `scipy.stats.median_abs_deviation`; huntagent `robust_zscore` | Iglewicz & Hoaglin (1993) `[EXTERNO]`; huntagent ADR 0002 `[FATO]` | **D** | baseline estável faz o MAD→0 e o escore explodir; o huntagent exige também ≥2× a mediana `[FATO]` |
| **Outliers multivariados** | Isolation Forest; LOF; HBOS; ECOD | `scikit-learn` (`IsolationForest`, `LocalOutlierFactor`); `PyOD` | Liu, Ting & Zhou, ICDM 2008; Breunig et al., SIGMOD 2000; Zhao et al., JMLR 2019 `[EXTERNO]` | **F** | fixar `random_state` e gravar as features; escore sem explicação vira lead, não evidência `[INFERÊNCIA]` |
| **Baseline e sazonalidade** | decomposição sazonal-tendência (STL) + resíduo robusto; S-H-ESD | `statsmodels.tsa.seasonal.STL`; Datadog *anomaly* "robust"/"agile"; YARA-L `window.avg/stddev` | Cleveland et al. (1990); Hochenbaum, Vallis & Kejariwal (2017, arXiv 1704.07706) `[EXTERNO]`; Datadog `[DOC]` | **F/D** | a *Anomaly* do Datadog Cloud SIEM só detecta pico para cima e não explica o algoritmo `[DOC]`; para queda (silêncio de fonte) use *threshold* `a < 1` |
| **Tendência e mudança de regime** | Mann-Kendall + Theil-Sen; detecção de ponto de mudança (PELT, CUSUM) | `pymannkendall`; `ruptures`; `statsmodels` | Page (1954); Killick et al., JASA 2012 `[EXTERNO]` | **D/F** | útil para "o volume de X mudou desde a data Y"; resultado = data e magnitude, com IC |
| **Análise temporal (hora, dia, off-hours)** | histograma por hora e dia da semana contra o baseline da entidade | DuckDB `date_part`; YARA-L `timestamp.get_hour/get_day_of_week` `[DOC]` | prática UEBA | **D** | usar o fuso do ativo; o fuso do analista é armadilha (o harness é brasileiro e os logs costumam vir em UTC) `[INFERÊNCIA]` |
| **Periodicidade / beaconing** | dispersão dos intervalos (Bowley + MAD), histograma de 24 h (CV + bimodal), consistência de tamanho, duração; alternativas por espectro (FFT, autocorrelação, Lomb-Scargle para amostragem irregular) | **RITA v5** `[FATO]`; huntagent (CV); `scipy.signal`, `astropy.timeseries.LombScargle` | RITA `analysis/beacons.go` `[FATO]`; Hu et al., BAYWATCH, DSN 2016 `[EXTERNO]` | **F** | precisa de fluxo ou proxy por par origem→destino; com jitter alto o CV falha e o histograma de 24 h compensa (RITA) `[FATO]` |
| **Sequência de eventos** | correlação temporal ordenada com janela; autômato de estados | Sigma `temporal_ordered` `[FATO]`; Datadog *Sequence* (≤24 h) `[DOC]`; YARA-L multi-evento com `match … over`; DuckDB `LAG/LEAD`, `ASOF JOIN` | spec de correlação Sigma | **D** | o próprio Sigma avisa que backends sem ordem geram FP (linha 80) `[FATO]`; o LLM descreve a sequência e o código a avalia |
| **Grafos e relacionamentos** | componentes, centralidade, caminhos; propagação de risco ponderada por raridade | `networkx`; `igraph`; o grafo do harness (MISP, VT relationships) | 2611.33470 (raridade em grafo > GraphSAGE) `[EXTERNO]`; Ho et al., *Hopper*, USENIX Sec 2021 `[EXTERNO]` | **D** | o LLM propõe arestas candidatas; o código as confirma por colisão de identificador (P10) |
| **Árvore de processos** | reconstrução pai→filho por identidade de instância (ProcessGuid), não só PID; raridade de pares pai→filho | DuckDB / pandas; ATH `process_tree`, `_resolve_parent` `[FATO]` | ATH `benign_guard.py` ("Matching PIDs alone never prove a process relationship") `[FATO]` | **D** | sem ancestralidade recuperada, nenhum benigno (P4); PID reusado e pai anterior à captura são estados distintos `[FATO]` |
| **Identidade (UEBA, peer group)** | *first seen* por entidade; *new value*; comparação com grupo de pares | Datadog *New Value* (aprendizado + forget 1–30 d) `[DOC]`; Chronicle entity graph `first_seen_time` `[FATO]` | regra `network_connection_first_seen_in_past_day.yaral` `[FATO]` | **D/F** | registrar o período de aprendizado como parte da evidência: "novo" só vale relativo a ele |
| **Impossible travel** | velocidade = distância haversine ÷ Δt entre logins consecutivos > limiar; suprimir ASN de VPN/CDN | YARA-L `math.geo_distance` `[DOC]`; Datadog *Impossible Travel* `[DOC]` | — | **D** | as duas implementações abertas lidas usam **troca de país** sem velocidade (Google SAP `count_distinct(country)`; huntagent) `[FATO]`; geolocalização de IP é a premissa frágil (Key Assumptions) |
| **Password spray** | por origem (IP/ASN): muitos usuários distintos com poucas falhas cada, numa janela; razão usuários ÷ tentativas alta | SQL `count_distinct(user)` por `src` e janela; huntagent `PasswordAttackHunt._spray` `[FATO]` | — | **D** | separar *spray* (largura) de *brute force* (profundidade); o huntagent tem as duas funções `[FATO]` |
| **MFA fatigue / push bombing** | N negações ou timeouts de push para o mesmo usuário em janela curta, seguidos de aprovação | Datadog *Sequence*; Sigma `temporal_ordered`; YARA-L multi-evento | — | **D** | o veredito depende de contexto (o usuário confirmou?) que só o humano ou o IdP têm: estado "indício" até a confirmação |
| **DNS: DGA** | classificador sobre o rótulo (n-gramas, entropia, razão de consoantes, LSTM ou char-CNN) + NXDOMAIN em rajada por host | classificador treinado; entropia via huntagent `shannon_entropy` `[FATO]` | Antonakakis et al., USENIX Sec 2012; Woodbridge et al., arXiv 1611.00791 (2016) `[EXTERNO]` | **F** | **não** pedir ao LLM "este domínio parece DGA": não é reprodutível e não tem taxa de erro conhecida `[INFERÊNCIA]`; o YARA-L não tem entropia `[DOC]`, então é feito fora |
| **DNS: tunneling** | por domínio registrado: subdomínios únicos, comprimento e entropia do rótulo, proporção TXT/NULL, bytes por query | RITA C2-over-DNS (faixas de 100 a 1.000 subdomínios) `[FATO]`; huntagent `DnsTunnelHunt` `[FATO]` | RITA `default_config.hjson` `[FATO]` | **F/D** | o modificador "consultado sem conexão direta" do RITA é um bom discriminador `[FATO]` |
| **DNS: newly observed domains** | *first seen* em DNS passivo, idade de registro (RDAP/WHOIS), ausência em listas de popularidade (Tranco) | Chronicle `first_seen_time`; MCPs já no harness (`cti-extra.whois_lookup`, VT) | — | **D** | ponto de encontro natural entre o harness atual (CTI externo) e a telemetria interna `[INFERÊNCIA]` |
| **Rede (fluxo)** | conexões longas, assimetria de bytes, portas raras por par, *fan-out* lateral | RITA (conexão longa de 1 h a 12 h) `[FATO]`; huntagent `LateralFanOutHunt` `[FATO]` | — | **F/D** | — |
| **Cloud audit (GCP, AWS, Azure)** | API rara por principal (*new value*), sequência de evasão (desativar log → ação), enumeração em volume acima do baseline, uso de root | Datadog OOTB e *New Value*; YARA-L; huntagent `CloudAbuseHunt` (`_root`, `_privilege`, `_evasion`, `_enumeration`) `[FATO]` | GCP Cloud Audit Logs (Admin Activity/Data Access), AWS CloudTrail, Azure Activity/Entra audit `[EXTERNO]` | **D** | o *schema* dos eventos é o gargalo (ExCyTIn); normalizar antes `[INFERÊNCIA]` |
| **Atividade administrativa e mudança de privilégio** | inclusão em grupo privilegiado, concessão de papel, criação de chave, mudança de política IAM; *first time* por ator | regras D + *new value* | ex.: AWS `AttachUserPolicy/CreateAccessKey`, GCP `SetIamPolicy`, Windows 4728/4732/4756 `[EXTERNO]` | **D** | o falso positivo dominante é a mudança autorizada: cruzar com *change records* é o contexto que o AIDA diz faltar `[EXTERNO]` |
| **Correlação entre fontes** | resolução de entidade (o mesmo usuário ou host com IDs diferentes) + junção temporal tolerante | DuckDB `ASOF JOIN`; normalização OCSF/UDM | — | **D** | erro de *join* aparece como "não observado"; registrar a cardinalidade antes e depois do *join* `[OPORTUNIDADE]` |
| **Correlação com inteligência externa** | casamento de IOC (retro-hunt), TTP → analítica comportamental; pirâmide de dor | MISP, VT, GTI (já no harness); Chronicle IOC matching | Bianco (2013) "Pyramid of Pain" `[EXTERNO]` | **D** + **L** | o casamento é D; a ponte "relatório → hipótese comportamental" é L (AHLERT 2609.08790 `[DOC]`) |
| **Template de log e linhas raras** | mineração de template (Drain) e raridade por template | `drain3` (clone `logpai_Drain3` presente no scratchpad, não lido) | He et al., ICWS 2017 `[EXTERNO]` | **F** | para logs exportados sem esquema; dá "long tail" de mensagens |

#### 3.2.2 Onde o LLM entra e onde ele não deve entrar

| Papel | LLM? | Por quê |
|---|---|---|
| Escolher a técnica para a hipótese | **sim** | é mapeamento semântico (comportamento → analítica) |
| Escolher parâmetros (janela, limiar) | **sim, dentro de faixas** que o código valida | limiar livre vira *p-hacking*; Popper separa o desenho dos dados `[EXTERNO]` |
| Calcular a estatística ou ordenar eventos | **não** | reprodutibilidade; o `window.median` do YARA-L já é não determinístico em empate `[DOC]`, e o LLM seria pior |
| Classificar um domínio como DGA "pelo olho" | **não** | sem taxa de erro conhecida |
| Interpretar um outlier e listar causas benignas | **sim** | a lista vira itens `?` da matriz ACH a testar |
| Decidir "benigno" | **não sozinho** | P3 e P4; 2611.33470 (auto-closure descarta 31–44% dos ataques) `[EXTERNO]` |

#### 3.2.3 Substrato para logs exportados pelo operador

`[OPORTUNIDADE]`
- O DuckDB lê CSV, JSON e Parquet direto e tem funções de janela, `ASOF JOIN`, `QUALIFY` e agregações estatísticas (`median`, `mad`, `quantile_cont`, `stddev_samp`, `entropy`).
- Isso cobre todas as linhas **D** da tabela sem servidor.
- Há um MCP para ele no scratchpad (clone `motherduckdb_mcp-server-motherduck`, de outro pesquisador; não lido por mim).

Trade-offs:
- (a) a analítica escrita em SQL local diverge da equivalente em YARA-L ou Datadog;
- (b) o arquivo exportado pode estar truncado, e esse truncamento precisa entrar no registro de execução;
- (c) as funções `mad` e `entropy` do DuckDB precisam ser conferidas na documentação da versão usada `[HIPÓTESE: verificar nomes e semântica na versão instalada]`.

### Q3: técnicas analíticas estruturadas aplicadas por agente

#### 3.3.1 Princípio

O ACH em humanos não reduziu de forma consistente o viés de confirmação (R5-23) `[EXTERNO]`. A autocrítica de LLM no mesmo contexto piora o veredito (R5-01, R5-12) `[EXTERNO]`. Logo, uma SAT aplicada por agente só agrega valor se produzir **artefato estruturado** que o código possa checar e que um revisor **em outro contexto** possa contestar `[INFERÊNCIA]`. O prompt "aplique ACH" sozinho é DECLARED, na polaridade do doc 08 §4.6.

#### 3.3.2 Técnica por técnica

| SAT | Fonte primária | Artefato verificável | O que o código checa | O que o LLM faz | Estado no harness |
|---|---|---|---|---|---|
| **ACH** | Heuer (1999), *Psychology of Intelligence Analysis*, cap. 8 `[EXTERNO]` | `ach.yaml`: `hypotheses[]` (≥3, uma nula ou benigna); `evidence[]` com `evidence_id` existente no `evidence-log.md`; `matrix[e][h] ∈ {+,-,0,?}`; `diagnostic[]` | ≥3 hipóteses; existe uma nula; todo `evidence_id` resolve; **diagnosticidade calculada** (linha com valores diferentes entre hipóteses); vencedora = **menos `-`**, não mais `+`; nenhuma vencedora com `-` vindo de evidência `Confirmado` | gerar hipóteses, preencher células com justificativa de uma linha | procedimento existe (R5-24); só obrigatório para atribuição (`osint-investigation/SKILL.md:54`) `[FATO]`; sem artefato checado |
| **Key Assumptions Check** | Heuer & Pherson, *Structured Analytic Techniques for Intelligence Analysis* `[EXTERNO]`; R5-24 | `assumptions[]`: `{text, rating ∈ {well-grounded, plausible, speculative}, disproof, searched: bool, impact}` | cada `speculative` aparece em **Lacunas** do relatório; `searched=false` com `rating≠well-grounded` gera aviso | listar premissas implícitas (geoIP correto, relógio sincronizado, log completo, conta não compartilhada) | procedimento existe (R5-24); sem artefato |
| **Indicators and Signposts** | CIA, *A Tradecraft Primer* (2009) `[EXTERNO]` | `signposts[]`: `{hypothesis_id, observable, query_ref, check_after, status}` | cada hipótese viva tem ≥1 signpost com **query reexecutável** e data; o `cases.py status` lista signposts vencidos | traduzir a hipótese em observáveis futuros | **ausente** `[FATO]`; encaixa no "Próximo passo" e na re-hunt (etapa 13 do doc 08) `[OPORTUNIDADE]` |
| **Devil's Advocacy / Red Team analysis** | Heuer & Pherson `[EXTERNO]`; AIDA (R5-01) | `challenge.md`: tese, contra-argumento em 5 eixos (alternativa, fraqueza da evidência, lacuna de procedimento, confusores, engano), força ∈ {forte, moderada, fraca}, ajuste de confiança | o revisor **não recebeu** o raciocínio (hash do contexto de entrada registrado); força "forte" ⇒ confiança rebaixada um nível | o revisor gera o contra-argumento a partir só de `evidence-log.md` e da tese | procedimento existe (R5-24) sem isolamento de contexto `[FATO]` |
| **Premortem** | Klein (2007), *Harvard Business Review* `[EXTERNO]` | `premortem[]`: "este veredito se provou errado porque…" | ≥1 item vira pivô ou lacuna | gerar modos de falha | ausente |
| **Quality of Information Check** | CIA Tradecraft Primer `[EXTERNO]` | nota de fonte por evidência (abaixo) | toda evidência tem `source_grade` | atribuir a nota com motivo | parcial: triangulação e pesos de fonte em R5-24; nada por evidência `[FATO]` |
| **Probabilidade estimativa** | Kent (1964), "Words of Estimative Probability"; ICD 203 (ODNI, 2015) `[EXTERNO]`; STIX 2.1 Ap. A `[FATO]` | `likelihood: {term, range_pct}` por julgamento | o termo pertence ao vocabulário fixo e a faixa bate com a tabela | escolher o termo | ausente; o `AGENTS.md` mistura confiança na evidência e probabilidade do julgamento num só rótulo `[INFERÊNCIA]` |
| **Gradação de fonte (Admiralty / NATO)** | FM 2-22.3 (citado pelo STIX 2.1 Ap. A); NATO AJP-2.1 `[EXTERNO]` | `source_grade: "B2"` (confiabilidade A–F × credibilidade 1–6) por evidência | formato válido; `confirmed` exige 2 fontes **independentes** (teste de independência do R5-24) | justificar a nota | ausente |

#### 3.3.3 Três distinções que o harness hoje funde

Hoje um único rótulo ("Confirmado / Provável / Não verificado") carrega três eixos diferentes `[INFERÊNCIA]`:

1. **Qualidade da fonte**: quem disse e com que histórico (Admiralty, letra A–F).
2. **Credibilidade da informação**: corroborada ou não (Admiralty, número 1–6; regra de 2 fontes do R5-24).
3. **Probabilidade do julgamento analítico**: quão provável é a hipótese dado o conjunto (WEP com faixa).

O ICD 203 exige expressar separadamente a confiança analítica e a probabilidade `[EXTERNO]`, com base em conhecimento do padrão e não relido nesta sessão `[HIPÓTESE: conferir o texto do ICD 203 antes de citar literalmente]`.

Tabelas de referência:
- **Kent (1964)** `[EXTERNO]`: certo 100; quase certo 93 ± 6; provável 75 ± 12; chances parelhas 50 ± 10; provavelmente não 30 ± 10; quase certamente não 7 ± 5; impossível 0.
- **ICD 203** `[EXTERNO]`: quase nenhuma chance 1–5; muito improvável 5–20; improvável 20–45; chances parelhas 45–55; provável 55–80; muito provável 80–95; quase certo 95–99.
- **Mapeamento DNI do STIX 2.1** (Ap. A) `[FATO]`: bins **diferentes** do ICD 203 (0–9, 10–19, 20–39, 40–59, 60–79, 80–89, 90–100). Quem usar os dois precisa escolher um e documentar a conversão `[INFERÊNCIA]`.

Recomendação de forma `[REC. PRELIMINAR]`: em pt-BR, sempre palavra **e** faixa ("provável, 55–80%"), por causa de R5-22.

#### 3.3.4 Conflito a resolver (registro, não decisão)

| Ponto | `AGENTS.md` | Vendor (`anti-hallucination.md`, `structured-analytic-techniques.md`) | Evidência externa |
|---|---|---|---|
| Rótulos | 3: Confirmado, Provável, Não verificado `[FATO]` | 5: Confirmed, Probable, Unverified, Inferred, Speculative `[FATO]` | o ATH usa FACT/INFERENCE/HYPOTHESIS por **origem** da afirmação (P6) `[FATO]` |
| Resultado vazio | "Zero resultados num dork é *inconclusivo*" `[FATO]` | "An empty result is a finding… (Confirmed: empty result…)" (linhas 105-118) `[FATO]` | R5-01, R5-14 e R5-02: ler vazio como ausência é o erro dominante `[EXTERNO]`/`[FATO]` |
| Quando aplicar SAT | atribuição a ator | "When in doubt, apply them" | AIDA mostra ganho em **todo fechamento** de alerta, não só atribuição `[EXTERNO]` |

Alternativas:
- (a) override local na skill OSINT que subordina a Rule 8 do vendor à regra do `AGENTS.md`;
- (b) mapear os 5 rótulos do vendor para os 3 do harness com tabela explícita;
- (c) separar os eixos (§3.3.3).

Os trade-offs são, respectivamente: (a) atrito com o vendor; (b) perda de granularidade; (c) mais campos por evidência `[OPORTUNIDADE]`.

### Q4: semântica de resultado

#### 3.4.1 O núcleo formal

"Absence of evidence is not evidence of absence" (Altman & Bland, *BMJ*, 1995) `[EXTERNO]`. Para tornar isso operacional:

- **Ausência de evidência:** uma query não retornou o observável.
- **Evidência de ausência:** só existe quando a probabilidade de o observável aparecer, *dado que o comportamento ocorreu*, é alta e conhecida.
- Em termos bayesianos, a razão de verossimilhança de "não observei" é LR⁻ = (1 − s) / (1 − f), com:
  - **s** = sensibilidade da cadeia (a telemetria registra × o campo existe × a query casa × a janela cobre × a população inteira foi consultada);
  - **f** = taxa de disparo sem o comportamento.
- Se **s** é desconhecida, LR⁻ é desconhecida e o resultado é **inconclusivo** por construção `[INFERÊNCIA]`.

Isso explica as falhas medidas: o agente trata implicitamente s ≈ 1 (R5-01: "an empty result only shows that a particular search found nothing") `[EXTERNO]`.

Como se estima **s** sem adivinhar `[OPORTUNIDADE]`:
1. Gate de telemetria (doc 08 GATE A).
2. Query validada contra **controle positivo**: um evento sintético conhecido, um replay de dataset (Security-Datasets, avaliado em `threat-hunting-benchmark/projects/E01.md`) ou um teste atômico.
3. Cardinalidade da população consultada contra a população esperada.

O caso da regra Chronicle com CIDRs que não correspondem a RFC1918 (R5-18) é um exemplo de **s** alterada sem ninguém perceber `[FATO]`/`[INFERÊNCIA]`.

#### 3.4.2 Os nove conceitos pedidos, definidos

| Conceito | Definição operacional | Artefato mínimo que o prova | Quem decide |
|---|---|---|---|
| **Falha de execução** | a operação não completou (erro, timeout, cota, recusa, truncamento não declarado) | `execution_record{status: failed, error}` | código |
| **Telemetria insuficiente** | a fonte necessária não existe, não flui, não tem o campo ou a retenção não cobre a janela | resultado do GATE A com o requisito que falhou | código (checagem de catálogo) |
| **Ausência de evidência** | executou e voltou vazio, mas **s** é desconhecida ou baixa | `execution_record{status: complete, rows: 0}` + `coverage: unverified` | código |
| **Comportamento não observado** | executou e voltou vazio **com** cobertura verificada (s conhecida) **na população e janela declaradas** | o acima + `coverage: verified{positive_control_ref, population_n, window}` | código; o escopo vai no texto |
| **Evidência de ausência** | o acima com **s alta**, que permite afirmar que o comportamento não ocorreu *no escopo* | o acima + LR⁻ ou justificativa da sensibilidade | humano revisa; o LLM redige |
| **Indício** | observável compatível com a hipótese, sem exclusão das alternativas benignas | evidência com `+` na matriz e alternativa benigna ainda viva | LLM propõe; o gate impede a promoção |
| **Hipótese refutada** | um item de `refutes_if` foi observado **ou** uma predição necessária ficou *não observada com cobertura verificada* | link do item de refutação com a evidência | LLM propõe; o código verifica o vínculo |
| **Inconclusivo** | a pergunta não pode ser respondida com o que foi coletado: orçamento esgotado, cobertura não verificada ou evidência contraditória sem desempate | motivo obrigatório (A04: `CHECK (verdict <> 'inconclusive' OR missing_source IS NOT NULL)`) | código exige o motivo |
| **Comprometimento confirmado** | comportamento malicioso observado **e** confirmado por fonte independente do corpus investigado (forense de host, reprodução controlada, revisão de configuração, confirmação do dono do ativo) | `confirmation{method, produced_by, attested_by ≠ producer, detail}` (ATHF) | humano atesta |

Três observações `[INFERÊNCIA]`:
- "Comportamento não observado" é um estado **intermediário**, que não deve aparecer como veredito no relatório sem o escopo explícito. O ATHF não o tem; o OCSF não o tem; o STIX permite `count: 0` sem semântica (R5-21) `[FATO]`.
- "Benigno" não está na lista pedida, mas é a saída mais perigosa (R5-01, R5-09, R5-14). Ele exige **evidência benigna afirmativa** (P3), não a ausência de maliciosa. No ATHF, `benign` passa só pela forma (R5-13) `[FATO]`.
- O ATHF ainda tem `attempted_not_vulnerable`: o ataque foi observado e o controle segurou. Vale incluir, porque um banco precisa reportar o controle que funcionou sem contá-lo como falso positivo `[FATO]`/`[INFERÊNCIA]`.

#### 3.4.3 Alternativas de modelo

**Alternativa A: enum plano de veredito** (ATHF e OCSF).
- Formato: `verdict ∈ {confirmed, suspected, attempted_not_vulnerable, benign, inconclusive}`, mais `not_tested`.
- Vantagens: simples, mapeável para OCSF `verdict_id` e para MISP.
- Desvantagens: funde execução e epistemologia; `inconclusive` vira lixeira; não separa "vazio sem cobertura" de "vazio com cobertura".
- Uso no harness: seria só o rótulo final do relatório `[INFERÊNCIA]`.

**Alternativa B: dois eixos com veredito derivado.** Execução e epistemologia ficam separadas; o veredito é calculado, não escolhido.

```
# por operação (query, MCP call, dork)
execution:  not_run | failed | partial(truncated|quota) | complete
coverage:   unknown | insufficient(reason) | unverified | verified(positive_control, population_n, window)
observation: observed(n) | not_observed

# por hipótese
status: open | supported | refuted | inconclusive(reason) | not_tested(reason)
# por caso (veredito final, derivado)
verdict: confirmed | suspected | attempted_not_vulnerable | benign | not_observed_in_scope | inconclusive | not_tested
```

Regras de transição (determinísticas, verificáveis por um `check`) `[OPORTUNIDADE]`:

1. `execution != complete` ⇒ a operação não pode sustentar nenhum `observation`; entra em Lacunas.
2. `observation = not_observed ∧ coverage ∉ {verified}` ⇒ conta como **ausência de evidência**; não pode refutar nem sustentar `benign`.
3. `observation = not_observed ∧ coverage = verified` ⇒ **comportamento não observado no escopo**; pode refutar uma predição *necessária* da hipótese.
4. Hipótese `refuted` ⇐ ∃ item de `refutes_if` observado, ou ∃ predição necessária no estado 3.
5. Hipótese `supported` ⇐ predições observadas **e** todas as alternativas na matriz têm ao menos um `-` diagnóstico.
6. `verdict = benign` ⇐ evidência benigna afirmativa citada (P3) **e** guarda estrutural satisfeita (P4), **e** ≥1 pivô executado (P5).
7. `verdict = confirmed` ⇐ hipótese maliciosa `supported` **e** `confirmation` com proveniência fora do corpus (P7).
8. `verdict = suspected` ⇐ hipótese maliciosa `supported` sem confirmação externa.
9. `verdict = inconclusive` ⇐ nenhum dos anteriores; **motivo obrigatório**, escolhido entre `budget_exhausted`, `coverage_unverified`, `contradictory_evidence` e `out_of_scope_pivot_denied`.
10. `verdict = not_tested` ⇐ GATE A falhou para todos os comportamentos; a lacuna de telemetria é o entregável (doc 08).

Vantagens: cada regra é checável por código; separa exatamente o que as falhas medidas confundem; o `dorkctl` já implementa o eixo de execução para dorks (L2) `[FATO]`.
Desvantagens: mais campos; exige registrar cobertura, que hoje ninguém mede; risco de preenchimento burocrático (o ATHF mediu 11% de frases circulares que passam no gate, R5-13) `[FATO]`.

**Alternativa C: massa de crença (subjective logic ou Dempster-Shafer).**
- Formato: cada hipótese tem opinião ω = (b, d, u, a), com crença, descrença, incerteza e taxa base, e b + d + u = 1 (Jøsang, *Subjective Logic*, Springer, 2016; Shafer, 1976) `[EXTERNO]`.
- "Ausência de evidência" mantém **u** alto. "Evidência de ausência" transfere massa para **d**. As fontes são fundidas por operadores formais (fusão cumulativa e média), e a confiabilidade da fonte (Admiralty) entra como desconto.
- Vantagens: representa incerteza de primeira classe, distingue os dois "vazios" sem enum e tem fusão formal entre fontes.
- Desvantagens: números atribuídos pelo LLM são pseudo-precisão (R5-22: calibração ruim de probabilidade verbal); difícil de auditar por humano; nenhuma referência de segurança lida usa isso.
- Uso possível: só como camada derivada das regras da Alternativa B, nunca como entrada do LLM `[INFERÊNCIA]`.

**Alternativa D: lógica de quatro valores (Belnap, 1977)** `[EXTERNO]`.
- Formato: {verdadeiro, falso, **ambos** (evidência contraditória), **nenhum** (sem evidência)} por proposição.
- Vantagens: mínima e expressiva para o conflito entre fontes, que o enum plano esconde.
- Desvantagens: não representa cobertura nem execução; precisa da B por baixo.

**Comparação.**

| Critério | A | B | C | D |
|---|---|---|---|---|
| Separa vazio sem e com cobertura | não | **sim** | sim (u × d) | não |
| Separa falha de execução | não | **sim** | não | não |
| Checável por código | sim | **sim** | parcial | sim |
| Resiste a número inventado pelo LLM | sim | sim | **não** | sim |
| Mapeia para OCSF / MISP / STIX | **direto** | derivado (perda documentada) | não | não |
| Custo de preenchimento | baixo | médio | alto | baixo |

`[REC. PRELIMINAR]` A evidência sustenta B como modelo interno, com A como projeção de saída (OCSF `verdict_id`, sighting MISP) e a perda documentada. C e D ficam como extensões opcionais. Não é decisão.

#### 3.4.4 Máquina de estados (Alternativa B, por hipótese)

```mermaid
stateDiagram-v2
    [*] --> open: hipótese com predicts[], refutes_if[], nula
    open --> not_tested: GATE A falhou para todos os comportamentos
    open --> open: operação failed/partial → Lacuna
    open --> open: vazio + coverage≠verified → ausência de evidência (alargar ou verificar cobertura)
    open --> refuted: item de refutes_if observado OU predição necessária não observada com coverage=verified
    open --> supported: predições observadas E alternativas com '-' diagnóstico
    open --> inconclusive: orçamento esgotado / cobertura não verificável / contradição (motivo obrigatório)
    refuted --> [*]: dispara reformulação (nova hipótese) ou encerra
    supported --> suspected: hipótese maliciosa sem confirmação externa
    supported --> benign: hipótese benigna com evidência afirmativa + guardas P4/P5
    suspected --> confirmed: confirmation{method, produced_by, attested_by humano}
    supported --> attempted_not_vulnerable: comportamento observado + controle nomeado segurou
    inconclusive --> open: nova coleta autorizada
```

#### 3.4.5 Mapeamento para os padrões (com perda)

| Estado interno | OCSF `verdict_id` | MISP sighting | STIX |
|---|---|---|---|
| confirmed | 2 True Positive | 0 sighting | Sighting `count ≥ 1` + `opinion: strongly-agree` |
| suspected | 4 Suspicious | 0 sighting (com tag de confiança) | Sighting + `confidence` 60–79 |
| attempted_not_vulnerable | 2 True Positive (+ disposição `Blocked`) | 0 sighting | Sighting |
| benign | 5 Benign / 1 False Positive | 1 false-positive | `opinion: disagree` |
| not_observed_in_scope | 0 Unknown (**perda**) | — | Sighting `count: 0`, com semântica não padronizada (**perda**) |
| inconclusive | 7 Insufficient Data | — | — |
| not_tested | 7 Insufficient Data (**perda**: funde com inconclusivo) | — | — |

Todos os valores de enum vêm de R5-21 `[FATO]`. O mapeamento é `[INFERÊNCIA]`. A regra do `AGENTS.md` "MISP é o registro oficial… Grave só achados validados" implica que só `confirmed`, `suspected` com rótulo e `benign` (como false-positive sighting) chegam ao MISP `[INFERÊNCIA]`.

### Q5: outras técnicas relevantes não listadas

| Técnica | Para quê | Método / fonte | Executor | Relevância para este harness |
|---|---|---|---|---|
| **Controle positivo (canário, replay, teste atômico)** | estimar a sensibilidade **s** e transformar "vazio" em "não observado com cobertura" | Security-Datasets e Atomic Red Team (`threat-hunting-benchmark/projects/E01.md`, `E03.md`) | D | **alta**: é o único caminho para o estado "evidência de ausência" (Q4) `[INFERÊNCIA]` |
| **Reconstrução de timeline (super-timeline)** | ordenar fatos heterogêneos e achar lacunas temporais | plaso / Timesketch `[EXTERNO]`; predicado `before` do ATH ("this makes no causal claim") `[FATO]` | D (ordenar) + L (narrar) | alta para incidente: o relatório já é narrativo |
| **Value of information / ganho de informação esperado** | escolher o próximo pivô que mais discrimina entre hipóteses, não o mais "interessante" | a diagnosticidade do ACH (R5-24); o `evidence_gap` do ATH ("which fact would most change which explanation is right", `investigator.py:185`) `[FATO]` | L com rubrica | média: antídoto à deriva (R5-02) |
| **Análise de linchpin e sensibilidade** | qual evidência, se falsa, derruba a conclusão | passo 6 do ACH vendorizado `[FATO]` | L + checagem D (a evidência linchpin tem 2 fontes?) | alta: liga a Admiralty à conclusão |
| **Detecção de engano (MOM, POP, MOSES, EVE)** | falsa bandeira, infraestrutura plantada, evidência fabricada | CIA *Tradecraft Primer* `[EXTERNO]`; o eixo "motivation to deceive" do Devil's Advocacy vendorizado `[FATO]` | L | média: atribuição e campanhas de marca |
| **Integridade da cadeia de evidência contra injeção** | texto do atacante dentro do log contamina o veredito | StateFence (2611.02605) `[DOC]`; o envelope `<untrusted>` do ATH `[FATO]` | D | **alta**: telemetria de phishing e malware é texto controlado pelo adversário |
| **Pyramid of Pain / Summiting the Pyramid** | preferir analítica comportamental a IOC; medir a robustez da analítica | Bianco (2013) `[EXTERNO]`; MITRE CTID (clone `summiting-the-pyramid` presente no scratchpad, não lido) | L (classificar) + D (rótulo) | média: liga CTI → hunting |
| **Peer group analysis** | "raro para este grupo", não "raro em geral" | UEBA clássico; a prevalência do RITA é a versão populacional `[FATO]` | D | alta com identidade e cloud |
| **Resolução de entidade** | o mesmo usuário com UPN, e-mail e SID; o mesmo host com hostname e IP por DHCP | junção com tabela de identidade e janela de lease | D | **alta**: falha aqui vira falso "não observado" |
| **Agrupamento de linhas de comando / URLs** | achar famílias e variantes sem regra prévia | TF-IDF + HDBSCAN; *embeddings* + clustering `[EXTERNO]` | F | média: o LLM rotula os clusters e não os forma |
| **Fingerprints de TLS e HTTP (JA3, JA4+)** | pivô de infraestrutura e cliente raro | "rare signature" do RITA `[FATO]`; FoxIO JA4+ `[EXTERNO]` | D | média; o harness já pivota por certificado (`cti-investigation/SKILL.md`) `[FATO]` |
| **Process mining / Markov de transições** | sequência rara de ações administrativas ou de sessão | pm4py; cadeia de Markov por usuário `[EXTERNO]` | F | baixa a média |
| **Analítica antifraude bancária** | velocidade de transação, dispositivo novo + beneficiário novo, grafo de contas *mula*, Lei de Benford em valores | regras de velocidade; grafo (networkx); Benford (Nigrini) `[EXTERNO]` | D | **alta para o contexto** (banco brasileiro, PIX), mas fora do escopo SIEM declarado: registrar como hipótese de escopo `[HIPÓTESE]` |
| **Propagação de risco por raridade em grafo** | priorizar entidades sem treino neural | 2611.33470 `[EXTERNO]` | D | média a alta |
| **Pré-registro de hunt** | evitar "achei, então era isso que eu procurava" | ATH `holdout-v1-windows-preregistration.md` `[FATO]`; Popper | D (hash e timestamp) | alta e barato: congelar `refutes_if` antes da query |

## 4. Limitações desta investigação

1. **Nada foi executado.** O ATH, o ATHF, o PEAK-Assistant, o huntagent e o RITA foram inspecionados de forma estática. Os números do ATH são os que os autores registraram em `docs/` e `reports/`, não reproduzidos.
2. **Vários papers foram lidos só pelo abstract**: SherAgent, ProvSeek, HunterAgent, OpenSec, 2611.33470, CORTEX, AHLERT, StateFence e LLM-as-an-Investigator. O ALERT-BENCH, o RCA, o ExCyTIn e o Popper foram lidos até 100k caracteres do HTML; os apêndices finais ficaram de fora. **Não localizei código do AIDA**; os números dele são só do paper.
3. **Os papers clássicos de método** da Q2 e da Q3 (Isolation Forest, LOF, STL, PELT, Antonakakis, Heuer, Kent, ICD 203, Jøsang, Belnap, Altman & Bland, Klein) são citados de conhecimento consolidado e marcados `[EXTERNO]`, sem releitura nesta sessão. As faixas de Kent e do ICD 203 devem ser conferidas no original antes de entrar em artefato normativo.
4. **Documentação de produto incompleta.** A página de *metrics* do YARA-L deu 404, e os algoritmos de *Anomaly* e *Content Anomaly* do Datadog Cloud SIEM não são públicos. As funções DuckDB citadas (`mad`, `entropy`) não foram verificadas na documentação da versão.
5. **Dhami et al. (2019)** foi citado pelo resumo da busca, sem leitura do artigo.
6. **Kamoi et al. (TACL 2024)** não foi verificado; está marcado como hipótese.
7. **Possível sobreposição com outros pesquisadores** (ATHF, PEAK-Assistant, HEARTH, Chronicle, Datadog). Aqui o recorte foi o laço investigativo, a analítica e a semântica de resultado; a avaliação desses projetos como framework ou integração cabe às outras frentes.
8. **Nenhuma busca usou dados do projeto.** Todas as consultas foram sobre temas públicos.
9. **Pendências** de maior valor:
   - (a) ler `investigator.py` e `v8.py` do ATH na íntegra (menu de probes, *sibling* e *prevalence probes*);
   - (b) localizar o código do AIDA, ou contatar os autores;
   - (c) ler a página de *metrics* do YARA-L por outro caminho;
   - (d) ler o Dhami et al. (2019) e o ICD 203 no original.
