# Quando especialização e paralelismo de agentes agregam valor em investigação

Ticket de pesquisa: issue #9 do mapa #1 (slug `agent-specialization`). Alimenta o ticket de decisão #19, "Arquitetura de agentes: especialização, paralelismo, autocrítica e validação independente". Esta nota **não decide**. Ela reexamina a conclusão anterior ("nenhuma divisão mostrou ganho") e separa as arquiteturas pela condição em que ajudam e pela condição em que pioram.

Data da coleta: 2026-11-27. Rótulos como em `docs/research/th-harness-evolution/06-handoff.md` §2: `[FATO]` (visto em código ou arquivo), `[DOC]` (documentação ou post do próprio autor do sistema), `[EXTERNO]` (paper ou medição de terceiros lida), `[INFERÊNCIA]`, `[HIPÓTESE]`.

## Pergunta

Que evidência existe (papers, harnesses, avaliações) de que agentes especializados, orquestrador com subagentes, paralelismo de hipóteses ou de fontes, revisor isolado, debate, autocrítica e refinamento iterativo melhoram investigação de segurança? Em que condições pioram? Quanto custam em tokens e latência? Separar **autocrítica e refinamento no mesmo contexto** de **validação independente em contexto separado**. Só o delta sobre R2 §1.5 e T2.

## Já coberto pela pesquisa anterior

Não repito o que está abaixo. Cito só o que muda.

| Ponto | Onde | Estado após esta nota |
|---|---|---|
| Nenhuma das 16 referências de R1/R2 mede o ganho de dividir em agentes; a divisão só se justificaria por fronteira de confiança, ferramenta ou canal de dados | R2 §1.5, §3.5 | **mantido** para as referências de código; **ampliado** com medições de terceiros (achados 4–9) |
| Dado da Elastic "especializados custam ~5,7× menos", não verificado | R2 §3.5 | **verificado** e qualificado (achado 7) |
| ALERT-BENCH: Self-Refine 16 corrigidas × 79 quebradas; CoVe 25 × 132; 74/95 reversões sem registro novo | T2 R5-01 | **confirmado** (achado 1) |
| AIDA F1 0,958 × 0,744, IC95% do ganho [0,165; 0,269]; "remover o Judge derruba 0,952 → 0,895" | T2 R5-01; `04` E4; `08` §1.3; OP-F2 | números **confirmados**, mas a **leitura** de que o ganho vem do revisor isolado **não se sustenta** (achado 2) |
| Huang et al.: autocorreção intrínseca degrada | T2 R5-12 | mantido; Kamoi et al., que estava como `[HIPÓTESE]`, agora **verificado** (achado 10) |
| Reflexão com sinal externo ajuda (ExCyTIn Reflect k=3) | T2 R5-04, §3.1.2 | **ampliado** com a ablação do ProvSeek (achado 11) |
| Debate multiagente: "P" (proposta sem medida) em segurança | T2 §3.1.2 | continua sem medida em segurança; evidência geral **acrescentada** (achado 12) |
| Juiz LLM com viés de autopreferência | T2 §3.1.2 (Panickssery) | mantido; não reexaminado |
| ProvSeek e CORTEX só pelo abstract | T2 §4 item 2 | **lidos** até a seção de resultados (achados 6 e 11) |
| Suporte a subagente isolado no Codex, pi e agy "não verificado" | `08` §4; Q-15 | Codex e pi **verificados** pela documentação; agy continua pendente (achado 14) |

## Achados

### A. Releitura do AIDA/ALERT-BENCH (R5-01)

Fonte: Tsegai, Kantchelian, Yao, **Gao**, "From Investigation Failures to Reliable SOC Agents: Understanding and Improving LLM-Based Alert Triage", arXiv 2610.10608 v1, 2026-10-07. https://arxiv.org/abs/2610.10608 · HTML https://arxiv.org/html/2610.10608v1. Lido por inteiro em duas passagens (0–100k e 100k–129k caracteres); a segunda passagem só tem referências e apêndices A e B (prompts). A página do arXiv não lista código nem dados ("Comments: Preprint"). A autoria em T2 omitiu Peng Gao.

1. **Os números de linha de base citados em T2 conferem.** `[EXTERNO]`
   - A melhor linha de base é a **Direct-Prompt**, a mais simples: F1 0,744, recall 0,596, FNR 40,4%, 5.075 tokens/alerta. As outras quatro ficaram entre 0,371 e 0,625.
   - Self-Consistency: recall 0,458, FNR 54,2%, 28.002 tokens. CoVe: F1 0,371, 33.438 tokens.
   - Self-Refine: 95 decisões mudadas, 16 corrigidas, 79 quebradas, 74 sem registro novo. CoVe: 157 mudadas, 25 corrigidas, 132 quebradas.
   - O próprio paper tem uma inconsistência menor: a faixa 0,371–0,625 contradiz o F1 de 0,550 do Self-Refine em IV-C.
   - Leitura `[INFERÊNCIA]`: gastar mais tokens dentro do mesmo agente (amostrar, revisar, verificar) piorou a triagem. Os 6,6× tokens do CoVe sobre o Direct-Prompt compraram o pior F1.

2. **A ablação não atribui o ganho ao revisor isolado.** `[EXTERNO]` Ablação sobre 300 alertas (54 de ataque), GPT-4.1. Nas palavras dos autores, "the Executor, Investigation Ledger, evidence interface, and alert set remain fixed. Only the reasoning roles and the component with final decision authority change."

   | Configuração | Quem decide | P | R | F1 | Tokens/alerta | Diferença para o completo |
   |---|---|---|---|---|---|---|
   | Only-Strategist | o próprio investigador | 0,909 | 0,926 | 0,917 | 6.737 | n.s., IC [−0,004; 0,093] |
   | No-Judge (Strategist + Adversary) | o Adversary | 0,850 | 0,944 | 0,895 | 14.589 | **significativa**, IC [0,008; 0,131] |
   | No-Adversary (Strategist + Judge) | o Judge, sem contestação | 0,929 | 0,963 | 0,946 | 15.383 | n.s., IC [−0,020; 0,061] |
   | AIDA completo | o Judge, após contestação | 0,980 | 0,926 | 0,952 | 36.988 | — |

   - Os autores escrevem: "the 300-alert experiment does not isolate a statistically significant contribution from the Adversary itself."
   - O único efeito significativo é **tirar a autoridade de decisão de quem contesta**. Quando o Adversary decide, os falsos positivos sobem de 1 para 9, "the same over-escalation direction" da autorrevisão.
   - O paper **não** ablaciona o ledger, o Executor determinístico nem o ônus de prova assimétrico. O ônus é atribuído ao Judge ("the Judge requires stronger evidence before closing"). O texto não diz se o Only-Strategist aplica alguma regra de descarte.
   - **Não há linha de base com o mesmo orçamento.** O AIDA completo gasta 33.942 tokens/alerta no conjunto inteiro, 6,7× a Direct-Prompt, com 4,3 chamadas de tool, 12,7 s e ~US$ 0,109 por alerta.
   - Os 300 alertas da ablação não são o conjunto em que a Direct-Prompt fez 0,744. Logo, 0,917 do Only-Strategist e 0,744 não são diretamente comparáveis.
   - Leitura `[INFERÊNCIA]`: a maior parte do salto 0,744 → 0,95 aparece já com **um** agente operando dentro do protocolo (tese explícita, Executor sem LLM, ledger append-only, interface de evidência), a ~1/5 dos tokens do completo. O que o paper mede como contribuição de "mais de um papel" é estreito: **quem contesta não deve decidir**. A frase de `04` E4 e OP-F2 ("único ganho medido: AIDA, revisor isolado") precisa ser reescrita.
   - Robustez: um dataset (AIT-LDSv2, 2 cenários), uma execução por configuração, sem código, sem réplica independente. O Qwen3.5 9B chegou a F1 0,952 com o protocolo; os outros modelos abertos ficaram entre 0,098 e 0,777 `[EXTERNO]`. O protocolo depende muito do modelo.

### B. Evidência geral controlada (fora de segurança)

3. **Multiagente com orçamento igual: média ≈ zero, variância alta, sinal dado pela estrutura da tarefa.** `[EXTERNO]` Kim et al. (Google), "Towards a Science of Scaling Agent Systems", arXiv 2512.08296 v3 (2026-04-08). https://arxiv.org/abs/2512.08296 · HTML até 100k de 191k caracteres. São 260 configurações, 6 benchmarks, 3 famílias de LLM e 5 arquiteturas (single, Independent, Centralized, Decentralized, Hybrid). "All MAS and SAS configurations were matched for total reasoning-token budget (mean 4,800 tokens per trial)", com iterações também igualadas.
   - Variação média dos sistemas multiagente sobre o agente único: **−0,3%**.
   - **Ajuda** em tarefa decomponível: Finance-Agent, Centralized, +80,8% (0,631 × 0,349). Ganhos pequenos em BrowseComp-Plus (+9,2%) e Workbench (+5,6%).
   - **Piora** em tarefa sequencial: PlanCraft, de −39,1% (Hybrid, o menos ruim) a −70,0% (Independent). SWE-bench Verified piora em todas as variantes. Terminal-Bench (o único com tarefas de segurança): Independent +1,7%, Centralized −19,2%.
   - **Saturação:** "tasks where single-agent performance already exceeds 45% accuracy experience negative returns from additional agents" (β = −0,236, p = 0,004).
   - **Muitas tools atrapalham a coordenação:** interação eficiência × tools β = −0,096 (p = 0,002); "tool-heavy tasks (e.g., 16-tool business workflows) suffer from multi-agent coordination overhead."
   - **Amplificação de erro por trace** (agente único = 1,0): Independent 17,2×, Decentralized 7,8×, Hybrid 5,1×, Centralized 4,4×.
   - **Custo:** overhead de tokens de +58% (Independent) a +515% (Hybrid). Turnos 3,6× a 6,2×. Sucesso por mil tokens: 67,7 no agente único contra 13,6 no Hybrid.
   - Robustez: melhor desenho experimental desta nota (orçamento igualado e muitas configurações). O modelo preditivo explica pouco (R² 0,373–0,413). Código não localizado na página.

4. **Paralelismo por fonte ganha em pesquisa ampla, com ~15× os tokens de um chat.** `[DOC]` Anthropic, "How we built our multi-agent research system" (2025). https://www.anthropic.com/engineering/multi-agent-research-system
   - Um orquestrador Opus 4 com subagentes Sonnet 4 "outperformed single-agent Claude Opus 4 by 90.2% on our internal research eval".
   - "token usage by itself explains 80% of the variance" no BrowseComp. Agentes usam ~4× os tokens de um chat, e sistemas multiagente ~15×.
   - Paralelizar os subagentes e as tools "cut research time by up to 90% for complex queries".
   - Onde não serve: "domains that require all agents to share the same context or involve many dependencies between agents"; "LLM agents are not yet great at coordinating and delegating to other agents in real time".
   - Leitura `[INFERÊNCIA]`: o ganho é sobretudo **mais tokens gastos em busca paralela de amplitude**, sem orçamento igualado. Vale para "achar tudo sobre X em fontes independentes", não para uma cadeia de pivôs em que cada passo depende do anterior.
   - Robustez: eval interno, sem dados públicos.

5. **Subagentes paralelos sem contexto compartilhado tomam decisões conflitantes.** `[DOC]` Walden Yan (Cognition), "Don't Build Multi-Agents", 2025-06-12. https://cognition.com/blog/dont-build-multi-agents
   - Princípios: "Share context, and share full agent traces, not just individual messages"; "Actions carry implicit decisions, and conflicting decisions carry bad results".
   - O post recomenda um agente linear e, para tarefas longas, um modelo que comprime o histórico. Descreve os subagentes do Claude Code como restritos a "answering well-defined questions".
   - Robustez: argumento de engenharia, sem números. Contraponto direto ao achado 4.
   - Complemento `[EXTERNO]`: Cemri et al., "Why Do Multi-Agent LLM Systems Fail?" (MAST), arXiv 2503.13657 v3, https://arxiv.org/abs/2503.13657. São 1.600+ traces de 7 frameworks e 14 modos de falha em 3 categorias (desenho do sistema, desalinhamento entre agentes, verificação da tarefa), κ = 0,88. O abstract diz que os ganhos em benchmarks "are often minimal". Só o abstract foi lido.

### C. Segurança: especialização por função ou por fonte

6. **Triagem multiagente com tools e teto de turnos iguais: ganho real a 5,7× os tokens.** `[EXTERNO]` Wei et al., "CORTEX: Collaborative LLM Agents for High-Stakes Alert Triage", arXiv 2510.00311 v1 (NeurIPS 2025). https://arxiv.org/html/2510.00311v1
   - Papéis: orquestrador, agente de análise de comportamento, agentes de coleta de evidência (SIEM, identidade, ativos) e agente de raciocínio.
   - Linha de base ReAct com "the same typed tools as CORTEX", "Tool budget and turn caps are matched".

   | Sistema | F1 acionável | F1 não acionável | FPR | Tokens de saída | Tool calls | Latência mediana |
   |---|---|---|---|---|---|---|
   | Prompt-only | 0,61 | 0,73 | 29,8% | 2.100 | 0 | 28 s |
   | ReAct (tools) | 0,66 | 0,77 | 24,9% | 4.152 | 1,3 | 44,6 s |
   | CORTEX | 0,78 | 0,86 | 14,2% | 23.600 | 3,1 | 152,4 s |

   - Leitura `[INFERÊNCIA]`: com o mesmo teto, o agente único **parou cedo** (1,3 tools contra 3,1). O ganho é compatível com "obrigar a coletar evidência antes de decidir", que um protocolo de agente único também imporia. O paper não testa isso e **não tem ablação** por papel.
   - Robustez: dados de "ten-plus scenarios" de produção, código não informado, sem IC.

7. **Elastic em produção: especializar barateia, e o que barateia é a metodologia inline e a orquestração determinística.** `[DOC]` Três posts da Elastic Security Labs, verificados agora. O dado de R2 §3.5 estava correto, mas a amostra pareada é pequena.
   - **Custo.** Jewitt, "When to inline your agent's skills for a 5× cost reduction", 2026-07-24. https://www.elastic.co/security-labs/blog/agentic-soc-token-budget-architecture
     - São 36.822 conversas e ~8 bilhões de tokens, 99,3% em Claude Sonnet 4.5.
     - Rota Windows: ~113k tokens (US$ 0,69) no fluxo especializado contra ~649k (US$ 3,42) num agente com 14 skills sob demanda, ou 5,7×. Rota Higher-Order: ~3,0×.
     - Teste pareado macOS (4 alertas, 1 execução cada): inline com 4 chamadas, 43k tokens, 41 s, ancestralidade de processo traçada em 4/4. Com skills: 12 chamadas, 347k tokens, 148 s, ancestralidade em **2/4**.
     - O custo vem de cada carga de skill (uma chamada a mais, 600–1.500 tokens que ficam no contexto), de cada chamada reler o histórico (~36k tokens de entrada em média) e de chamadas só de raciocínio (57–60% contra 25%).
     - O fluxo especializado também faz **enriquecimento determinístico de 15+ fontes** e fecha alertas de baixo risco antes de qualquer LLM. Parte do ganho vem daí, não da divisão em agentes `[INFERÊNCIA]`.
     - O autor avisa: "directionally correct, not laboratory precision"; a comparação de rota usa 5 execuções do agente único.
   - **Contexto.** Musquez, "How we took AI alert triage from 60% to 92% accuracy", 2026-08-25. https://www.elastic.co/security-labs/blog/alert-triage-agentic-soc-self-correcting-agents
     - Três agentes em sequência: Pattern Finder **sem tools** (só os dados passados), L1 Investigation com tools e Summarizer sem tools.
     - A acurácia subiu de ~60% para 92% "without switching models", atribuída a guias por regra, risco do usuário e casos fechados dos últimos 30 dias.
     - Não há ablação, tamanho de amostra nem taxa de falso negativo. A verdade é a decisão do analista.
   - **Revisão adversarial.** Kakavas, "triage HackerOne reports for $2 each, 85% as well as a human", 2026-08-04. https://www.elastic.co/security-labs/blog/ai-vulnerability-triage-bug-bounty-hackerone
     - A revisão adversarial é um segundo estágio obrigatório. Ela tem o relatório original mas não a análise "until it forms its own assessment", e pontua o CVSS **antes** de ler o escore da análise "to detect anchoring bias".
     - Na discordância, não decide: o caso vai a um humano com as duas posições.
     - Concordância com humanos: 85% em 764 casos de desfecho conhecido, ~US$ 2 por relatório. A revisão pegou ancoragem ou regra mal aplicada em "roughly 15% of cases".
     - Não há número de quantas correções da revisão estavam erradas. A calibração usou o mesmo corpus em que o sistema foi ajustado.

8. **Especializar por canal de dados ajuda quando o bruto não cabe; hierarquia aninhada piora.** `[EXTERNO]` Fumero et al., "CyberSleuth", arXiv 2508.20643 v2. https://arxiv.org/html/2508.20643v2 · código em https://github.com/stefanofumero/LLM_Agent_Cybersecurity_Forensic (não lido). Forense de ataque web a partir de PCAP, 20 incidentes, GPT-4o, 3 execuções, teto de 25 passos.

   | Arquitetura | Serviço | CVE | MCC de sucesso | Passos | Tokens de entrada | Custo |
   |---|---|---|---|---|---|---|
   | SA (agente único, leitor de pacotes) | 0,45 | 0,28 | −0,11 | 18,1 | 5,48M | US$ 14,48 |
   | TEA (principal + subagente tshark aninhado) | 0,58 | 0,35 | 0,00 | 11,3 | 4,37M | US$ 12,15 |
   | FRA (principal + resumidor de fluxos) | 0,67 | 0,45 | 0,45 | 5,5 | 3,86M | US$ 10,78 |

   - Sobre o agente único: "erratic search causes a waste of input tokens and leads the model to eventually lose focus".
   - Sobre o TEA: o principal "often issues broad prompts" e o subagente devolve resultado inconclusivo, um "coordination gap".
   - Confusor: o SA e o FRA recebem **representações de dado diferentes** (lista de pacotes × resumo de fluxo), com tools e prompts diferentes. O ganho mistura divisão e compressão do dado `[INFERÊNCIA]`.
   - O FRA "cannot revisit raw data or re-query the summariser" e perde evidência de transporte (TCP reset em SSH). O resumidor esconde o evento raro, como o P6 de R2 já previa `[EXTERNO]`.
   - Há inconsistências de custo entre as tabelas 4 e 5 do paper.

9. **Em IR de mesa, o conteúdo pesa mais que a estrutura do time.** `[EXTERNO]` Liu & Anwar, "AutoBnB-RAG", arXiv 2508.13118 v2. https://arxiv.org/html/2508.13118v2. Backdoors & Breaches simulado, GPT-4o, 30 execuções por estrutura, 8 estruturas (centralizada, descentralizada, hierárquica e argumentativa, cada uma homogênea ou heterogênea).
   - Sem RAG, as estruturas ficam entre 20,0% e 33,3% de vitória. Com RAG-News, entre 43,3% e 70,0%.
   - Os times "argumentativos" (debate) não lideram nenhuma condição. O paper não tem testes de significância nem linha de base de agente único.
   - Leitura `[INFERÊNCIA]`: trocar a organização dos agentes moveu ~13 pontos; dar informação moveu 20 a 40.

### D. Autocrítica e refinamento no mesmo contexto × validação independente

10. **Autocrítica sem sinal externo não funciona; verificador externo confiável funciona.** `[EXTERNO]`
    - Kamoi et al., "When Can LLMs Actually Correct Their Own Mistakes?", TACL 12:1417–1440 (2024), arXiv 2406.01297. https://arxiv.org/abs/2406.01297
      - "no prior work demonstrates successful self-correction with feedback from prompted LLMs", salvo em tarefas excepcionalmente adequadas.
      - "self-correction works well in tasks that can use reliable external feedback".
      - Os trabalhos anteriores superestimaram o efeito com avaliações injustas.
      - Fecha a `[HIPÓTESE]` de T2 R5-12. Só o abstract foi lido.
    - Stechly, Valmeekam, Kambhampati, arXiv 2402.08115. https://arxiv.org/abs/2402.08115
      - Com GPT-4 em Game of 24, coloração de grafos e planejamento STRIPS: "significant performance collapse with self-critique" contra "significant performance gains with sound external verification".
      - "merely re-prompting with a sound verifier maintains most of the benefits". Só o abstract foi lido.
    - Leitura `[INFERÊNCIA]`, alinhada a T2 §3.1.2: o que funciona é o **verificador**, não o segundo agente. Um predicado checado por código (ATH `claims.py`, ATHF `verdicts.py`) é um verificador confiável. Um segundo LLM é só parcialmente confiável e tem de ser desenhado para isso (achado 13).

11. **Refinamento iterativo que busca evidência nova é o componente de maior efeito medido em forense.** `[EXTERNO]` Mukherjee & Kantarcioglu, "ProvSeek", arXiv 2508.21323 v2. https://arxiv.org/html/2508.21323v2 (até 100k de 154k caracteres). Proveniência DARPA (CADETS, THEIA, CLEARSCOPE) e OpTC.
    - Sem o **Follow-Up Agent**, que refina o plano e busca evidência que "supports or refutes" a hipótese, o F1 cai de 0,89 para 0,55 (CADETS E3), de 0,93 para 0,51 (THEIA E5) e de 0,93 para 0,57 (OpTC).
    - O laço custa ~4,4× tokens (THEIA: 540K contra 122K) e eleva a latência para dezenas de minutos.
    - Sem as engines de recuperação de dado, o F1 vai a 0,00–0,10, com ~10M tokens e 18–21 h no OpTC.
    - Não há ablação "agente único × papéis". O código é anunciado num link anonimizado, não verificado.
    - Leitura `[INFERÊNCIA]`: confirma a distinção de T2. O refinamento que **traz informação nova do ambiente** ganha muito; a revisão que relê o mesmo contexto (Self-Refine, CoVe no ALERT-BENCH) perde.

12. **Debate simétrico ≈ voto; debate com assimetria de informação ajuda um juiz menos informado.** `[EXTERNO]` Só abstracts.
    - Choi, Zhu, Li, "Debate or Vote", NeurIPS 2025 (spotlight), arXiv 2508.17536. https://arxiv.org/abs/2508.17536
      - Em 7 benchmarks de NLP, "Majority Voting alone accounts for most of the performance gains typically attributed to MAD".
      - Prova que o debate "induces a martingale over agents' belief trajectories", isto é, não melhora a correção esperada sem viés para correção.
    - Smit et al., "Should we be going MAD?", arXiv 2311.17371. https://arxiv.org/abs/2311.17371
      - O debate "do[es] not reliably outperform other proposed prompting strategies" como self-consistency.
      - Algumas variantes ganham com ajuste de hiperparâmetro, mas são "difficult to optimize".
    - Khan et al., "Debating with More Persuasive LLMs Leads to More Truthful Answers", arXiv 2402.06782. https://arxiv.org/abs/2402.06782
      - Debatedores com a informação e juízes sem ela: 76% contra 48% (modelos) e 88% contra 60% (humanos) na linha ingênua.
    - Leitura `[INFERÊNCIA]`:
      - O voto, e portanto o debate simétrico, tende à resposta mais comum. Em triagem, essa resposta é "benigno" (Self-Consistency no ALERT-BENCH, recall 0,458).
      - O desenho que tem apoio é **assimétrico**: um lado defende com acesso à evidência, um terceiro decide sem ter feito a investigação. É a forma do AIDA (Judge) e da Elastic (humano na discordância).
      - Nada disso foi medido em CTI.

13. **Desenho do validador independente: o que a evidência especifica.** Junta os achados 2, 7, 10 e 12.
    - **Isolar o raciocínio** do investigador. O AIDA dá ao Adversary "evidence-only view", e a Elastic esconde a análise até a revisão formar a sua `[EXTERNO]`/`[DOC]`.
    - **Formar o juízo antes de ler o do investigador.** A Elastic pontua o CVSS antes de ver o escore, contra ancoragem; cerca de 15% dos casos tinham ancoragem ou regra mal aplicada `[DOC]`.
    - **O contestador não decide.** No AIDA, dar a decisão ao Adversary produz sobre-escalação (FP 1 → 9). Na Elastic, a discordância vai para um humano `[EXTERNO]`/`[DOC]`.
    - O que **não** está demonstrado: que um contestador LLM isolado acrescente acerto estatisticamente distinguível sobre um agente único que já opera com tese comprometida, executor determinístico e ledger (achado 2) `[EXTERNO]`.
    - O valor que resta ao revisor é de **auditoria e de calibração** (pegar ancoragem e regra mal aplicada, rebaixar confiança). Esse valor não se mede só em F1 `[INFERÊNCIA]`.

### E. Paralelismo de hipóteses ou de fontes

- Não encontrei estudo de segurança que compare investigar hipóteses concorrentes **em paralelo, por agentes separados**, contra mantê-las num estado único (ATH, R5-14). A pesquisa por "multi-agent vs single-agent SOC triage threat hunting ablation" não achou nenhum `[INFERÊNCIA]`. O survey arXiv 2608.28490 põe a triagem de alertas em ~2% e o hunting em ~1% dos trabalhos sobre agentes de segurança `[EXTERNO, snippet de busca]`.
- Por analogia `[INFERÊNCIA]`, com base nos achados 3–5:
  - fontes independentes (VT, Shodan, urlscan, crt.sh sobre o mesmo IOC) são **decomponíveis** e paralelizáveis com baixo risco de decisão conflitante;
  - pivôs encadeados (o resultado de um define a próxima query) são **sequenciais**, o regime em que o multiagente perde de 39% a 70%;
  - hipóteses concorrentes sobre a mesma evidência pedem **contexto compartilhado** (a matriz ACH compara as hipóteses entre si), que é a condição de fracasso citada pela Anthropic e pela Cognition.
- Se houver paralelismo, os dados de amplificação de erro (Independent 17,2× contra Centralized 4,4×) indicam **agregação central com verificação** em vez de agentes independentes cujas saídas se somam `[EXTERNO]`/`[INFERÊNCIA]`.

### F. Portabilidade do revisor (delta para `08` §4 e Q-15)

14. Capacidades verificadas na documentação oficial em 2026-11-27 `[DOC]`:
    - **Claude Code.** "Each subagent runs in its own context window with a custom system prompt, specific tool access, and independent permissions". Há `tools` (lista de permitidas) e `disallowedTools`, e o modelo é escolhido por agente. Definições ficam em `.claude/agents/`. Subagentes aninham até 3 níveis. https://code.claude.com/docs/en/sub-agents
    - **Codex.** "Current Codex releases enable subagent workflows by default". Os agentes ficam em `.codex/agents/*.toml` (`name`, `description`, `developer_instructions`, `model`…). Os subagentes **herdam o sandbox, as aprovações e os servidores MCP** do pai, e "a custom agent file can't replace them". Dá para desligar shell, apps e plugins por `features.*`, mas a página não mostra como tirar MCP de um agente. "subagent workflows consume more tokens than comparable single-agent runs". https://learn.chatgpt.com/docs/agent-configuration/subagents.md (redirecionado de developers.openai.com/codex/subagents)
    - **pi.** "skips features like sub-agents and plan mode". Oferece modo print/JSON, RPC e SDK. https://github.com/badlogic/pi-mono/blob/main/packages/coding-agent/README.md
    - **agy.** Não verificado.
    - Leitura `[INFERÊNCIA]`:
      - um "revisor sem tools" só é imposto pelo runtime no Claude Code; no Codex depende de instrução;
      - no pi exigiria extensão ou um processo separado;
      - a forma mais uniforme entre os 4 runtimes é um **processo separado**, que recebe só o ledger e a tese por arquivo, mais uma checagem no `cases.py check`. É uma das alternativas já listadas em Q-15.

### Síntese por mecanismo

| Mecanismo | Ajuda quando | Piora quando | Custo medido | Robustez |
|---|---|---|---|---|
| Protocolo num agente só (tese explícita, executor sem LLM, ledger) | triagem com evidência recuperável | modelo fraco (Llama 8B: F1 0,098) | ~6,7k tokens/alerta (Only-Strategist) | 1 paper, sem código, ablação sem IC significativo contra o completo |
| Juiz separado de quem contesta | evita sobre-escalação | — | +~22k tokens sobre o Strategist com contestação | 1 paper; único efeito significativo da ablação |
| Contestador isolado (só evidência) | auditoria, ancoragem (~15%, Elastic) | quando decide sozinho (FP 1 → 9) | ~2× tokens do Strategist | AIDA não isola efeito; Elastic sem taxa de erro da revisão |
| Autocrítica, Self-Refine, CoVe no mesmo contexto | quase nunca sem sinal externo | sempre que não há informação nova (16 × 79; 25 × 132) | 5–7× tokens | convergente: ALERT-BENCH, Huang, Kamoi, Stechly |
| Refinamento com busca de evidência nova | forense com dado disponível (ProvSeek +0,34–0,42 F1) | sem dado para buscar; latência | ~4,4× tokens; dezenas de minutos | 1 paper com ablação; código anonimizado |
| Subagente por canal de dados (resumidor) | bruto que não cabe no contexto (PCAP, logs) | esconde o evento raro; sem re-query | **menos** tokens (−30% no CyberSleuth; até 5,7× menos na Elastic) | 2 fontes com confusores (representação, pré-enriquecimento) |
| Metodologia inline no especialista × skill sob demanda | rota repetitiva e conhecida | rota nova (não medido) | 3–5,7× menos tokens | produção Elastic, amostra pareada de 4 alertas |
| Orquestrador + especialistas (pipeline por função) | triagem com coleta obrigatória (CORTEX FPR 24,9 → 14,2%) | hierarquia aninhada (CyberSleuth TEA); tarefa sequencial | 5,7× tokens, 3,4× latência (CORTEX) | sem ablação por papel |
| Paralelismo de fontes ou subtarefas | busca ampla e decomponível (+80,8%; +90,2%) | tarefa sequencial (−39 a −70%); agente único já > 45%; muitas tools | +58% a +515% tokens; ~15× chat | Kim et al. com orçamento igualado; Anthropic sem |
| Debate simétrico | — (≈ voto) | tende à classe majoritária | N × rodadas | geral, abstracts; nada em segurança |

## Implicações para o ticket dependente (#19)

Sem decidir. O que esta pesquisa muda nos insumos de `04` E4, `08` §2 e OP-F2:

1. **A premissa "nenhuma divisão mostrou ganho" não vale mais como está.** Há ganhos medidos de especialização em segurança: CORTEX (FPR −10,7 pontos), CyberSleuth (CVE 0,28 → 0,45 com menos tokens) e Elastic (custo 3–5,7× menor, mais aderência ao procedimento). Os três vêm com confusores (orçamento de tokens desigual, representação de dado diferente, pré-enriquecimento determinístico) e sem ablação por papel. O ticket pode tratar a especialização como alternativa viável **condicionada** ao tipo de tarefa, e não descartá-la.
2. **A premissa "o único ganho medido é o revisor isolado" também não vale como está.** O AIDA mede que **quem contesta não deve decidir** e não mede ganho significativo do contestador. A maior parte do salto aparece com um agente dentro de um protocolo com executor determinístico e ledger. As alternativas A e C de E4 deveriam ser comparadas com esse dado.
3. **Autocrítica no mesmo contexto e validação independente são mecanismos diferentes**, com evidência de sinais opostos. Refinamento com informação nova do ambiente é um terceiro mecanismo, com o maior efeito medido (ProvSeek). O ticket pode tratar os três em linhas separadas.
4. **A estrutura da tarefa decide.** No harness, consultar várias fontes de enriquecimento sobre o mesmo IOC é decomponível. Pivotar e fechar veredito é sequencial e de contexto compartilhado. As duas coisas podem ter arquiteturas diferentes `[INFERÊNCIA]`.
5. **Especialização por canal de dados ganha relevância com telemetria.** O ganho de CyberSleuth e Elastic aparece quando o bruto (PCAP, logs) estoura o contexto. Com só enriquecimento MCP, de respostas pequenas, o ganho esperado é menor `[INFERÊNCIA]`. Isso liga a decisão a E1 e ao modo telemetria, e ao risco do resumidor esconder o evento raro (P6 de R2).
6. **O custo é parte do resultado.** Os multiplicadores medidos vão de 2× a 15× em tokens e de 3× a dezenas de minutos em latência. A única fonte que iguala o orçamento (Kim et al.) encontra média ≈ 0. Uma comparação justa no próprio harness (OP-I1) precisaria igualar o orçamento entre as arquiteturas.
7. **Portabilidade:** um revisor com tools removidas só é imposto pelo runtime no Claude Code. No Codex ele herda MCP e sandbox; o pi não tem subagente. Isso pesa a favor de mecanismos em código (`cases.py check`, processo separado) para qualquer regra que tenha de valer nos 4 runtimes.

## Limitações e pendências

- **Nada foi executado nem reproduzido.** Todos os números são dos autores. Os repositórios citados (CyberSleuth, ProvSeek) não foram lidos.
- **Leitura parcial.** O AIDA foi lido inteiro. CyberSleuth, CORTEX, Kim et al. e ProvSeek, só até 100k caracteres do HTML: o corpo e as tabelas principais, sem todos os apêndices. MAST, Kamoi, Stechly, Choi, Smit, Khan e IRCopilot, só pelo abstract. Os números foram extraídos por um leitor automático de página; os que sustentam conclusões (tabelas da ablação do AIDA, de Kim et al. e do CORTEX) devem ser conferidos no PDF antes de entrar num ADR.
- **Sem código do AIDA:** a pendência (b) de T2 §4 continua aberta. Também não se sabe se o Only-Strategist aplica o ônus assimétrico.
- **Evidência específica de CTI ou OSINT: nenhuma.** Tudo o que está aqui é triagem de alerta, forense ou IR de mesa. A transferência para enriquecimento de IOC e caça de abuso de marca é `[INFERÊNCIA]`.
- **Paralelismo de hipóteses por agentes separados** não tem estudo em segurança; o que está na seção E é analogia.
- **Posts de fornecedor** (Anthropic, Cognition, Elastic) são `[DOC]`: dados internos, sem avaliação independente.
- **IRCopilot** (arXiv 2505.20945) e **AutoBnB** original (arXiv 2412.00652) não foram lidos além do abstract ou do snippet; o abstract do IRCopilot não tem ablação de papéis.
- **agy:** suporte a subagente não verificado. No Codex, falta confirmar se há como remover MCP de um subagente por outra via (perfil, `disabled_tools`).
- **SoK de segurança multiagente** (arXiv 2609.00595, https://arxiv.org/abs/2609.00595) só pelo abstract. Ele indica que compor agentes cria riscos que checagens por agente não veem, mas a nota não mediu isso. É insumo para a frente de segurança (T8), não para esta.
