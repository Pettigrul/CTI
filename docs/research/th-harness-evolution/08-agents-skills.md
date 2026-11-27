# 08 — Agents & Skills Research

Entregável 13.7. Junta o que as frentes R1–R3 (harnesses e skills), T2 (raciocínio) e T8 (segurança) dizem sobre **como o agente deve ser organizado**, que skills faltam e como elas se testam. O detalhe e os caminhos de arquivo estão nas fontes citadas.

---

## 1. O que as referências mostram sobre organização de agentes

1. **"Agentic threat hunting" cobre coisas muito diferentes.** Só SHERLOCK e Vigil rodam um laço em que o modelo escolhe a próxima query a partir do resultado. O Hecate é um pipeline fixo, com pivôs decididos por regra. O defending-code tem o melhor *método* de laço (ledger, seed sweeps, pivô por entidade, critério de parada), mas só como instrução de skill. `[FATO]` R1 §1.1.
2. **A qualidade está em onde ficam as regras epistêmicas, não no prompt.** O Vigil recusa `conclude_hunt` por código, com o motivo, e o SHERLOCK recusa um achado que não cite `query_id` executado. No harness, as mesmas regras estão só em prosa. `[FATO]` R1 §1.2.
3. **Nenhuma divisão em vários agentes mostrou ganho verificável** nas 16 referências de R1 e R2. `[FATO]` R2 §1.5. O único ganho medido de "mais de um papel" é o revisor isolado do AIDA (F1 0,958 × 0,744). Ele vem do contexto separado, não do número de agentes. `[EXTERNO]` R5-01.
4. **Autocrítica no mesmo contexto piora.** No ALERT-BENCH, o Self-Refine corrigiu 16 acertos e quebrou 79. `[EXTERNO]` R5-01, R5-12.
5. **Avaliação de suficiência separada ajuda o laço.** O SecurityClaw pergunta `satisfied` e `missing[]` e proíbe repetir a mesma skill sem mudar os parâmetros. `[FATO]` R2 §1.9.
6. **O estado e a proveniência gerados pelo código são raros.** Só o CrowdSentinels grava automaticamente cada busca (tool, query, contagem). Os outros dependem do modelo para citar. `[FATO]` R2 §1.7.
7. **Egress por fase é a defesa de injeção mais forte encontrada.** No SHERLOCK, a busca na web roda num registro separado, antes do laço; durante a investigação o agente não tem tool de saída. `[FATO]` R1 §1.6.

## 2. Papéis possíveis e o que a evidência diz de cada um

| Papel | Existe hoje? | Evidência a favor | Evidência contra | Implementação mínima |
|---|---|---|---|---|
| Investigador generalista + skills | sim | portável nos 4 runtimes | o contexto acumula bruto de MCP (L13) | — |
| **Revisor isolado** (vê só o ledger e a tese) | não | AIDA, Vigil `critic`, SHERLOCK análise final sem tools | custo; vira teatro se vazar o raciocínio | subagente sem tools antes de `concluido` (R1 P16) |
| **Leitor em quarentena** (lê conteúdo não confiável, devolve JSON revalidado) | não | Vigil, CaMeL | não impede manipulação texto→texto | subagente sem tools com schema de saída |
| Avaliador de suficiência | não | SecurityClaw | um passo a mais | passo de fechamento na skill |
| Planejador de hunt | não | ATH (hipóteses concorrentes), PEAK-Assistant | sem ganho medido isolado | plano tipado (OP-B5) preenchido pelo próprio investigador |
| Especialistas por fonte (SecOps, Datadog, OSINT) | não | — | nenhum ganho mostrado; handoff perde detalhe | skills com references por plataforma |
| Relator | não | — | o relatório deveria ser uma vista gerada (OP-G1) | vista gerada do ledger |

`[REC. PRELIMINAR]` Generalista + revisor isolado + componentes determinísticos. A quarentena é opção para o modo telemetria. Especialização por fonte vai para skills e references, não para agentes.

## 3. Skills: lacuna, anatomia e fontes

### 3.1 Lacuna

- Nenhuma das 5 skills cobre log, SIEM, linguagem de query, Sigma ou YARA-L. `[FATO]` R3 §1.3.
- Não há eval de ativação. O `doctor.sh` só confere que `name:` bate com o diretório. `[FATO]`
- Nada confere que as tools citadas nas skills (por exemplo `darknet.stealer_domain`, `cti-extra.censys_host`) existem no inventário MCP. `[FATO]`
- A lacuna é de **conteúdo e de teste**, não de formato. As skills atuais já são boas no formato: o `google-dorking` tem árvore de procedimento, mapa de capacidade com fallback e script determinístico. `[FATO]` R3 §1.10.

### 3.2 Anatomia de uma skill de hunting (R3 §3.5)

Os elementos que aparecem juntos nas melhores skills lidas:

1. Description que dispara no pedido certo e **nomeia as irmãs que não deve disputar**.
2. Escolha do procedimento antes do primeiro passo (árvore objetivo → procedimento).
3. Mapa de capacidade com alternativa (tool → fallback → export do operador).
4. Prontidão de dados antes da query (schema real, população, janela).
5. Hipótese com discriminador e expectativa dos dois lados.
6. Query na linguagem e no schema reais, com a armadilha de campo ao lado.
7. Script determinístico onde o modelo erra (sintaxe, paginação, estatística).
8. Limites de execução explícitos (janela, linhas, polling).
9. Limiares numéricos de triagem, **iguais no texto e no script** (contraexemplo: R3-07).
10. Vocabulário de resultado que separa ausência de cegueira.
11. Portão humano antes de escrever no ambiente.
12. Dado recuperado é dado: uma linha no topo, positiva e específica.
13. Conteúdo pesado atrás de um ponteiro condicional.
14. Entregável com a query *verbatim*, o escopo e as limitações.
15. Desculpas típicas já respondidas ("nada achado, estamos limpos").
16. Prova de que funciona: teste do script, de forma e de ativação.

Os exemplos de cada elemento, com caminho de arquivo, estão em R3 §3.5. O `google-dorking` já tem pelo menos os elementos 2, 3, 7 e 10.

### 3.3 Skills candidatas

| Candidata | O que cobre | Fonte principal | Alternativas | Depende de |
|---|---|---|---|---|
| Hunting em SIEM e logs (`siem-hunt` ou `log-hunt`) | árvore de 4 métodos, capacidade SecOps/Datadog/arquivo, taxonomia do zero, limites, armadilhas de agregação | `google/skills secops-hunt` (Apache-2.0); `dd-logs`; Vectra `mode-ti-hunt`; security-investigator | vendorizar × escrever × uma por plataforma | Q-01; OP-A3; OP-B1/B4 |
| Engenharia de detecção | estados do candidato, gates em camadas, portão humano | `secops-detection-engineering`; ADEF; Splunk `contentctl` | Sigma opcional × nativo | Q-06; OP-H1 |
| Análise de logs fornecidos | perfilamento, store local, analítica | defending-code `dnr-hunt` ("files first") | — | OP-B1 |
| Revisão adversarial | rodar o revisor isolado | AIDA; R1 P16 | skill × hook × etapa do `check` | OP-A4, OP-F2 |
| Conhecimento de detecção | consultar o `detctl` | precedente `google-dorking` | MCP × CLI | OP-D2 |

Na `google/skills`, três pontos pedem cuidado antes de qualquer adoção:
- as referências trazem afirmações datadas (M-Trends 2026, avisos CISA `AA26-*`);
- um bloco de atribuição de uso marca as chamadas `gcloud` com `CLOUDSDK_METRICS_REQUEST_ATTRIBUTION`;
- o validador YARA-L de 633 linhas não tem teste.

A cópia em `google/mcp-security` está defasada: ainda usa `network.ip`, um campo UDM inválido. `[FATO]` R3 §1.1–2.

Não adotar `mukul975/Anthropic-Cybersecurity-Skills`: a qualidade por skill é irregular e o limiar no texto diverge do script. O `adversarygraph` tem licença que proíbe uso organizacional sem aprovação. `[FATO]` R3 §1.6–7.

### 3.4 Teste de skill

| Nível | Como | Fonte | Mede |
|---|---|---|---|
| Forma | lint (`name`, `description`, tamanho) | `mukul975` baseline que só diminui | estrutura |
| Coerência | nomes `servidor.tool` das skills × `tools/list` real | R3 §1.3 | deriva de inventário |
| Ativação | `evals/cases.jsonl` com `expect_skill`, `also_acceptable`, `trap_for` | `trilwu/secskills` | roteamento; a medição viva exige um Claude novo |
| Comportamento | cenário no eval (OP-I1) | Vigil, Hecate, SOCBench | qualidade investigativa |

O `claude plugin eval` não carrega `CLAUDE.md`, hooks nem `.mcp.json` (T7-21). Ele testaria uma skill fora das regras do harness.

## 4. Portabilidade entre os 4 runtimes

O harness roda igual em Claude Code, Codex, pi e agy. Nenhuma referência tem isso (R1 §1.10). Cada peça nova precisa declarar onde existe:

| Peça | Claude Code | Codex | pi | agy | Observação |
|---|---|---|---|---|---|
| Skill em `.agents/skills/` | sim | sim | sim | sim | `[DOC]` `docs/AMBIENTE.md` §8 |
| Hook PreToolUse (`guard.py`) | sim (falha aberto) | **não**: só `disabled_tools`, sem "ask" | extensão TS | `hooks.json` | `[FATO]` T8 L-1, L-2 |
| Gate de Bash, WebFetch, WebSearch | não | não | não | não | `[FATO]` T8 |
| Subagente isolado (revisor, quarentena) | sim (Agent tool) | não verificado | não verificado | não verificado | **lacuna desta pesquisa** |
| Tool determinística (CLI) | sim | sim | sim | sim | o padrão `dorkctl` é o mais portável |
| MCP próprio (gateway) | sim | sim | sim | sim | `${VAR}` não expande no pi nem no agy (T8) |

`[INFERÊNCIA]` As peças mais portáveis são CLI determinístico e checagem no `cases.py`. As menos portáveis são hooks e subagentes. Uma regra que só existe num hook vale em parte dos runtimes.

## 5. Segurança específica de agente (resumo de T8)

- O gate cobre só nomes de tool MCP. Bash, WebFetch e WebSearch ficam livres nos 4 agentes, e o hook do Claude falha aberto. `[FATO]` L-1, L-2.
- O `with-env.sh` exporta o `.env` inteiro a todo subprocesso, inclusive a todo MCP. `[FATO]` L-3.
- Campo de log é vetor de injeção eficaz (arXiv 2605.24421), e nenhuma defesa estrutural impede um log de convencer o modelo de que algo é benigno. A contenção é metodológica: OP-F1 e OP-F2. `[EXTERNO]` T8 §1.1.7.
- Memória entre casos é vetor de envenenamento persistente (L-10). O passado entra como dado datado, nunca como instrução.

## 6. Questões abertas desta frente

- Como o revisor isolado se implementa no Codex, no pi e no agy (Q-15)?
- A skill de SIEM é vendorizada ou escrita, e com que política de atualização (Q-13)?
- Uma skill para as duas plataformas com references, ou uma por plataforma?
- A description cresce com cada skill nova, porque é sempre carregada: qual o orçamento aceitável?
