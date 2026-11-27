# 02 — Comparative Capability Assessment

Compara o harness (`00-current-state.md`) com as referências do catálogo (`01-research-catalog.md`), dimensão por dimensão. Em cada linha, o estado do harness vem de leitura do código; o estado das referências vem das frentes, com o ID que permite conferir.

**Legenda da coluna "Natureza da diferença":**
- **Lacuna comprovada**: o harness não tem a capacidade, e ao menos uma referência a implementa em código, com caminho de arquivo citado.
- **Lacuna sem referência**: o harness não tem, e nenhuma referência resolve em código. Seria construção própria.
- **Oportunidade hipotética**: o ganho é plausível, mas ninguém mostrou evidência para este contexto.
- **Vantagem do harness**: o harness faz melhor do que as referências lidas.

---

## 1. Placar por dimensão

| Dimensão | Harness hoje | Melhor referência | Natureza da diferença |
|---|---|---|---|
| Hunting externo (marca, infraestrutura, dork) | `dorkctl` com escopo em código, zero inconclusivo testado, evidência com hash | nenhuma das 40+ referências cobre superfície externa | **Vantagem do harness** (R1 §1.10, R3 §1.9) |
| Hunting em telemetria interna | inexistente | SHERLOCK (UDM Search), Vigil, ATH, `google/skills secops-hunt` | **Lacuna comprovada** |
| Laço investigativo adaptativo | julgamento livre do modelo, sem estado | ATH (hipóteses concorrentes, menu fechado de probes, `abstain`), Vigil, SHERLOCK | **Lacuna comprovada** |
| Reformulação de hipótese (GATE C → T2) | inexistente | nenhuma | **Lacuna sem referência** (T2 §1.1.1) |
| Hipótese como objeto | parágrafo livre em `case.md` | ledger do `dnr-hunt` (prosa), Vigil `book.ts`, ATH (3 explicações) | **Lacuna comprovada**; nenhuma das 12 referências da R2 tem |
| Semântica de "zero" | código só no `dorkctl` | Hecate COUNT-FIRST, Vigil `data_starved`, CrowdSentinels (população de campo), AiSOC (campos do DDL) | **Lacuna comprovada** |
| "Não observável" × "não observado" | inexistente | nenhuma como estado de primeira classe; DeTT&CT chega perto | **Lacuna sem referência** (T4 §1.1.10, T2 §1.1.10) |
| Catálogo de telemetria | inexistente | DeTT&CT (declarado à mão), Vectra/security-investigator (prosa), AiSOC (DDL em CI) | **Lacuna comprovada** |
| Geração de query | n/a | plano tipado compilado por código (AiSOC, huntbot, OpenCTI NLQ) | **Lacuna comprovada** |
| Validação de query | lint de dork | KQL em 3 níveis com execução em CI (agentic-attack-detections); validador YARA-L offline (`google/skills`); `verifyRuleText` (Chronicle) | **Lacuna comprovada** |
| Orçamento e custo de query | inexistente | SHERLOCK `budgets.py`, ATH orçamento por código; ninguém por caso | **Lacuna comprovada** (orçamento por caso: **sem referência**) |
| Volume fora do contexto | catálogo de dork fora do prompt; MCP bruto entra inteiro | teto que devolve só agregados (SHERLOCK), `truncated` (MotherDuck), `row_id` (Zircolite) | **Lacuna comprovada** |
| Técnicas analíticas | nenhuma função | RITA, funções nativas YARA-L e Datadog, DuckDB, PyOD | **Lacuna comprovada**; a analítica é determinística nas referências |
| Correlação e timeline | nenhuma | Timesketch, Plaso, Chainsaw, Attack Flow | **Lacuna comprovada** |
| Metodologia de hunt | hipótese verificável no `dork-threat-hunt` | PEAK (ABLE, entregáveis), TaHiTI (abstract, backlog, handover), MITRE "V" | **Lacuna comprovada** na integração; a disciplina de hipótese do dork já é boa (T1 §1.1.3) |
| CTI → hunting | só para dork; para telemetria, pseudo-queries de handoff | TaHiTI, Vectra `mode-ti-hunt`, security-investigator G1/G2 | **Lacuna comprovada** |
| Hunting → CTI | MISP só para IOC validado | sighting com negativo (OpenCTI), desfecho datado (TaHiTI) | **Lacuna comprovada** |
| Requisitos de inteligência (PIR) | perdidos com a pipeline | FIRST CTI SIG | **Lacuna comprovada** (regressão) |
| Camada de detecção do ATT&CK | `mitre-mcp` 0.4.0 sem v18+ | `mitreattack-python` 6.4.1 | **Lacuna comprovada**, barata |
| Conhecimento de detecção consultável | catálogo de dorks | padrão idêntico ao `dorkctl` não existe pronto; as bases publicam JSON e YAML | **Lacuna comprovada**, com precedente local |
| Hunt → detecção | inexistente | ADEF (gates), `cd_ready` (security-investigator), Splunk `contentctl` (replay) | **Lacuna comprovada** |
| Evidência íntegra | 195/195 hashes conferem (T6 §1.1.1) | SHERLOCK `query_id`; ninguém com hash por linha como o harness | **Vantagem do harness** na integridade |
| Afirmação → evidência | 0 citações `E-NNNN` em 3 relatórios de hunt | SHERLOCK `dossier.py:74`, Timesketch, IRIS por chave estrangeira; **nenhum verificador de texto livre** | **Lacuna comprovada** (ligação); verificador de texto: **sem referência** |
| Observado × interpretado | só `results.jsonl` × `triage.jsonl` do dork | STIX (observed-data/sighting/note/opinion), CASE, Timesketch `automated` | **Lacuna comprovada** |
| Diversidade de relatório | 1 template de IOC, abandonado nos hunts | estado estruturado + vistas (Timesketch, Elastic, DeTT&CT, Zeltser) | **Lacuna comprovada** |
| Vocabulário de confiança | 3 escalas divergentes; contradição sobre o vazio | ICD 203 / STIX Apêndice A com faixa numérica; ATH FACT/INFERENCE/HYPOTHESIS | **Lacuna comprovada** |
| Revisão independente | inexistente | AIDA (revisor só com evidência), Vigil `critic`, SHERLOCK análise final sem tools | **Lacuna comprovada**; autocrítica no mesmo contexto **piora** (R5-01, R5-12) |
| Estado entre sessões | `case.md` legível nos 4 agentes | Postgres e UI (Vigil, SHERLOCK); CrowdSentinels apaga por FIFO | **Vantagem do harness** em portabilidade e auditabilidade |
| Memória entre casos | inexistente | ATHF (LOCK, Keep), HEARTH (biblioteca com dedup e status) | **Lacuna comprovada** |
| Portabilidade entre agentes | 4 agentes de fontes únicas | nenhuma referência | **Vantagem do harness** |
| Base de autorização e TLP | obrigatórias no `check` | Vigil (escopo de tenant); ninguém registra base legal | **Vantagem do harness** |
| Discrição de coleta | urlscan privado por hook; sandbox com aprovação | nenhuma trata "não alertar o operador" | **Vantagem do harness** |
| Varredura de segredos | por valor real do `.env` | regex (Vectra) | **Vantagem do harness** |
| Gate de tools | deny/ask por nome MCP, 4 agentes | SHERLOCK middleware, SecurityClaw (aprovação por hash de argumentos) | **Paridade**, mas o gate **não cobre Bash, WebFetch, WebSearch**, e no Claude **falha aberto** (T8 L-1, L-2) |
| Credenciais | `.env` inteiro exportado a todo subprocesso | SHERLOCK Workload Identity; Datadog `mcp_write` desligado | **Lacuna comprovada** |
| Prompt injection | nada, nem prosa | envelope com nonce (defending-code), quarentena (Vigil), egress por fase (SHERLOCK), corpus de injeção (AiSOC) | **Lacuna comprovada** |
| Pseudonimização e LGPD | n/a hoje | SHERLOCK `anonymizer.py` fail-closed | **Lacuna comprovada**, condicionada ao SIEM |
| Audit de ações do agente | transcripts locais | SHERLOCK `audit.py` tipado; Datadog Audit Trail por chamada MCP | **Lacuna comprovada**; CMN 5.274 pede trilha fim a fim |
| Avaliação de investigação | nenhuma | Vigil (30 casos, `blind`, `injection`), Hecate (20 congelados), SOCBench (isolamento em código), ATH (holdout) | **Lacuna comprovada** |
| Eval de ativação de skill | nenhuma | secskills `trap_for` | **Lacuna comprovada** |
| Benchmark público aplicável | — | nenhum mede hunting em UDM ou Datadog com lacuna e veredito inconclusivo | **Lacuna sem referência**: eval próprio é necessário (T7 §1.1.1) |

---

## 2. Leituras transversais

### 2.1 Onde as referências **não** são superiores

1. **Nenhuma integra Datadog para hunting.** Das quatro de R1 e das doze de R2, nenhuma consulta Datadog; das skills, só há as de logs e Audit Trail do próprio Datadog (R3-11). O Datadog é terreno sem referência.
2. **Multiagente não mostrou ganho.** Nenhuma divisão em vários agentes das frentes R1 e R2 trouxe ganho verificável (R2 §1.5). O único ganho medido de "mais de um papel" é o do AIDA (R5-01), e ele vem do **isolamento de contexto do revisor**, não do número de agentes.
3. **Mais orçamento não compra profundidade.** A defesa tem curva custo × sucesso plana (R5-03), e as execuções erradas consomem mais rodadas (R5-02).
4. **Gates publicados nem sempre são gates.** O Hecate publica hunts que reprovam a própria política (R1 §1.9). Um `check` só vale se estiver no caminho obrigatório.
5. **Os conversores Sigma para as duas plataformas da organização são frágeis**: o de Datadog está arquivado e o de SecOps está preso ao pySigma 1.x (T4 §1.1.6, T5 §1.1.4). "Sigma como caminho único" é um risco mensurável.
6. **Os papéis "Viewer" do SecOps não são só leitura**, nem na referência mais sólida (SHERLOCK recomenda Viewer). O harness precisaria ir além dela (T8 §1.1.4).

### 2.2 O que o harness tem e ninguém tem

O conjunto **caso validado + evidência com hash + base de autorização + 4 agentes de fontes únicas + discrição de coleta + motor determinístico com zero inconclusivo testado**. Cada peça isolada aparece em alguma referência. Nenhuma referência tem o conjunto. E o `dorkctl` é, de fato, o padrão que as frentes R4, R7, R8 e R10 recomendam generalizar, cada uma por um caminho diferente (`03-opportunity-catalog.md`, grupo A).

### 2.3 A mudança de premissa

A pesquisa de 2026-10-13 classificou o miolo do ciclo de hunting como inconstruível sem telemetria (`threat-hunting-benchmark/08` §3). Com SecOps e Datadog, o miolo passa a ser construível, mas **depende de informação que nenhuma pesquisa resolve**: tipo de acesso, papéis, cotas, fontes ingeridas, retenção e se dado de SIEM pode ir para o provedor do LLM (`05-open-questions.md` Q-01 a Q-04). A pergunta deixou de ser "existe telemetria?" e passou a ser **"em que condições o agente pode tocá-la?"**.

### 2.4 Correção de conclusões anteriores

| Conclusão de 2026-10-13 | Situação agora | Fonte |
|---|---|---|
| "O laço iterativo de hunting não tem implementação de referência" | **Parcialmente superada**: o laço de investigação limitado tem implementação aberta e medida (ATH). O laço com reformulação de hipótese continua sem referência | T2 §1.1.1 |
| "pySigma não avalia eventos" (D02) | **Superada**: `sigma.matching` no 2.1.0 | T4 §1.1.5, T5 §1.1.5 |
| "CTIBench é o único dataset adotável direto" | **Ressalva**: CC BY-NC-SA 4.0 | T7 §1.1.5 |
| Baseline com pipeline, `pirs.yaml` e grafo STIX-lite | **Defasado**: a pipeline saiu do repositório | `00-current-state.md` §1 |
| ATT&CK com Data Sources | **Mudou**: v18+ usa Detection Strategies e Analytics | T5 §1.1.1 |
| Arquivo de 2026-10-13 sobre o "PEAK sem instrumento de medição" (M-08) | **Parcial**: o PEAK-Assistant tem avaliador, sem critério de refutabilidade | T1 §1.1.9 |
