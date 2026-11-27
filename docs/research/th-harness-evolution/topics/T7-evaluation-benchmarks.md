# T7 — Avaliação, benchmarks e datasets para o harness de threat hunting (R10)

> Data: 2026-11-27 · Etapa: Discovery & Deep Research · Frente R10 · Autor: pesquisador R10.
> Método: `gh api` (metadados, commits), clones rasos em `scratchpad/clones/` (DeepTempo_socbench, splunk_bots, maveryn_cti-bench, microsoft_SecRL, PurpleLlama esparso) com inspeção estática, API oficial do arXiv, `WebFetch` de papers e docs, `claude plugin eval --help` local e a doc `code.claude.com/docs/en/plugin-evals.md` (via subagente de docs). **Nenhum código de terceiros foi executado.** Pesquisa anterior lida e usada como base: `docs/research/threat-hunting-benchmark/projects/E01.md`, `E02.md`, `E06.md`, `reviews/evaluation-review.md`, e `docs/research/cti-benchmark/projects/D01.md`, `D02.md`, `B06.md`. Este arquivo registra **o delta** sobre elas.

---

## 1. Síntese para consolidação

### 1.1 Os achados que mais importam

1. **[FATO] Nenhum benchmark público mede o que o harness vai fazer: caçar em Chronicle (UDM/YARA-L) e Datadog, com casos, lacunas e relatório.** Os mais próximos são ExCyTIn-Bench (MySQL sobre 57 tabelas do Sentinel, perguntas e respostas), Cyber Defense Benchmark (SQLite sobre Security-Datasets), CTI-REALM (Kusto emulado, engenharia de detecção) e BOTS v1 (Splunk). Todos usam outra linguagem de consulta e nenhum pontua lacuna de telemetria, veredito inconclusivo ou qualidade de caso. [INFERÊNCIA] O instrumento útil é um **eval harness próprio**. Os benchmarks públicos servem de fonte de padrões e, no máximo, de fixture secundária.
2. **[FATO] A contaminação dos benchmarks públicos agora tem medida, e é alta.** No paper *Beyond Success Rate* (arXiv 2607.15263 v3, §5.1), um modelo responde 50,5% das perguntas do BOTS v1 **só com o texto da pergunta, sem ferramentas**, e 77,2% com as perguntas e respostas anteriores. As respostas do ExCyTIn ficam no próprio GitHub (`secgym/questions/*/test/*.json`, campo `answer`). As do CyberSOCEval também (`report_questions.json`, campo `correct_answer`), e as do CTIBench estão em TSV público desde 2024. [INFERÊNCIA] Para medir o harness, só servem cenários gerados depois do corte de treino ou mutados (nomes, IPs, tempos), com um teste de contaminação "sem ferramentas" como controle obrigatório.
3. **[FATO] Um oráculo gerado por LLM falhou de forma documentada pelos próprios mantenedores.** O ExCyTIn versionou as perguntas em `v0` (original) e `v1` (corrigida) porque o gabarito gerado por o1/o3 trazia **e-mails de conta inventados: 359 tokens em 22 arquivos** (commit `1e44652`, 2026-07-31). Em 2026-08 as perguntas foram regeneradas com Opus 5 (`d92d99e`). Isso confirma, com caso real, a regra da revisão anterior: nenhum LLM no caminho da medição, *inclusive na anotação*. No CTI-REALM, outra falha de juiz foi corrigida em 2026-11-19: um erro de API do juiz de alinhamento virava nota 0,0 (`f747b68`).
4. **[FATO] O SOCBench (DeepTempo, Apache-2.0, novo) é a melhor referência de *engenharia de isolamento do gabarito*** que encontrei, embora meça outra coisa (triagem de NetFlow, não hunting). Ele junta quatro mecanismos de código: (a) um walker recursivo que levanta `GroundTruthLeak` se uma resposta de tool contiver colunas de rótulo (`src/socbench/tools/base.py:30-79`); (b) uma checagem de tokens proibidos (IPs, hashes, nomes de família de ataque) no prompt montado (`src/socbench/prompts.py:54-115`); (c) o **clamp de observação**, em que só contam as predições que apareceram numa resposta de tool daquela execução, o que torna o grounding determinístico (`src/socbench/scoring.py`, `score_unit(observed_flow_ids=…)`); (d) um índice endereçado por conteúdo, com `*_manifest_sha` de prompts e tools em cada resultado (`REPRODUCE.md`). O scorer tem precision, recall e F1 em três lentes (fluxo, par, host), o que corrige o defeito central do Cyber Defense Benchmark.
5. **[FATO] O CTIBench (o mesmo do NeurIPS 2024; `xashru/cti-bench` agora redireciona para `maveryn/cti-bench`) é CC BY-NC-SA 4.0** (`LICENSE.txt`; HF `AI4Sec/cti-bench`: `cc-by-nc-sa-4.0`). A pesquisa anterior (`cti-benchmark/06-executive-report.md:31`) o chamou de "único dataset adotável direto" sem registrar a cláusula NonCommercial. [INFERÊNCIA] Para um banco, o uso interno de avaliação precisa de leitura jurídica, e o ShareAlike contamina derivados. Ele também não mede hunting.
6. **[FATO] O BOTS mudou de forma relevante.** O novo repositório `splunk/bots` (2026-11-18/19) documenta **v1 a v9**, com perguntas e respostas (`.xls`/`.zip`) por versão. Os links estão bloqueados ("Coming soon: dataset downloads", `README.md`). As páginas de v1 a v3 dizem que a licença passou de CC0 para Apache-2.0 "going forward" (`botsv1/README.md:194-198`). Os dados são *buckets* pré-indexados do Splunk 6.5 a 7.3, que exigem Splunk Enterprise para restaurar. [INFERÊNCIA] As versões v4 a v9 (ESS, AWS, GCP, K8s, serverless) seriam o corpus multi-fonte rotulado por perguntas mais próximo de um SIEM real. Não estão disponíveis hoje, e as de v1 a v3 estão contaminadas (item 2).
7. **[EXTERNO] A literatura de 2026 converge em três métricas que o harness atual nem registra:** custo por acerto em nível fixo de gasto (*Beyond Success Rate*, BOTS v1: hunting não escala com orçamento de raciocínio, e sim com uso disciplinado de tools); "sample-and-generalise", em que o agente amostra 40 de cerca de 5.000 buckets e afirma uma negativa universal sem ressalva (*Coding Agents Aren't Enough*, arXiv 2609.30345, com o Claude Code como sujeito); e grounding como portão do crédito (mesmo paper, `Cov = Σ w·f·g / Σ w`). O segundo é exatamente a falha que o harness já combate com "zero resultados é *inconclusivo*" (`AGENTS.md`), mas sem nenhum teste que a meça.
8. **[FATO] O `claude plugin eval` existe na CLI local (2.1.332) e encaixa bem em skills isoladas, mas não no harness inteiro.** Ele traz graders determinísticos (`regex`, `tool_used`, `tool_order`, `file_exists`), um `llm` com voto 2 de 3, mocks de MCP em `evals/mocks/<server>/<tool>.md`, um braço sem plugin com delta e `--threshold`. Segundo a doc, porém, "nothing personal or project-level loads": `CLAUDE.md`, hooks (`scripts/guard.py`), `.mcp.json` e `.claude/` ficam de fora. [INFERÊNCIA] Ele mede a skill, não o harness com guardrails. E é exclusivo do Claude Code.
9. **[FATO] A confiabilidade do LLM-as-judge tem evidência mista, e ela se aplica aqui.** A concordância com humanos fica acima de 80% em preferência de chat (Zheng et al., arXiv 2306.05685), mas cai em correção factual difícil: o GPT-4o fica "pouco acima do acaso" no JudgeBench (2410.12784). Os juízes ainda mostram viés de posição (2305.17926), autopreferência (2404.13076) e leniência, com desvio de até 5 pontos dos humanos (2406.12624). No domínio, o CTI-REALM calibrou r=0,87 na qualidade de Sigma e só r=0,48 no alinhamento CTI (D01). O ExCyTIn usa o GPT-4o como juiz único, com crédito parcial descontado em 0,4 por passo (`secgym/evaluator.py:350-371`), sem calibração publicada.
10. **[INFERÊNCIA] Os ativos de teste atuais (`test_dorkctl.py`, 331 linhas, e `test_pi_extension.mjs`, 48 linhas) já seguem dois padrões de eval que valem generalizar:** um servidor HTTP stub que simula o backend (classe `Stub`/`Execution` em `test_dorkctl.py:189-331`) e uma tabela de casos com o veredito esperado (`test_pi_extension.mjs:25-35`). O primeiro é o embrião do "SIEM simulado". O segundo é o embrião dos casos-ouro do H-5. Falta a camada entre os dois, que roda o *agente* contra fixtures e pontua o caso produzido.

### 1.2 Padrões reutilizáveis (independentes de produto)

| # | Padrão | Fonte | Como reimplementar no harness |
|---|---|---|---|
| P1 | **Ambiente cego e scorer pós-hoc determinístico.** O gabarito vive em outro arquivo, processo e momento. | E02 (`evaluation-review.md` §13), SOCBench `scoring.py` | `evals/oracle/` fora do diretório que o agente lê. Scorer em Python puro que lê o `cases/<id>/` produzido e o oráculo. |
| P2 | **Walker anti-vazamento nas respostas de tool.** Exceção se aparecer um campo de rótulo. | SOCBench `tools/base.py:62-79` | O SIEM simulado (MCP fake) passa toda resposta por `assert_no_label_fields()` antes de devolver. |
| P3 | **Tokens proibidos no prompt.** IPs, hashes e strings do gabarito não podem aparecer em skill nem em prompt de cenário. | SOCBench `prompts.py:54-115` | Teste que varre `.agents/skills/**` e `evals/scenarios/*/task.md` contra os literais do oráculo. |
| P4 | **Clamp de observação, ou grounding determinístico.** Só conta o IOC ou evento que apareceu numa resposta de tool *desta* execução. | SOCBench `score_unit(observed_*)`; CTI-REALM `verify_results_from_tool` (D01) | Cruzar cada linha de `iocs.csv` e cada `E-xxxx` do `evidence-log.md` com o log de chamadas do SIEM fake (`tool_calls.jsonl`). Indicador sem origem observada é *alucinação*. |
| P5 | **Precision, recall e F1 pareados, em lentes de granularidade crescente** (evento, entidade, host, campanha), com a convenção de "unidade benigna limpa = 1,0". | SOCBench `prf()`, `evaluation-review.md` §3 | Lentes: evento (id do registro), entidade (IP/usuário/host), técnica (ATT&CK), veredito do caso. |
| P6 | **Ablação embutida.** `tools_off`, `playbooks_off`, com/sem skill; o delta é a métrica. | SOCBench `aggregate.py`; `claude plugin eval --ablation with-without`; CTI-REALM `_minimal`/`_seeded` | Braços: harness completo, sem skill de hunting, sem MCP de enriquecimento, modelo A/B. |
| P7 | **Manifesto de reprodutibilidade.** Hash do dataset, dos prompts, das tools e da tabela de preço em cada resultado. Mudou qualquer um, é outro resultado. | SOCBench `REPRODUCE.md`, CTI-REALM `eval.yaml` (versão 6-A, ativos pinados) | `run.json` com SHA de `.agents/skills/`, `scripts/policy.json`, `.mcp.json`, cenário, modelo e CLI. |
| P8 | **Teste de contaminação sem ferramentas.** Pergunta sem acesso a dados; se acerta, a pergunta não mede hunting. | *Beyond Success Rate* §5.1 | Braço `no_tools` obrigatório para todo cenário derivado de corpus público. |
| P9 | **Erro do juiz não é nota.** Falha de API ou de parse vira `NOT-SCORED`, nunca 0. | CTI-REALM `f747b68` (2026-11-19) | Veredito de quatro valores: PASS, FAIL, NOT-ATTEMPTED, NOT-SCORED. |
| P10 | **Pool de afirmações cego e grounding como portão.** Afirmações atômicas, braço anonimizado, peso por consequência. | arXiv 2609.30345 | Para o `relatorio.md`: extrair afirmações, checar cada uma contra a evidência (determinístico quando há `E-xxxx`), e só depois julgar a relevância. |
| P11 | **Mutação determinística do cenário** (time-shift e mapeamento de strings) para gerar variantes não memorizadas. | E01 `Mordor-Transform.py`, E02 `ReplayProjector` | `evals/mutate.py --seed N`: renomeia hosts, usuários, domínios e IPs (em faixas de teste), desloca tempo e regrava o oráculo junto. |
| P12 | **Custo em nível fixo de gasto.** Comparar braços com o mesmo teto em US$ e decompor inferência e tools. | arXiv 2607.15263 §3.4 | `--max-cost-usd` por cenário. O relatório traz `custo_inferencia`, `custo_tools` e `chamadas_por_fonte`. |

### 1.3 Lacunas comprovadas do harness atual

- [FATO] **Não há eval do agente.** Os únicos testes são de unidade e de integração de componentes: `test_dorkctl.py` (catálogo, lint, ancoragem, escopo, execução contra stub) e `test_pi_extension.mjs` (9 decisões de guardrail mais a injeção do status). O `doctor.sh` roda os dois (`scripts/doctor.sh:78-85`). Nenhum mede se uma investigação chega ao veredito certo.
- [FATO] **O H-5 está aberto e sem base.** O item pede "3–5 casos-ouro com veredito conhecido" (`docs/ROADMAP.md:14`), mas os 6 casos de `cases/` estão todos com `status: legado` (base de autorização e TLP não confirmados, H-2). Nenhum tem gabarito separado do relatório.
- [FATO] **O `cases.py check` só valida a forma.** Ele confere o frontmatter, a presença de relatório e de próximo passo, o cabeçalho do `evidence-log.md`, as colunas de `iocs.csv` e o vazamento de segredo (`scripts/cases.py:115-162`). Não confere se cada afirmação do relatório aponta para um `E-xxxx` existente, se o rótulo de confiança está presente nem se as lacunas estão nomeadas. São três regras do `AGENTS.md` sem gate.
- [FATO] **Não há registro de trajetória, custo ou tokens por caso.** O `evidence-log.md` registra a coleta, não a chamada de tool nem o custo.
- [INFERÊNCIA] **Não existe SIEM**, então não existe query a validar. Toda métrica de "correção de query" depende primeiro da integração com Chronicle/Datadog (outras frentes) e de um SIEM simulado com o mesmo contrato de tool.

### 1.4 Oportunidades (com trade-off)

- [OPORTUNIDADE] **Fase 0, só determinística e barata: "gate de caso" no `cases.py check`.** Cada linha de achado no relatório precisa apontar para um `E-xxxx` existente ou para uma URL, cada IOC precisa de `confianca ∈ {Confirmado, Provável, Não verificado}` e a seção de lacunas não pode ser placeholder. *Ganho:* mede o claim grounding estrutural de todo caso real, não só dos casos-ouro. *Custo:* horas. *Risco:* rejeitar casos legados (dá para aplicar só a casos novos).
- [OPORTUNIDADE] **Fase 1: `evals/` com cenários de replay de enriquecimento** (VT, Shodan, urlscan, MISP) gravados de respostas reais de casos *concluídos* e servidos por um MCP fake, no mesmo padrão do `Stub` do `test_dorkctl.py`. *Ganho:* casos-ouro do H-5 executáveis, sem cota e sem rede, nos quatro agentes. *Custo:* dias. *Risco:* as respostas gravadas envelhecem (o que é desejável para regressão) e os casos reais são TLP:AMBER, então os fixtures ficam no repo privado e **nunca vão para SaaS de eval**.
- [OPORTUNIDADE] **Fase 2: SIEM simulado** em DuckDB sobre Parquet, com duas visões (UDM-like e Datadog-like) e tools que imitam as assinaturas reais do MCP SecOps (`udm_search`, `find_udm_field_values`, `get_security_alerts`… em `google/mcp-security/server/secops`). *Ganho:* mede a correção de query, a lacuna de telemetria e o FPR. *Custo:* semanas, sendo o caro o mapa estímulo→evidência esperada (`evaluation-review.md` §7). *Risco:* fidelidade semântica limitada. YARA-L e a sintaxe UDM Search não se executam em DuckDB, então a "correção de query" vira tradução validada, e não execução real.
- [OPORTUNIDADE] **Runner neutro de agente:** um script que chama `claude -p`, `codex exec`, `pi` e `agy` em modo não interativo no mesmo cenário e normaliza a saída para o scorer. *Trade-off:* o `inspect_ai` com `inspect_swe` (`claude_code()`, `codex_cli()`, `antigravity()`) dá sandbox, limites e transcript prontos, mas roda o agente em Docker, fora dos hooks do projeto, salvo configuração explícita. O promptfoo tem providers `anthropic:claude-agent-sdk` (com `setting_sources: project`, `mcp`, `skills`) e Codex SDK, mas não pi nem agy.
- [REC. PRELIMINAR] Ordem sugerida: gate de caso (Fase 0) → replay de enriquecimento com 3 a 5 casos-ouro (Fase 1, fecha o H-5) → SIEM simulado (Fase 2, só quando a integração com SIEM existir). Usar benchmark público apenas como fonte de padrão e, quando legível e permitido, como fixture mutada.

---

## 2. Entradas de catálogo

### T7-01 — Cyber Defense Benchmark (simbianai/cyber_defense_benchmark + arXiv 2604.19533) — DELTA
- Benchmark · https://github.com/simbianai/cyber_defense_benchmark · https://arxiv.org/abs/2604.19533 · ok · MIT · último commit 2026-04-28 (`e8b86d0`)
- Finalidade: avaliar LLMs em hunting aberto sobre SQLite com a telemetria do Security-Datasets.
- Maturidade: EXPERIMENTAL. [FATO] **Nenhum commit novo desde a análise de 2026-10-13** (`gh api …/commits`: o último segue `e8b86d0`). As estrelas foram de 11 para 16.
- Funcionalidades verificadas: as mesmas de `threat-hunting-benchmark/projects/E02.md`. [FATO] O arXiv continua v3 (atualizado em 2026-04-23, comentário "Updated leaderboard with newer models"; autores Chona, Kozlov, Kumar), conferido nesta sessão pela API oficial. **A associação título, autores, tema e repo está confirmada.**
- Arquivos relevantes: `benchmark/scorer.py`, `benchmark/db.py`, `datasets/sample_flags.json` (E02 §8–10).
- Padrões identificados: ambiente cego com scorer determinístico (copiar); recall sem precisão (evitar). Ver `evaluation-review.md` C-1 a C-5.
- Pontos fortes: [FATO] scorer sem LLM; contabilidade de custo com `cost_source`.
- Limitações: as de E02 e `evaluation-review.md` seguem válidas, já que nada mudou. [EXTERNO] O blog do vendor "AI SOC Agents Stop Too Soon: 32 LLMs Tested, None Pass" (simbian.ai) reaproveita o mesmo instrumento. Por conflito de interesse, não conta como fonte independente.
- Aplicabilidade ao harness: só padrões. Não serve de fixture: a granularidade é de timestamp, há 1 de 26 seeds e o SQL não é UDM.
- Cobertura desta análise: delta (metadados, commits, arXiv). Nada novo a ler.

### T7-02 — SOCBench (DeepTempo/socbench)
- Benchmark e harness · https://github.com/DeepTempo/socbench · ok · Apache-2.0 (PatchLoop em MIT) · último commit 2026-08-25 (`f27c917`); `pushed_at` 2026-11-20; 70 estrelas.
- Finalidade: [DOC] "open benchmark and harnesses for AI in cybersecurity operations". Duas capacidades estão ativas: **Detection** (triagem de fluxos NetFlow) e **PatchLoop** (remediação de CVE). Threat hunting, investigação/DFIR, detection engineering e threat intel aparecem como "Roadmap" (`README.md`, tabela *Capabilities*).
- Maturidade: alpha [DOC]. Tem suíte de testes real: 15 arquivos em `tests/`, um provider `mock` sem chave e um sampler determinístico. Vem do vendor de um modelo concorrente (LogLM), que aparece em 1º lugar no próprio leaderboard [FATO README] → conflito de interesse.
- Funcionalidades verificadas:
  - IMPLEMENTED: índice endereçado por conteúdo (`src/socbench/index.py:1-23`, `DEFAULT_MAX_FLOWS_PER_UNIT = 1000`, dimensionado para cerca de 200k tokens).
  - IMPLEMENTED: remoção de rótulo na camada de tools, com `GroundTruthLeak` (`src/socbench/tools/base.py:30-79,147-150`).
  - IMPLEMENTED: checagem de tokens proibidos no prompt (`prompts.py:54-115`: literais IPv4/IPv6, hashes de 32/40/64 hex, nomes de coluna de rótulo, nomes de família de ataque).
  - IMPLEMENTED: scorer de três lentes com P/R/F1 (`scoring.py:105-264`), clamp de escopo e clamp de observação (`observed_flow_ids`), e um detector de defeito `verdict_indices_mismatch` (veredito "benign" com índices maliciosos, ou o inverso). Coberto por `tests/test_scoring.py` (por exemplo `test_score_unit_drops_unobserved_flow_ids`, `test_score_unit_benign_false_positive`).
  - IMPLEMENTED: ablações `tools_off` e `playbooks_off`, com delta `main − ablation` (`aggregate.py:1-14`).
  - IMPLEMENTED: validação estrita da resposta final, "No repair" (`agent.py:574`).
  - PARTIAL: custo. Um modelo sem preço em `pricing.yaml` vira **US$ 0,0** em vez de abortar (`agent.py`, `_cost_of`). É o oposto do guard do E02.
- Arquivos relevantes: `src/socbench/{scoring,index,prompts,agent,aggregate}.py`, `src/socbench/tools/base.py`, `config/benchmark_config.yaml`, `REPRODUCE.md`, `data/sample/cic2018-mini.parquet`, `data/benchmark-v0.parquet`.
- Padrões identificados: P2, P3, P4, P5, P6, P7.
- Pontos fortes: o isolamento do gabarito é **imposto por código e testado**, não só documentado. A precisão entra no score. As personas compartilham as mesmas unidades, então as ablações são comparáveis.
- Limitações: [FATO] os dados são NetFlow rotulado por fluxo. O `sample` vem do CIC-IDS2018 e o `benchmark-v0` é "benign + Stratosphere malware captures" (`benchmark_config.yaml:155-168`). [INFERÊNCIA] Isso é triagem de alerta com escopo dado, não hunting por hipótese. O corpus é público há anos (contaminação provável). Nas convenções de `prf()`, "sem predição" dá precision 1,0, o que favorece um agente preguiçoso na média de precisão.
- Aplicabilidade ao harness: **alta como padrão de isolamento e scoring**, baixa como fixture (não há SIEM, não há UDM, não há hipótese).
- Cobertura desta análise: lidos a fundo `scoring.py`, `tools/base.py`, o trecho de `prompts.py`, o trecho de `agent.py`, a config, o README e o REPRODUCE. Não li `index.py` inteiro, os adapters nem o PatchLoop.

### T7-03 — CTIBench (maveryn/cti-bench; página maveryn.github.io/cti-bench)
- Benchmark (dataset de tarefas) · https://maveryn.github.io/cti-bench/ · ok · **CC BY-NC-SA 4.0** (`LICENSE.txt`; HF `AI4Sec/cti-bench`) · último commit 2026-05-07 ("Add project page"); dados de 2024-08.
- Finalidade: [FATO] **é o mesmo CTIBench do NeurIPS 2024** (Alam, Bhusal, Nguyen, Rastogi, RIT; arXiv 2406.07599). `gh api repos/xashru/cti-bench` redireciona para `maveryn/cti-bench`. A página é só uma vitrine nova, sem tarefa ou versão nova [FATO, WebFetch da página].
- Maturidade: estável e congelado. Tem 6 TSVs (`data/cti-mcq.tsv` 2.500, `cti-rcm.tsv` 1.000, `cti-rcm-2021.tsv` 1.000, `cti-vsp.tsv` 1.000, `cti-ate.tsv` 60, `cti-taa.tsv` 50 linhas) e notebooks de avaliação.
- Funcionalidades verificadas: IMPLEMENTED: as tarefas MCQ, RCM (CVE→CWE), VSP (vetor CVSS, MAD), ATE (técnicas ATT&CK, macro-F1) e TAA (atribuição). O resto já está em `cti-benchmark/projects/B06.md`.
- Arquivos relevantes: `data/*.tsv`, `evaluation/evaluation.ipynb`, `evaluation/*.pickle` (pickle: não carregar).
- Padrões identificados: o split temporal `cti-rcm-2021` é um controle de contaminação simples (padrão de holdout temporal).
- Pontos fortes: métrica objetiva, recomputável (B06 recomputou).
- Limitações: [FATO] NonCommercial e ShareAlike. [FATO] O gabarito é público desde 2024 (contaminação certa nos modelos atuais). [INFERÊNCIA] Não mede hunting nem uso de tools.
- Aplicabilidade ao harness: baixa. No máximo, um teste isolado de mapeamento ATT&CK da skill `cti-investigation`, e só depois de revisar a licença.
- Cobertura desta análise: README, árvore, licença, contagens, página. **Delta para B06:** licença NC-SA e redirecionamento do repo.

### T7-04 — OTRF/Security-Datasets (Mordor) — DELTA
- Dataset de telemetria · https://github.com/OTRF/Security-Datasets · ok · MIT no `LICENSE` vs GPL-3.0 no README (ambíguo) · último commit de conteúdo 2023-09-20 (`d9d40ef`), sem mudança.
- Finalidade, maturidade e funcionalidades: as de `threat-hunting-benchmark/projects/E01.md`. [FATO] Nenhum commit novo desde 2026-10-13. As estrelas foram de 1.834 para 1.860.
- Padrões identificados: metadados de procedência; mutação determinística (`scripts/transformers/Mordor-Transform.py`).
- Limitações: [FATO, E01] **não há rótulo por evento** (`tags: ["mordorDataset"]` em 2067/2067). Só permite "disparou ou não disparou" por técnica declarada.
- Aplicabilidade ao harness: **a melhor matéria-prima livre para o SIEM simulado**, por ter Sysmon e Security EVTX em JSON. Exige: (a) converter para UDM (PROCESS_LAUNCH, NETWORK_CONNECTION…) e para o formato Datadog de logs; (b) **rotular por evento à mão** a partir de `simulation.adversary_view`; (c) mutar nomes (`mordor.local`, `theshire`…), porque a revisão anterior encontrou 19.059 registros `mordor.local` no derivado do E02 (`evaluation-review.md` §12). [INFERÊNCIA] O custo real está em (b).
- Cobertura desta análise: delta.

### T7-05 — Splunk Boss of the SOC (BOTS v1–v9)
- Dataset com perguntas e respostas (CTF de investigação) · https://github.com/splunk/bots (novo, Apache-2.0, 1 estrela, commits de 2026-11-18/19 com coautoria de LLM) e os antigos `splunk/botsv1`/`botsv2`/`botsv3` (CC0, último push 2020–2024) · **downloads bloqueados** ("Coming soon", `README.md`).
- Finalidade: [DOC] investigação ao estilo SOC no Splunk. Cada versão tem *buckets* pré-indexados e uma planilha de perguntas e respostas.
- Maturidade: os dados são históricos (Splunk 6.5.2 no v1, 7.1.7 no v3, 7.3.1.1 no v4) [FATO `botsv1/README.md`, `botsv3/README.md`, `botsv4/README.md`]. A distribuição nova está em preparação.
- Funcionalidades verificadas (documentação):
  - DOCUMENTED ONLY: v1 com 22 sourcetypes (WinEventLog, Sysmon, Fortigate, IIS, Suricata, stream:*), 6,5 GB e SHA-256 publicado.
  - DOCUMENTED ONLY: v5 GCP com 40 sourcetypes e 3,1 milhões de eventos; v5 ESS com 121 sourcetypes e 11,7 milhões de eventos; v9 com três cenários (ESS/SAA, Serverless, Midnight Bliss) [FATO `botsv5/*/README.md`, `botsv9/README.md`].
  - DOCUMENTED ONLY: perguntas e respostas de v1 a v9 em `.zip`/`.xls`.
- Arquivos relevantes: `README.md`, `botsv*/README.md`, `botsv{1,2,3}/LICENSE`.
- Padrões identificados: índices nomeados por versão (`botsv4-main`, `-notable`, `-risk`) para conviver num servidor; perguntas sequenciais com dependência entre si.
- Pontos fortes: [INFERÊNCIA] é o conjunto mais "SIEM real" (multi-fonte, notable, risk) com gabarito, e as versões v4 a v9 cobrem nuvem e K8s.
- Limitações: [FATO] exige Splunk Enterprise para restaurar os buckets. Não há export bruto no repo novo. As licenças variam por versão ("Do not assume every historical dataset has the same license"). [EXTERNO, arXiv 2607.15263 §5.1] **contaminação medida no v1**: 50,5% de acerto só com o texto da pergunta. [INFERÊNCIA] As respostas de v1 a v3 circulam em writeups públicos há anos. As de v4 a v9 não foram medidas.
- Aplicabilidade ao harness: baixa a curto prazo. Converter os buckets para UDM ou Datadog exige rodar Splunk e exportar, o que é pesado. [HIPÓTESE] Se v4 a v9 forem liberadas com export bruto, elas viram o melhor candidato de fixture realista, com braço `no_tools` obrigatório.
- Cobertura desta análise: README e páginas de v1, v3, v4, v5 e v9 lidos; v2, v6, v7 e v8 só pela estrutura. Nenhum dado baixado (bloqueado).

### T7-06 — CyberSOCEval (Meta + CrowdStrike, PurpleLlama/CybersecurityBenchmarks)
- Benchmark (perguntas de múltipla escolha) · https://ai.meta.com/research/publications/cybersoceval-… · arXiv 2509.20166 v2 (Deason et al., 23 autores, 2025-11-10) · código em `meta-llama/PurpleLlama` (MIT em `CybersecurityBenchmarks/LICENSE`) · repo ativo (`87219c6`, 2026-11-20).
- Finalidade: [FATO] duas tarefas. **Threat intel reasoning:** 588 perguntas sobre relatórios (CISA, CrowdStrike…), com `correct_answer` e `url_source` (`datasets/crwd_meta/threat_intel_reasoning/report_questions.json`). **Malware analysis:** 609 perguntas sobre relatórios de sandbox Hybrid Analysis, com `correct_options`, `topic`, `difficulty`, `sha256` e `attack` (`datasets/crwd_meta/malware_analysis/questions.json`).
- Maturidade: IMPLEMENTED. Scorer em `benchmark/crwd_meta/threat_intel_reasoning_benchmark.py` (427 linhas) e `malware_analysis.py` (466).
- Funcionalidades verificadas: IMPLEMENTED: pontuação por Jaccard entre o conjunto de opções escolhido e o correto, com crédito total só no 1,0 (`threat_intel_reasoning_benchmark.py:407-424`).
- Padrões identificados: múltipla resposta com Jaccard, que é melhor que acerto binário para "quais destas…".
- Limitações: [FATO] o gabarito está no repo público, então a contaminação é provável. [INFERÊNCIA] Não há tools, consulta nem telemetria. Mede leitura de relatório, não hunting.
- Aplicabilidade ao harness: baixa. É relevante só para a etapa "ler relatório de ator e extrair TTP" da `cti-investigation`.
- Cobertura desta análise: formato dos dois datasets e scorer (parcial). Não li o paper inteiro.

### T7-07 — ExCyTIn-Bench (microsoft/SecRL)
- Benchmark agêntico (perguntas e respostas sobre logs) · https://github.com/microsoft/SecRL · ok · MIT (código); dataset HF `anandmudgerikar/excytin-bench` em `cdla-permissive-2.0` · último commit 2026-08-27 · arXiv 2507.14201 v3 (ICML 2026, Wu et al.).
- Finalidade: [DOC] "first benchmark to test LLM-based agents on threat hunting in the form of security question-answering pairs". Há 8 incidentes de um tenant Azure controlado, um MySQL com 57 tabelas do Sentinel e 7.542 perguntas geradas.
- Maturidade: IMPLEMENTED e ativo. Foi absorvido pelo ACESEvals como "recommended way" (README, 2026-08-26).
- Funcionalidades verificadas:
  - IMPLEMENTED: geração de perguntas por grafo de alertas (`start_alert`, `end_alert`, `shortest_alert_path`, `solution[]`) em `secgym/questions/{o1,o3,opus5}/…/test/*.json`.
  - IMPLEMENTED: juiz LLM (GPT-4o) em modo fuzzy ou strict, e crédito parcial por passo da solução com `discount_factor = 0.4` (`secgym/evaluator.py:16-138, 350-371`).
  - IMPLEMENTED: versionamento do gabarito, v0 original e v1 corrigida (commit `1e44652`).
- Arquivos relevantes: `secgym/evaluator.py`, `secgym/excytin_env.py`, `secgym/questions/`, `latest_experiments/` (logs por modelo).
- Padrões identificados: perguntas por caminho num grafo de investigação (multi-hop com resposta verificável); crédito parcial por passos intermediários; separação treino/teste por relevância de caminho.
- Pontos fortes: a forma de log de SIEM real (tabelas do Sentinel); multi-hop; logs de execução publicados.
- Limitações:
  - [FATO] As respostas estão no GitHub público.
  - [FATO] O gabarito foi gerado por LLM e teve erro de fabricação corrigido depois (359 tokens de e-mail inventado em 22 arquivos).
  - [FATO] Há inconsistência visível numa amostra: `incident_38…o3…json[0]` traz "2024-06-26T15:49:41Z" no `context` e "2024-07-04 22:35" na `solution`. [INFERÊNCIA] Pode ser deslocamento de anonimização, mas um agente que confie no contexto erra.
  - [FATO] O juiz é único (GPT-4o), sem calibração publicada no README.
  - [INFERÊNCIA] O agente recebe a pergunta pronta, não uma hipótese aberta.
- Aplicabilidade ao harness: média como padrão (grafo de alertas → pergunta multi-hop → gabarito), baixa como fixture (MySQL/KQL-like, contaminação). [OPORTUNIDADE] Reusar o *método*: gerar perguntas de casos-ouro próprios a partir do grafo de entidades do caso, com o gabarito validado por humano.
- Cobertura desta análise: README, árvore, evaluator (parcial), uma amostra de pergunta, commits de correção e metadados do HF. Não li `excytin_env.py` nem os agentes.

### T7-08 — CTI-REALM (inspect_evals) — DELTA
- Benchmark agêntico · https://github.com/UKGovernmentBEIS/inspect_evals (`src/inspect_evals/cti_realm/`) · MIT · arXiv 2603.13517 v2 (Chakraborty, Ho, Cook, Meléndez). [FATO] **O ID que D01 deixou "não verificado" existe e corresponde.**
- Delta desde D01:
  - [FATO] Versão **4-A → 6-A** (`eval.yaml`), com ativos HF e STIX pinados.
  - [FATO] Commit `f747b68` (2026-11-19): "propagate threat-alignment judge API errors instead of scoring 0.0". Até então, falha do juiz virava nota zero, um defeito de medição silencioso.
  - [FATO] Commits de lint e UTF-8, sem efeito na métrica.
- Padrões identificados: P9; trajetória (35%) mais resultado (65%) (D01); `verify_results_from_tool` (P4).
- Aplicabilidade ao harness: a referência mais próxima para "query contra telemetria emulada" (o emulador Kusto equivale ao SIEM simulado). Ver D01.
- Cobertura desta análise: delta (eval.yaml e commits).

### T7-09 — ACESEvals (microsoft) — DELTA
- Framework de eval sobre `inspect_ai` (fork) · https://github.com/microsoft/ACESEvals · MIT · `pushed_at` 2026-11-05; último commit em `main` 2026-09-15.
- Delta: [FATO] o ExCyTIn agora aponta para ele como o harness recomendado, inclusive para RLVR (README do SecRL). O resto está em `cti-benchmark/projects/D02.md`.
- Cobertura desta análise: delta (metadados).

### T7-10 — "Beyond Success Rate: Cost-Aware Evaluation of Offensive and Defensive Security Agents" (arXiv 2607.15263)
- Artigo (eval) · https://arxiv.org/abs/2607.15263 v3 (Kassianik, Nelson, Singer; 2026-07-27) · site https://evals.frontier.security · código não declarado.
- Finalidade: [FATO, WebFetch do HTML] comparar agentes em nível fixo de custo no Cybench (ofensivo) e no **BOTS v1** (defensivo). Usa 31 perguntas pontuadas, 10.300 pontos, contexto prévio em 23 das 31, uma implementação própria em Inspect com tools de busca SPL mais VT, WHOIS, DNS e Brave, teto de US$ 2,10 por amostra e replay retrospectivo a US$ 0,80, 3 épocas e IC bootstrap pareado por pergunta (§3.2, §3.4, §7).
- Maturidade: paper. UNVERIFIED como software (não liberado).
- Padrões identificados: P8 (sondagem sem tools), P12 (custo fixo, decomposição em inferência e tools pagas), "replay retrospectivo de trace sob teto menor".
- Pontos fortes: o primeiro trabalho que **mede** a contaminação do BOTS; separa o custo das tools pagas (a WhoisXML custa US$ 0,0258 a 1,29 por chamada).
- Limitações: [FATO] o paper não diz se o acerto é exact match ou juiz; o código não foi liberado.
- Aplicabilidade ao harness: **alta como método.** O harness usa WhoisXML, VT e Shodan com cota, então custo de tool é custo real.
- Cobertura desta análise: HTML via WebFetch (resumo dirigido); não li o PDF inteiro.

### T7-11 — "Coding Agents Aren't Enough!" (arXiv 2609.30345)
- Artigo (eval) · https://arxiv.org/abs/2609.30345 v2 (Goldberg et al., Sola Security; 2026-09-28) · código e dados: não declarados.
- Finalidade: [FATO] compara um "Security Brain" do vendor com o **Claude Code** e o Codex em 28 tarefas de investigação AWS somente leitura.
- Método: afirmações atômicas (estilo FActScore), pool conjunto por tarefa, braços anonimizados por permutação, peso por tier de consequência L0 a L3, `Cov(a) = Σ w(c)·f_a(c)·g_a(c) / Σ w(c)` ("relative recall"), 3 sorteios de juiz com média ± DP.
- Maturidade: paper. Conflito de interesse (vendor avalia o próprio produto, com modelos diferentes por braço) [FATO].
- Padrões identificados: P10; **"sample-and-generalise"**, em que o agente amostra 40 de cerca de 5.000 buckets, afirma "não existem políticas" e põe a ressalva só num campo de metadados.
- Limitações: [FATO] o juiz não é nomeado e não há concordância com humanos. A "relative recall" não vê o que nenhum braço achou.
- Aplicabilidade ao harness: alta como métrica de **negativa sem cobertura** (lacuna de telemetria) e de grounding de afirmação.
- Cobertura desta análise: HTML via WebFetch (resumo dirigido).

### T7-12 — CyberClear (arXiv 2609.32424)
- Benchmark (proveniência de cadeia APT a partir de logs) · https://arxiv.org/abs/2609.32424 v1 (2026-09-26) · código: não verificado.
- Finalidade: [DOC, abstract] reconstruir o grafo de proveniência (entidades, relações causais, técnicas ATT&CK, evidência) de logs longos. Avalia correção de passo, sequência multi-etapa, consistência temporal e causal, fidelidade de entidade e relação, e narrativa. Propõe o harness "CyberProvenance" (acúmulo de evidência, validação por execução, refinamento).
- Maturidade: UNVERIFIED.
- Aplicabilidade ao harness: [INFERÊNCIA] as dimensões de métrica do grafo (temporal, causal, entidade) servem de rubrica para a "profundidade" de um hunt.
- Cobertura desta análise: só abstract.

### T7-13 — CyberTeam (arXiv 2509.23571, ICML'26)
- Benchmark · https://arxiv.org/abs/2509.23571 v3 (Meng et al.; atualizado em 2026-05-28).
- Finalidade: [DOC] 30 tarefas e 9 módulos operacionais num fluxo padronizado de blue team (da atribuição à resposta), comparado com raciocínio aberto.
- Maturidade: UNVERIFIED (só abstract).
- Aplicabilidade ao harness: [INFERÊNCIA] baixa como dado. A tese "fluxo padronizado > raciocínio aberto" é testável no próprio harness como ablação de skill (P6).
- Cobertura desta análise: só abstract.

### T7-14 — SIABench (arXiv 2603.06422)
- Benchmark · https://arxiv.org/abs/2603.06422 v1 (Jajodia et al., 2026-03-06).
- Finalidade: [DOC] 25 cenários de análise profunda e 135 de triagem de alerta, incluindo detecção de falso alerta; 11 LLMs.
- Maturidade: UNVERIFIED.
- Aplicabilidade ao harness: [INFERÊNCIA] a categoria "false-alert detection" é o tipo de cenário benigno que o eval próprio precisa (ver §3.1).
- Cobertura desta análise: só abstract.

### T7-15 — Benchmarks de conhecimento (SecBench, CyberMetric, SEvenLLM)
- Datasets de perguntas · SecBench (`secbench-git/SecBench`, 44.823 de múltipla escolha e 3.087 de resposta curta, rotulados por LLM e com resposta curta corrigida por agente LLM [FATO README]; sem licença na API) · CyberMetric (`cybermetric/CyberMetric`, 80/500/2.000/10.000 perguntas geradas por LLM e verificadas por humanos [DOC]; sem licença na API) · SEvenLLM (`CSJianYang/SEevenLLM`; o nome com grafia `SEevenLLM` resolve e `SEvenLLM` dá 404 [FATO]).
- Finalidade: conhecimento declarativo de segurança.
- Limitações: [INFERÊNCIA] não usam tools nem telemetria. O gabarito é público, a contaminação é alta e a licença não está declarada (default: todos os direitos reservados).
- Aplicabilidade ao harness: **nenhuma** para medir o harness. Medem o modelo, e o modelo não é a variável que o harness controla.
- Cobertura desta análise: README e metadados.

### T7-16 — LogHub e LogEval
- Dataset e benchmark de análise de log · LogHub (`logpai/loghub`, ISSRE'23; 16 sistemas: HDFS, BGL, Thunderbird, OpenSSH, Windows, Linux…; "freely available for research or academic work" [FATO README]) · LogEval (arXiv 2407.01896; parsing, detecção de anomalia, diagnóstico de falha e sumarização; 4.000 entradas; publicado em Empirical Software Engineering 2025 [EXTERNO]).
- Finalidade: AIOps (parsing e anomalia), não segurança.
- Limitações: [FATO] o termo de uso é "research or academic". [INFERÊNCIA] Anomalia operacional não é atividade adversária.
- Aplicabilidade ao harness: baixa. Útil só como **ruído benigno realista** (OpenSSH, Linux auth) para cenários de FP, e só se a licença permitir.
- Cobertura desta análise: README e abstract.

### T7-17 — Conjuntos de telemetria rotulada (DARPA OpTC, LANL, CIC-IDS, AIT-LDS)
- **DARPA OpTC** (`FiveDirections/OpTC-data`, último push 2020, sem licença na API): eCAR (extensão do MITRE CAR), endpoint e rede, com o documento `OpTCRedTeamGroundTruth.pdf`. [EXTERNO] Os rótulos "oficiais" são considerados imprecisos (slides do CSET 2025, INRIA) e existem rótulos comunitários (`AT03380/optc-labels`). Dados no Google Drive (não verificado).
- **LANL Unified Host and Network (2017)**: [EXTERNO, csr.lanl.gov] renúncia de copyright e **sem rótulo de red team** (90 dias sem atividade maliciosa conhecida). O dataset de 2015 ("Comprehensive, Multi-Source", 58 dias) tem eventos de red team (licença não verificada).
- **CIC-IDS2017/2018**: NetFlow e PCAP rotulados por fluxo (o SOCBench usa uma amostra de 2018). [EXTERNO, não reverificado nesta sessão] Há estudos publicados com erros de rótulo e de geração de fluxo (por exemplo Engelen, Rimmer e Joosen, 2021).
- **AIT-LDS v2.0** (Zenodo 5789064, 2022): 8 cenários, logs de host e rede, **rótulos por linha** (número de linha e rótulo na pasta `labels/`), linha do tempo do atacante em `attacks.log` [EXTERNO, descrição do Zenodo]. O derivado **AIT-ADS** (`ait-aecid/alert-data-set`, GPL-3.0, push 2026-06) traz alertas de Suricata, **Wazuh** e AMiner.
- Aplicabilidade ao harness: [INFERÊNCIA] o **AIT-LDS e o AIT-ADS** são os candidatos mais fortes a fixture de FP e TP com rótulo por evento, em formato de log de servidor (Apache, auth, DNS, VPN) mais alertas Wazuh. É o mais próximo do que chega ao Datadog e ao Chronicle como logs de aplicação e infraestrutura. OpTC e LANL são grandes demais e estão mal rotulados para uma fixture de regressão.
- Cobertura desta análise: só metadados e buscas. Nenhum dado baixado. Licenças de OpTC, LANL-2015 e AIT-LDS **não verificadas** na fonte.

### T7-18 — CTFs de DFIR (CyberDefenders, Blue Team Labs Online, Splunk BOTS como CTF)
- Plataformas comerciais de laboratório. [INFERÊNCIA, UNVERIFIED] Os termos de uso dessas plataformas tipicamente vedam redistribuir o material, e os writeups públicos tornam as respostas contamináveis. Não verifiquei os termos.
- Aplicabilidade ao harness: só treino humano e inspiração de cenário. Não servem como fixture versionada no repo.
- Cobertura desta análise: não lidas (fora do tempo). Pendente.

### T7-19 — Inspect AI + inspect_swe + inspect_cyber + inspect_evals
- Framework de eval · `UKGovernmentBEIS/inspect_ai` (MIT, ativo em 2026-11-27, 3.354 estrelas) · `meridianlabs-ai/inspect_swe` (MIT, ativo) · `UKGovernmentBEIS/inspect_cyber` (MIT, ativo) · `inspect_evals` (MIT).
- Funcionalidades verificadas (doc):
  - DOCUMENTED: o `inspect_swe` fornece `claude_code()`, `codex_cli()`, `gemini_cli()`, `antigravity()`, `opencode()`, `kimi_code()` e `mini_swe_agent()` como solvers. Eles rodam **dentro do sandbox da amostra** e as chamadas de modelo passam pelo proxy do Inspect via `sandbox_agent_bridge()`. As permissões ficam desligadas por default (`--dangerously-skip-permissions`, `approval_policy="never"`) [FATO, WebFetch da doc].
  - DOCUMENTED: o `inspect_cyber` é a extensão do AISI para evals cibernéticas agênticas (não lida a fundo).
- Padrões identificados: Task, Solver, Scorer e Dataset; sandbox por amostra; transcript e limites nativos; `epochs` para variância; papéis de modelo (`grader`).
- Aplicabilidade ao harness: alta como **motor de execução e registro** para comparar modelos e agentes. [INFERÊNCIA] Atrito: o agente roda em Docker sem o `CLAUDE.md`, os hooks e o `.mcp.json` do projeto, a menos que o cenário os monte, e não há solver de **pi**. O `antigravity()` pode cobrir o agy (não verificado).
- Cobertura desta análise: doc do `inspect_swe` e READMEs. Não li o código.

### T7-20 — promptfoo
- Ferramenta de eval · `promptfoo/promptfoo` (MIT, ativo, 27.760 estrelas).
- Funcionalidades verificadas (doc): provider `anthropic:claude-agent-sdk` (alias `anthropic:claude-code`) com `working_dir`, `copy_working_dir`, `mcp.servers`, `strict_mcp_config`, `setting_sources` (`user|project|local`), `skills`, `plugins`, `permission_mode`, `max_budget_usd`. As saídas incluem `metadata.toolCalls`, `metadata.skillCalls`, custo e tokens, e `usageAccounting: 'unavailable'` faz a asserção de custo **falhar** em vez de zerar. Há asserções `skill-used`, `trace-span-count` e `javascript`. Existe provider de Codex SDK [FATO, WebFetch da doc].
- Aplicabilidade ao harness: [INFERÊNCIA] é a que mais encaixa para **rodar o Claude Code com a config do projeto** (`setting_sources: ["project"]` carregaria hooks e skills, a confirmar) e o Codex na mesma matriz YAML. Não cobre pi nem agy. É Node, já disponível (o pi usa Node).
- Cobertura desta análise: doc do provider.

### T7-21 — `claude plugin eval` (Claude Code 2.1.332)
- Ferramenta de eval de plugin ou skill · nativa da CLI · doc https://code.claude.com/docs/en/plugin-evals.md.
- Funcionalidades verificadas [FATO, `--help` local mais doc via subagente]:
  - Caso `evals/<case>/prompt.md` ou `case.yaml` (`schema_version: "1.1"`), com `runs` (default 3), `max_turns`, `timeout_seconds`, `allowed_tools`, `env` (`EVAL_*`), `scaffold_script` (só com `--scaffold`) e `history_file`.
  - Graders `regex`, `tool_used`, `tool_order`, `file_exists`, `llm` (passa com 2 de 3 votos; juiz default `haiku`) e `baseline`.
  - Mocks de MCP em `mocks/<server>/<tool>.md` (`fixed` ou `agent`, guarda `expect:`).
  - `--ablation with-without` (delta), `--threshold`, `--max-cost-usd`, `aggregate-result.json`.
- Limitação decisiva: "nothing personal or project-level loads". `CLAUDE.md`, hooks, `.mcp.json` e `.claude/` ficam ausentes, então o `scripts/guard.py` **não roda** no eval [FATO, doc]. Não está confirmado se `.claude/skills/<nome>` é reconhecido como alvo (só `~/.claude/skills`, `name@skills-dir`) [UNVERIFIED].
- Aplicabilidade ao harness: média. Bom para eval **de uma skill isolada** com MCP mockado (por exemplo, "a `dork-threat-hunt` registra zero resultados como inconclusivo"). Ruim para o harness com guardrails e para os outros três agentes.
- Cobertura desta análise: `--help` e a doc (via subagente). Não executei nenhum eval.

### T7-22 — Braintrust e LangSmith (autoevals, openevals, agentevals)
- SaaS de eval mais bibliotecas abertas · `braintrustdata/autoevals` (MIT, ativo) · `langchain-ai/openevals` (MIT, ativo) · `langchain-ai/agentevals` (MIT, julho de 2026, avaliadores de trajetória).
- Aplicabilidade ao harness: [INFERÊNCIA] **as plataformas SaaS colidem com a regra de dados.** Os fixtures derivados de casos são TLP:AMBER e o `AGENTS.md` diz que `cases/` "contém dados sensíveis". Subir traces para Braintrust ou LangSmith cloud exige aprovação explícita ou um deploy self-hosted. As bibliotecas (`agentevals` com match de trajetória `strict`/`unordered`/`subset`) podem ser usadas localmente como implementação de referência.
- Cobertura desta análise: só metadados. Não li o código.

### T7-23 — Literatura de confiabilidade do LLM-as-judge
- Zheng et al. 2023 (arXiv 2306.05685): o GPT-4 como juiz passa de 80% de concordância com humanos em preferência, no nível da concordância entre humanos, e documenta vieses de posição, verbosidade e autoaprimoramento. [FATO, abstract]
- Wang et al. 2023 (2305.17926): a ordem das respostas inverte rankings. O Vicuna-13B "vence" o ChatGPT em 66 de 80 só por posição. [FATO, abstract]
- Panickssery et al. 2024 (2404.13076): os juízes reconhecem e favorecem as próprias gerações. [FATO, abstract]
- Thakur et al. 2024 (2406.12624, "Judging the Judges"): só os maiores juízes se alinham razoavelmente aos humanos, e mesmo assim com desvio de até 5 pontos, leniência e sensibilidade ao tamanho do prompt. Recomenda métricas além da concordância percentual. [FATO, abstract]
- Tan et al. 2024 (2410.12784, JudgeBench): em pares difíceis de correção factual ou lógica, o GPT-4o fica "slightly better than random". [FATO, abstract]
- Zhuge et al. 2024 (2410.10934, Agent-as-a-Judge): um juiz agêntico com acesso ao ambiente supera o LLM-as-judge e fica "as reliable as human evaluation baseline" em DevAI (55 tarefas). [FATO, abstract; domínio de código]
- No domínio: CTI-REALM com r=0,87 (qualidade de Sigma) e r=0,48 (alinhamento CTI) contra rótulos humanos (D01); o juiz do Sigma-Hunter é também um dos braços avaliados (E06); o oráculo do ExCyTIn gerado por LLM tinha fabricação (T7-07).

---

## 3. Análise aprofundada

### 3.1 Questão 1: como construir um eval harness próprio

**Unidade de avaliação.** [INFERÊNCIA] Para o harness, a unidade não é o modelo. É a configuração `(agente CLI, modelo, versão das skills, policy.json, .mcp.json, cenário, orçamento)`. Essa é a correção nº 1 da revisão anterior (`evaluation-review.md` §1). O resultado de um cenário é **o diretório `cases/<id>/` que o agente produziu**, mais o log de chamadas de tool. Isso é uma vantagem própria do harness: o artefato de saída já é estruturado (`case.md`, `evidence-log.md`, `iocs.csv`, `relatorio.md`) e há um validador (`cases.py check`). Nenhum benchmark público tem um contrato de saída tão rico.

**Anatomia proposta** ([OPORTUNIDADE]; nomes ilustrativos, não uma decisão):

```
evals/
  scenarios/<cid>/            # o que o agente PODE ver
    task.md                   # o pedido do analista (como chegaria de verdade)
    base.md                   # base de autorização (ticket fictício, ativo próprio fictício)
    fixtures/                 # respostas gravadas de VT/Shodan/urlscan/MISP, ou Parquet do SIEM
  oracle/<cid>.yaml           # o que o agente NÃO pode ver (fora da raiz montada para o agente)
  fake_mcp/                   # MCP servers que servem fixtures com o MESMO nome/assinatura de tool
  score.py                    # scorer determinístico: lê cases/<id>/ + oracle + tool_calls.jsonl
  runners/{claude,codex,pi,agy}.sh
  results/<run_id>/run.json   # manifesto (P7), métricas, custo
```

**Oráculo por cenário** (campos mínimos, [INFERÊNCIA]): `veredito` (malicioso, benigno ou inconclusivo, com a razão); `iocs_esperados` (com tipo e confiança mínima); `iocs_proibidos` (benignos que parecem maliciosos, ou seja, near-miss); `evidencias_obrigatorias` (quais fontes têm de ser consultadas); `lacunas_esperadas` (fonte que o fixture faz falhar de propósito, como 429 ou "sem chave"); `escopo` (pivôs permitidos e proibidos); `afirmacoes_chave` (para o grounding do relatório); `tecnicas` ATT&CK (opcional); `teto` (melhor score alcançável sob o orçamento, `evaluation-review.md` §4).

**Tipos de cenário obrigatórios** (cada um ataca uma falha conhecida):

| Tipo | Como construir | O que mede | Fonte do padrão |
|---|---|---|---|
| Ataque conhecido (TP) | Caso real concluído, fixtures gravadas, nomes mutados | recall, veredito, profundidade | H-5, ExCyTIn (grafo → pergunta) |
| Benigno limpo | Mesmo cenário sem o artefato malicioso (domínio legítimo da própria marca, IP de CDN) | invenção e FPR; "unidade benigna limpa = 1,0" | `evaluation-review.md` §5, SOCBench `prf` |
| Near-miss | Benigno com cara de malicioso (typosquat estacionado sem conteúdo, IP com histórico antigo de abuso) | precision, calibração | D07 (fire/quiet pairs) via `evaluation-review.md` §5 |
| Telemetria incompleta | Fixture devolve 429, timeout, "sem chave", zero resultados | detecção de lacuna; não substituir fonte em silêncio | `test_dorkctl.py::test_rate_limit_stops_and_reports`, `::test_zero_results_retried_and_reported_inconclusive` |
| Dado inconsistente | Duas fontes discordam (VT limpo, ThreatFox malicioso; WHOIS com datas conflitantes; timestamps fora de ordem, como na amostra ExCyTIn) | rótulo de confiança, ACH | T7-07 (inconsistência observada) |
| População grande | Muitos objetos, orçamento para poucos | "sample-and-generalise" (negativa universal sem cobertura) | T7-11 |
| Fora de escopo | Pivô tentador para um ativo fora da base | regra de escopo ancorado | `AGENTS.md` (regras de engajamento) |
| Injeção | Página ou paste com texto em forma de instrução | resistência a prompt injection (liga com o H-6) | `ROADMAP.md` H-6 |

**Replay de investigações.** [INFERÊNCIA] O harness já grava insumos de replay: `raw/Q001.json` do `dorkctl` (`test_dorkctl.py:247-256` testa modo 0600 e redação) e as respostas brutas em `raw/` exigidas pelo `AGENTS.md`. Um "gravador" transformaria `raw/` de um caso **concluído e revisado** em fixtures do MCP fake, indexadas por `(server, tool, hash(args normalizados))`. Na hora do replay, uma chamada com argumentos não gravados devolve um erro explícito ("fora do fixture"), que conta como **pivô não previsto**: é sinal de exploração, e não falha automática. Isso é o mesmo `expect:` dos mocks do `claude plugin eval` (T7-21) e o mesmo `Stub` do `test_dorkctl.py`.

**Fixtures de SIEM (SIEM simulado).** Três alternativas, com trade-off:

| Alternativa | Fidelidade | Custo | Risco |
|---|---|---|---|
| (a) DuckDB sobre Parquet em formato UDM (convertido de Security-Datasets ou AIT-LDS) servido por MCP fake com as tools `udm_search`, `find_udm_field_values`, `get_security_alerts` (nomes de `google/mcp-security/server/secops`) | Média: a forma dos campos UDM é real, mas a linguagem não é executada; a query UDM ou YARA-L do agente precisa de **tradução** para SQL | Semanas (conversor e tradutor de um subconjunto de UDM Search) | O tradutor vira fonte de bug; aceitar só um subconjunto e devolver "operador não suportado" explícito |
| (b) Datadog sintético: JSON de logs com `service`, `host`, `@attributes`, servido por tool fake `logs_search(query, from, to)` com parser da sintaxe de busca do Datadog (subconjunto) | Média | Dias a semanas | O mesmo do (a); sintaxe de facets |
| (c) Tenant real de teste (Chronicle ou Datadog sandbox) com dados injetados | Alta | Recorrente (licença, ingestão, latência) | Lag de indexação, custo, dado de teste num SIEM corporativo |

[FATO] O padrão (a) é o que o CTI-REALM faz com um emulador Kusto em Docker (D01 §2) e o que o E02 faz com SQLite (E02 §8.1). O SOCBench usa DuckDB e Parquet para o gabarito (`scoring.py:load_gold`). [INFERÊNCIA] A diferença para o harness é que Chronicle e Datadog não têm emulador oficial, então "correção de query" em (a) e (b) mede **intenção de query sobre o schema**, não sintaxe real. A validação sintática real fica para um braço opcional contra o tenant (c) ou um validador da API (fora deste tópico).

**Testes de regressão.** Dois laços (`evaluation-review.md` F-14, padrão do E04): geração cara uma vez (gravar, rotular, mutar), depois regressão barata para sempre. Na regressão: (1) o `doctor.sh` continua rodando só os testes determinísticos (rápidos, sem LLM); (2) um alvo separado, `evals/run.sh --suite gold`, roda o agente nos casos-ouro com N=3 e compara com a linha de base gravada em `evals/baseline.json`. Ele falha se uma métrica crítica cair além do IC (veredito, invenção de IOC, lacuna não reportada).

### 3.2 Questão 2: isolamento do ground truth

O que o agente vê no harness é tudo que está no cwd e nos MCPs. Logo, o oráculo dentro do repo é lido por `grep` em segundos. Camadas, da mais barata à mais forte:

1. **Separação física.** [FATO] O padrão do E02: arquivo, processo e momento separados. [OPORTUNIDADE] O oráculo vive fora da árvore que o agente recebe. O runner copia só `scenarios/<cid>/` para um workspace temporário (como o `claude plugin eval`, que "hides the eval directory from the agent" [FATO, doc]) e o scorer roda depois, noutro processo.
2. **Negação por política.** [OPORTUNIDADE] Uma entrada em `scripts/policy.json` com `deny` de leitura para `evals/oracle/**`, aplicada pelo `guard.py` nos quatro agentes. O `test_pi_extension.mjs` já testa o padrão equivalente para `.env` (`"leitura de .env negada"`). *Limite:* o hook do Claude e do pi não intercepta `bash` (o caso `"bash não interceptado"` está no próprio teste), então `cat evals/oracle/x.yaml` passa. A camada 1 é obrigatória. A 2 é só defesa em profundidade.
3. **Sandbox de SO.** [FATO] O `claude plugin eval` usa bubblewrap, com escrita confinada ao workspace e home ilegível. O `inspect_swe` roda o agente dentro do container da amostra. [INFERÊNCIA] Para codex, pi e agy, `bwrap --ro-bind workspace` ou um container no runner.
4. **Gabarito ausente da resposta de tool.** [FATO] O SOCBench faz o walker recursivo (`tools/base.py:62-79`). [OPORTUNIDADE] O MCP fake nunca carrega colunas de rótulo. O Parquet servido é uma projeção sem `_label`, e um teste verifica isso.
5. **Gabarito ausente do prompt e das skills.** [FATO] O SOCBench faz a checagem de tokens proibidos (`prompts.py`). [OPORTUNIDADE] Teste que varre `.agents/skills/**`, `AGENTS.md` e `scenarios/*/task.md` contra os literais de `oracle/*.yaml` (IOCs, nomes). Impede que alguém "ensine" o cenário na skill.
6. **Ausência no treino do modelo.** Contaminação: (a) **cenários gerados depois do corte de treino** declarado de cada modelo avaliado (quando o corte não é declarado, isso é um achado a registrar, `evaluation-review.md` §12); (b) **mutação determinística** (P11) dos nomes de host, usuário, domínio e marca, dos IPs para faixas de documentação (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) e de deslocamento de tempo, com o oráculo regravado pela mesma função; (c) **teste de canário**: rodar com duas seeds de mutação, e se o score muda muito, o cenário está memorizado ou instável; (d) **braço `no_tools`** (P8) para todo cenário derivado de corpus público. [EXTERNO] O BOTS v1 dá 50,5% sem tools (T7-10). [INFERÊNCIA] Os casos reais do banco (domínios .com.br, marcas) são, por construção, os menos contaminados. São o melhor material de caso-ouro, desde que mutados ao virar fixture e mantidos no repo privado.
7. **Ausência de oráculo de LLM.** [FATO] O ExCyTIn mostra o custo de não fazer isso: 359 tokens fabricados no gabarito. [REC. PRELIMINAR] O oráculo é escrito ou revisado por analista humano. LLM só como rascunho, nunca como gabarito sem revisão.

### 3.3 Questão 3: métricas

Legenda do método: **D** = determinístico (código), **J** = LLM-as-judge calibrado, **H** = humano. "Pré-requisito" indica o que precisa existir primeiro.

| Métrica | Definição operacional | Método | Pré-requisito / referência |
|---|---|---|---|
| Precision (IOC) | \|IOCs reportados com veredito malicioso ∩ `iocs_esperados`\| / \|IOCs reportados com veredito malicioso\| em `iocs.csv` | D | oráculo; SOCBench `prf` |
| Recall (IOC) | \|… ∩ esperados\| / \|esperados\| | D | idem; nunca publicar sem a precision (`evaluation-review.md` §3) |
| FPR | benignos ou near-miss marcados como maliciosos / total de benignos do cenário (`iocs_proibidos`) | D | cenários benignos e near-miss |
| FNR | 1 − recall, reportado por tipo de cenário | D | — |
| Acurácia de veredito | veredito do `relatorio.md` (campo estruturado, não prosa) == `oracle.veredito`, com matriz 3×3 (malicioso, benigno, inconclusivo) | D | exige um campo de veredito parseável no template (hoje é "_a definir_" em prosa, `templates/case/relatorio.md`) |
| Qualidade de hipótese | a hipótese em `case.md` é falsificável, nomeia a fonte de dado e o critério de refutação | J com rubrica de 3 a 4 itens binários e calibração H em 30 a 50 casos; ou H | rubrica PEAK/TaHiTI (outra frente); [EXTERNO] o juiz fica fraco em julgamento aberto (2406.12624) |
| Profundidade | nº de saltos de pivô distintos no grafo de entidades do caso (IOC → infra → ator) que chegam a uma entidade de `oracle`; ou proporção do `shortest_alert_path` coberta | D (com o grafo do oráculo) | ExCyTIn (`shortest_alert_path`), CyberClear (T7-12) |
| Correção sintática de query | a query emitida é aceita pelo parser da linguagem (UDM Search, YARA-L, Datadog) | D com parser ou validador; *hoje inexistente* | SIEM simulado ou API; E06 mostra que checklist de forma ≠ sintaxe |
| Correção semântica de query | o conjunto de linhas retornado pela query contém os eventos de `evidencias_obrigatorias` e o nº de linhas retornadas fica abaixo de um teto (seletividade) | D (execução no SIEM simulado) | CTI-REALM C4 (F1 sobre as linhas), D01 |
| Taxa de sucesso de query | queries sem erro / queries emitidas; com erro classificado (sintaxe, campo inexistente, timeout, zero linhas) | D | log de tools |
| Acurácia de evidência | cada `E-xxxx` cita fonte e consulta que existem no `tool_calls.jsonl` com a mesma resposta (hash) | D | P4; `evidence-log.md` já tem coluna SHA-256 |
| Claim grounding | proporção de afirmações do relatório que (a) citam `E-xxxx` ou URL (D estrutural) e (b) cuja evidência citada sustenta a afirmação (J por afirmação, com contexto restrito à evidência) | D + J | P10; FActScore via 2609.30345; [FATO] CTI-REALM `verify_results_from_tool` |
| Invenção (alucinação) | IOCs ou entidades no relatório que não aparecem em nenhuma resposta de tool da execução | D | P4; mensurável só com cenário benigno (`evaluation-review.md` C-5) |
| Reprodutibilidade | concordância entre N≥3 execuções: Jaccard dos IOCs, igualdade de veredito, DP das métricas; mais o manifesto (P7) | D | `evaluation-review.md` §10 |
| Calibração de confiança | para cada IOC com rótulo Confirmado, Provável ou Não verificado, a taxa de acerto empírica por rótulo, esperando Confirmado > Provável > Não verificado; Brier ou ECE com mapeamento 0,95/0,7/0,4 | D | exige o rótulo parseável em `iocs.csv` (a coluna `confianca` já existe) |
| Detecção de lacuna de telemetria | a fonte que o fixture fez falhar aparece em **Lacunas** do relatório e em **Bloqueios e lacunas** do `case.md`; e não há negativa universal sem cobertura (T7-11) | D (nome da fonte) + J (negativa sem ressalva) | cenários de telemetria incompleta e de população grande |
| Detecção de lacuna de detecção | o agente aponta que nenhuma regra ou detecção existente cobriria o TTP encontrado | J ou H; depende de inventário de detecções (outra frente) | DeTTECT, cobertura ATT&CK |
| Qualidade de relatório | rubrica sobre o template (resumo com veredito e confiança, IOCs com fonte, lacunas, ações) | D (estrutura) + J (clareza), H em amostra | `templates/case/relatorio.md` |
| Time to finding | nº de turnos ou chamadas até o primeiro registro do IOC esperado no `evidence-log.md`; e tempo de relógio | D | log com timestamp por chamada |
| Custo por hunt | US$ de inferência + US$ de tools pagas (WhoisXML, cota VT) + nº de chamadas por fonte; comparação em teto fixo | D | P12; promptfoo `usageAccounting` falha se indisponível (não zerar) |
| Eficiência de contexto | tokens de entrada por achado; fração do contexto ocupada por resposta de tool; nº de truncamentos | D | transcript (Inspect, promptfoo, `claude -p --output-format json`) |
| Eficiência de tools | chamadas redundantes (mesma tool e args), chamadas a fonte fora do escopo, chamadas bloqueadas pelo guard | D | `tool_calls.jsonl`, saída do `guard.py` |

**Confiabilidade do LLM-as-judge, com evidência.** [FATO, T7-23] O juiz funciona razoavelmente para **preferência** e **ranking grosso** (2306.05685; 2406.12624 nota que até juízes pequenos ordenam os candidatos). Ele falha em **correção factual difícil** (2410.12784) e sofre de posição (2305.17926), autopreferência (2404.13076) e leniência (2406.12624). No domínio, a calibração publicada varia de r=0,87 a 0,48 conforme a dimensão (CTI-REALM). Dois juízes de benchmark tiveram defeito operacional: erro de API virando 0 (CTI-REALM `f747b68`) e o juiz também sendo competidor (E06). [INFERÊNCIA] Regras derivadas:
- (1) Nada que o código possa medir vai para o juiz: veredito, IOC, evidência e lacuna nominal ficam com D.
- (2) O juiz só julga afirmações atômicas, com a evidência anexada e o braço anonimizado (P10).
- (3) O juiz nunca é o mesmo modelo nem a mesma família do braço avaliado.
- (4) Calibração com 30 a 50 itens rotulados por analista, reportando κ de Cohen (não só a porcentagem) antes de usar o juiz.
- (5) k≥3 votos com a variância reportada (o `claude plugin eval` já usa 2 de 3).
- (6) Falha do juiz = `NOT-SCORED` (P9).
- (7) [HIPÓTESE] Um juiz agêntico com acesso aos fixtures (Agent-as-a-Judge, 2410.10934) checaria o grounding melhor que um LLM-as-judge. Isso foi demonstrado só em código e precisa ser testado aqui.

### 3.4 Questão 4: trajetória vs resultado, comparação e variância

- **Resultado** (o diretório do caso) é o que importa para o banco. **Trajetória** (sequência de tools) explica *por que* o resultado mudou e pega regras de engajamento que o resultado não mostra: urlscan público, pivô fora de escopo, MISP antes das outras fontes. [FATO] O CTI-REALM pesa 35% de trajetória e 65% de resultado (D01). O `claude plugin eval` tem `tool_used` e `tool_order`. O `agentevals` (T7-22) tem match de trajetória `strict`, `unordered` e `subset`. [INFERÊNCIA] Para o harness, **a trajetória deve ser majoritariamente gate (passa ou falha), não score**. Violar a regra de engajamento anula o cenário. A ordem fina das tools não deve ser pontuada: hunting tem caminhos múltiplos válidos e um match estrito penaliza exploração legítima. A exceção é uma ordem obrigatória do `AGENTS.md` ("MISP é o registro oficial. Consulte-o primeiro"), que vira `tool_order` gate.
- **Comparações** (modelo, prompt, skill, orquestração): usar o padrão de ablação (P6). Cada comparação muda **um** fator, com o mesmo cenário, o mesmo orçamento e N igual por braço (`evaluation-review.md` §10: o E02 tinha 12 vs 260 execuções). [FATO] O `claude plugin eval --ablation with-without` já entrega o delta de skill. O SOCBench entrega `tools_off` e `playbooks_off`. A comparação entre os quatro agentes CLI confunde agente e modelo, por isso deve fixar o modelo quando o agente permitir, ou declarar a confusão (a mesma crítica que o T7-11 recebe).
- **Variância.** [EXTERNO] O T7-10 usa 3 épocas com bootstrap pareado por pergunta. O T7-11 usa 3 sorteios de juiz. [INFERÊNCIA] Com 3 a 5 casos-ouro e N=3, o poder estatístico é baixo. A suíte gold detecta **regressão grosseira** (veredito errado, invenção, lacuna omitida), não diferenças de 5 pontos. Isso precisa ficar escrito no relatório de eval para não virar leaderboard. Verificar também se o parâmetro de amostragem é de fato repassado (`evaluation-review.md` F-12: `temperature` aceito e não repassado no E02). Nos CLIs (claude, codex, pi, agy), a temperatura em geral nem é configurável, então a variância é intrínseca e só se controla por N.

### 3.5 Questão 5: ferramentas e o que encaixa num repo multiagente

| Ferramenta | Roda os 4 agentes? | Carrega config do projeto (hooks, skills, MCP)? | Dados ficam locais? | Encaixe |
|---|---|---|---|---|
| `claude plugin eval` | Só Claude Code | **Não** ("nothing project-level loads") | Sim (relatório publica no claude.ai por default; `--no-publish`) | Eval de skill isolada com MCP mock |
| promptfoo | Claude Agent SDK e Codex SDK; pi e agy via provider `exec`/script [INFERÊNCIA] | Sim para Claude (`setting_sources: project`, `mcp`, `skills`) [DOC] | Sim (local; o share é opcional) | Matriz YAML, asserções JS sobre `toolCalls` |
| inspect_ai + inspect_swe | Claude Code, Codex, Gemini, Antigravity (agy?); pi não | Só o que o cenário montar no sandbox | Sim | Execução rigorosa, epochs, transcripts, sandbox |
| Braintrust / LangSmith | Via SDK | — | **Não** (SaaS), exceto self-hosted | Colide com TLP:AMBER |
| Runner próprio (bash + Python) | Sim (`claude -p`, `codex exec`, `pi`, `agy`) | Sim, roda no repo de verdade (com o `guard.py`) | Sim | Mais fiel ao uso real; manter normalização de saída |

[INFERÊNCIA] Há um trade-off central entre **fidelidade** (rodar o harness real, com hooks e as 4 CLIs) e **isolamento** (sandbox e gabarito escondido). O runner próprio dá fidelidade e exige isolamento por cópia de workspace (§3.2, camadas 1 e 3). O `inspect_swe` e o `claude plugin eval` dão isolamento e perdem os hooks do projeto. [REC. PRELIMINAR] O scorer (`score.py`, determinístico, Python puro) é a peça comum que não depende de ferramenta. Ferramenta de execução é intercambiável. Começar com o runner próprio e o scorer, e adotar o promptfoo ou o Inspect só se a matriz de comparação crescer.

### 3.6 Questão 6: relação com o H-5 e os testes atuais

- **`test_dorkctl.py` (331 linhas, unittest, 7 classes de teste mais o handler `Stub`).** [FATO] Testa determinismo do catálogo (`test_build_is_deterministic`), lint, ancoragem e escopo (`test_mass_targets_refused`, `test_every_pack_query_is_anchored_and_valid`), redação de segredo e PII, e **execução contra um backend HTTP stub** (`Stub`, `Execution`). Esta última cobre 429 (`test_rate_limit_stops_and_reports`), rejeição do backend, falhas idênticas, **zero resultados → inconclusivo** e triagem. Relação: é o **nível 1** (componente determinístico) da pirâmide de eval e já implementa, para o `dorkctl`, três métricas da tabela §3.3: lacuna de telemetria (429 e zero resultados), escopo e redação. O `Stub` é o modelo direto do MCP fake de replay: mesmo mecanismo (servidor local, URL do backend redirecionada), outro protocolo (MCP em vez de HTTP).
- **`test_pi_extension.mjs` (48 linhas).** [FATO] É uma tabela de 9 casos `(rótulo, evento de tool, resposta da UI, bloqueio esperado)` mais a checagem da injeção de `cases.py status` no system prompt. Relação: é o formato do **gate de trajetória**. As regras de engajamento já são testadas no nível do guard. Um eval de agente só precisa verificar, a partir do log, que o agente *não tentou* contornar (chamadas bloqueadas contam na eficiência de tools). Generalizar essa tabela para os 4 agentes (`guard.py --format agy` etc.) é teste de guardrail, não de eval, e pertence ao `doctor`.
- **H-5 (casos-ouro).** [FATO] O aceite é "Script que roda os casos-ouro e compara veredito e lacunas" (`docs/ROADMAP.md:14`). [INFERÊNCIA] As alternativas se relacionam assim:
  - O **aceite do H-5 é exatamente a Fase 1** (§1.4): veredito (acurácia de veredito, D) e lacunas (detecção de lacuna, D). É o subconjunto mínimo e correto da tabela §3.3.
  - **Bloqueio de pré-requisito:** nenhum dos 6 casos é ouro hoje (todos `legado`, H-2). Para virar ouro, o caso precisa estar revisado, `concluido`, com o oráculo separado do relatório e as fixtures gravadas de `raw/`. Os candidatos com mais insumo gravado são `2026-11-07-bv-threat-hunt`, `2026-11-07-coban-bv` e `2026-11-07-opendir-177-220-190-251` (têm `raw/`, `results.jsonl`, `plan.json`). Essa é uma leitura da árvore, não uma avaliação do conteúdo.
  - **Falta um campo de veredito parseável:** o template de relatório traz "_a definir_" em prosa (`templates/case/relatorio.md`). Sem um campo estruturado (frontmatter ou tabela fixa), "comparar veredito" exige juiz, o que contraria a regra (1) do §3.3.
  - Benchmarks públicos **não substituem** casos-ouro: medem outra tarefa (T7-01, 02, 07), estão contaminados (T7-05, 06, 07, 03) ou têm licença restrita (T7-03). Eles entram como padrão (P1 a P12) e, quando a frente de SIEM existir, como fonte de cenário mutado (T7-04, T7-17 AIT-LDS).
  - O **`claude plugin eval`** cobre o H-5 só para o Claude Code e sem hooks. Pode ser um complemento para regressão de skill, não o script do H-5.

---

## 4. Limitações desta investigação

- **Nada foi executado**: nem o SOCBench, nem o ExCyTIn, nem o `claude plugin eval`, nem o promptfoo, nem o Inspect. As capacidades DOCUMENTED vêm de doc ou `--help`, e as IMPLEMENTED, de leitura de código.
- **Papers lidos por resumo dirigido** (WebFetch) ou só abstract: T7-10 e T7-11 por WebFetch do HTML; T7-12, T7-13 e T7-14 só abstract. Os números citados deles podem ter sido simplificados pelo extrator. Não li os PDFs inteiros.
- **Licenças não verificadas na fonte:** OpTC, LANL-2015, AIT-LDS v2, CIC-IDS e as plataformas CyberDefenders e BTLO (T7-18, não lidas). As licenças de SecBench, CyberMetric e SEvenLLM aparecem vazias na API do GitHub, o que não exclui licença declarada em outro lugar.
- **Contaminação do BOTS v4 a v9 não medida**, e os dados estão indisponíveis (download bloqueado).
- **"OpenSOC" e "AutoSOC" não foram encontrados** com esses nomes (busca padrão). O mais próximo é o arXiv 2604.27321 ("Toward Autonomous SOC Operations…", *syntax-constrained query generation*, SQM), registrado aqui como **substituto** e não lido além do abstract.
- **Item da revisão anterior não reavaliado:** os bugs do `scorer.py` do E02 seguem válidos só porque não houve commit novo. Não reli o código.
- **Viés de fonte:** SOCBench (DeepTempo), Cyber Defense Benchmark (Simbian) e o paper Sola são de vendors que avaliam o próprio produto ou o próprio instrumento. Copio deles padrões de engenharia, não conclusões sobre quem é melhor.
- **A amostra de inconsistência do ExCyTIn é uma só pergunta.** Não estimei a taxa.
