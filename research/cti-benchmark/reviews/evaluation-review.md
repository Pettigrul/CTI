# Review — Evaluation Reviewer

> Revisor independente. Alçada: CAP-30…CAP-37; relatórios D01 (CTI-REALM), D02 (ACESEvals/SABER),
> B06 (CTI-Bench). Eixo: testabilidade, benchmark, confiabilidade, regressão, métricas.
> Regra aplicada em todo o review: **teste DETERMINÍSTICO ≠ avaliação PROBABILÍSTICA** — e a
> fronteira não é estilística, é de risco. O determinístico decide; o probabilístico anota.
> Marcas: [FATO] verificável em código/arquivo · [DOC] alegação de relatório não re-verificada ·
> [INFER] minha leitura.

---

## Resumo de prioridade (risco × custo)

A pergunta central do briefing — "o que avaliar primeiro, dado zero evals" — tem resposta
contraintuitiva e firme: **a primeira dívida de avaliação do baseline não é eval de LLM, é
regressão determinística.** O motivo é estrutural e está no próprio código: a camada que
**decide** o produto é determinística (as 7 regras SQL + os 19 coletores), e a camada de LLM é,
por invariante, **aditiva e incapaz de esconder item** (`ai_relevance.py:8-11`). Avaliar primeiro
o que decide, e só depois o que anota. Tudo abaixo decorre disso.

| # | Finding | Classe |
|---|---|---|
| F1 | 0 de 9 armadilhas têm teste de regressão; `sources.py`/`asm_join.py` (o produto) sem teste — determinístico-first exige fechar isto antes de qualquer eval de LLM | **Critical** |
| F2 | Usar LLM-judge para avaliar `ai_relevance` é LLM-avaliando-LLM; calibração contra oráculo humano é necessária mas NÃO é o primeiro controle — grounding determinístico é mais barato e vem antes | **High** |
| F3 | Ordem de prioridade do eval está invertida se começar pelo LLM: a saída de `ai_relevance` é aditiva (baixo risco); priorizá-la antes do determinístico contraria risco×custo | **High** |
| F4 | Dataset: CTI-ATE (B06) e os datasets Sigma/KQL (D01/D02) NÃO avaliam a tarefa do baseline (relevância de correlação); é preciso dataset sintético próprio — proponho o formato mínimo | **High** |
| F5 | Eval de trajetória (CAP-30) da skill: o caminho inspect_ai/Docker/Kusto é overkill; teste de seleção-de-ferramenta sobre logs entrega ~80% do valor | **Medium** |
| F6 | macro/micro-F1 (CAP-34) é transferível, mas para um recurso FUTURO de mapeamento ATT&CK — não para `{score,justificativa,acao}`. Não misturar | **Medium** |
| F7 | Decisão framework-vs-padrão: reimplementar padrões, não adotar inspect_ai/ACES (lock-in + CV-12 licença) | **Medium** |
| F8 | Contagem de testes do baseline é 11, não 9; `acao` é texto livre (gap CAP-03 que trava eval) | **Informational** |

---

## F1 — [Critical] Determinístico-first: as 9 armadilhas e o produto SQL não têm rede de regressão

**Afirmação revisada.** Briefing Q4 e `00-current-architecture.md §4.4/§5.5`: "9 armadilhas
documentadas em `docs/ESTADO.md`; só algumas têm teste". CAP-32 (determinístico-first) e CAP-37
(read-after-write).

**Veredito: a realidade é pior que "só algumas" — são ZERO, e isso é o item mais urgente de toda
a estratégia de avaliação, acima de qualquer eval de LLM.** [FATO]

**Evidência.**
- As 9 armadilhas estão em `CTI-pipeline/docs/ESTADO.md:169-230` [FATO]. Oito das nove vivem em
  código determinístico: Hudson Rock zero-falsy (`total or totalStealers` → painel anunciaria
  "36.497.778 credenciais"), GreyNoise 404-é-veredito (`codigos_ok=(404,)`), ransomware.live
  404-é-rate-limit, crt.sh 502-vazio-indistinguível, abuse.ch 401-sem-key — todas em
  `src/collect/sources.py`; `ip_ranges` com faixa de nuvem faz **R3 disparar em todo IOC de
  nuvem** (`src/correlate/asm_join.py`); setor não-literal → **PIR-4 vazio em silêncio**.
- `grep -niE "hudson|greynoise|ransomware|crt|abuse|codigos_ok|ip_ranges|setor" tests/` →
  **nenhum resultado** [FATO]. Os testes existentes (`test_harmonize.py`, `test_asm_inventory.py`)
  não tocam `sources.py` (774 ln, 19 coletores) nem `asm_join.py` (303 ln, o produto final).
- `tests/check_config.py` faz integridade referencial (CAP-36: `fn` existe? `input` existe? view
  existe?) [FATO] — mas valida FORMA, não SENTIDO (exatamente CV-2/CV-7): não pega o setor
  não-literal (#9), nem o zero-falsy (#1), nem a faixa de nuvem (#8).

**Por que isto vem antes do eval de LLM.** Cada uma dessas 9 é um bug determinístico, reproduzível,
e **de consequência silenciosa** — o modo de falha que o próprio projeto mais teme ("painel calmo
por semanas", `check_config.py:4`). Nenhuma envolve LLM. O custo de cobri-las é o mais baixo
possível: `pytest` com fixtures sintéticas (JSON de resposta de 0 vazamentos → asserção de que o
total é 0, não 36M; resposta 404 do GreyNoise → asserção de "benigno/não observado", não erro;
CIDR de nuvem → asserção de que R3 NÃO dispara). É a definição de alto risco × baixo custo.

**Ação para a Fase 4.** Antes de escrever qualquer eval probabilístico:
1. Um teste de regressão por armadilha (9 testes), nomeado pelo número do incidente, com o JSON
   bruto que causou o bug como fixture. Isto converte `ESTADO.md` de prosa em contrato executável.
2. Testes de `asm_join.py` por regra (R1–R7): dado um par ameaça×ativo fixado, a regra casa / não
   casa, e o `score` determinístico bate com a soma esperada de `SCORES`. É o produto final; está
   sem teste.
3. Um teste de contrato read-after-write (CAP-37) para o caminho de escrita MISP, se/quando ele
   sair de PLANNED — o bug `add_attribute`-sem-persistir já aconteceu (`SKILL.md:109`).

Este finding tem precedência sobre F2–F7.

---

## F2 — [High] LLM-judge sobre `ai_relevance` é circular; grounding determinístico é o primeiro controle, não o judge

**Afirmação revisada.** Briefing Q2 e CAP-31: o baseline usaria LLM-judge para avaliar a saída
`{score,justificativa,acao}` do `ai_relevance`; D01 mediu o próprio juiz (C4-Sigma r=0.87;
**C0 r=0.48**, fraco).

**Veredito: o risco é real e a calibração ajuda, mas calibração NÃO resolve o problema de raiz e
não deve ser o primeiro controle. O primeiro controle é determinístico e o baseline já tem a
matéria-prima para ele.** [FATO sobre o baseline]/[DOC sobre D01]/[INFER]

**Raciocínio.**
1. **O risco de LLM-avaliando-LLM é concreto e D01 o quantifica.** D01 §9/§11 [DOC]: o checkpoint
   cujo scorer é puramente de julgamento (C0) ficou em **r=0.48** contra oráculo humano — "ruído
   num checkpoint de 12.5%" nas palavras do próprio relatório. Os checkpoints determinísticos
   (Jaccard, F1-regex, binário) não têm esse problema. A lição de D01 não é "o judge funciona",
   é "o judge é o elo fraco e por isso precisa de calibração e de ser minimizado".
2. **Antes de calibrar um juiz, verifique o que dá para verificar sem juiz.** A saída de
   `ai_relevance` tem três campos (`ai_relevance.py:49-52`) com naturezas diferentes:
   - `score` (0-100): já é determinístico-friendly. Já é clampado em código
     (`ai_relevance.py:187`, `max(0,min(100,int))`) — CV-14 confirmado. Avaliável por erro contra
     banda de rótulo humano (MAE/acerto-de-banda), **sem** precisar de um segundo LLM.
   - `justificativa` e `acao`: **texto livre**, truncado a 1000 chars, **sem validação, sem
     grounding** (`ai_relevance.py:183-185`) [FATO]. Aqui mora o risco de alucinação: o modelo
     recebe `descricao` de terceiro (até 600 chars, `ai_relevance.py:172`) e pode citar na
     justificativa algo que não está no `motivo` determinístico.
   O controle certo e barato é **CAP-33 (grounding)**: assertar que entidades citadas na
   `justificativa` (CVE, produto, host) aparecem no payload de entrada (`motivo`, `ameaca`,
   `ativo_afetado`) — não em um LLM. É o padrão `verify_results_from_tool` de D01/D02 (P4)
   reimplementado como função pura. Isto pega o modo de falha sem incorrer no custo/ruído de um
   juiz.
3. **Calibração do judge, quando entrar, segue D01 à risca.** Medir bias/MAE/Pearson do juiz
   contra oráculo humano, pinar o grader, re-calibrar ao trocar modelo. **Honestidade obrigatória
   (CAP-39/CV-10):** D01 publica r=0.48 do seu checkpoint fraco — o baseline deve publicar o mesmo
   quando medir, não só o número bom.

**Mínimo viável de amostras rotuladas.** Pergunta direta do briefing. Evidência convergente contra
números pequenos:
- D01 calibrou em **20 amostras** [DOC] — e obteve r=0.48 num dos dois checkpoints, i.e. 20 não foi
  suficiente para estabilidade naquele eixo.
- B06 roda CTI-ATE em **n=47** [FATO].
- O próprio baseline já sabe disso: `ai_models.py:46-73` documenta "com 5 casos, a variância engole
  a diferença de qualidade" [FATO] — o projeto não pode, coerentemente, calibrar um juiz com
  punhado de casos.

Recomendação: **≥50 correlações rotuladas por humano, estratificadas pelos 6 PIRs** (não 50 todas
do mesmo tipo — PIR-1/CVE e PIR-3/stealer têm distribuições de severidade opostas). Abaixo de ~30 o
Pearson é instável; 50 é o piso defensável e alinhado a B06. Isto é um orçamento de rotulagem
humana, não de compute — é o custo real da calibração.

**Ação Fase 4.** (i) grounding determinístico de `justificativa`/`acao` primeiro; (ii) erro-de-banda
do `score` contra rótulo humano; (iii) LLM-judge calibrado apenas se (i)+(ii) não bastarem, com ≥50
amostras estratificadas e publicação do MAE/r inclusive dos checkpoints fracos.

---

## F3 — [High] A ordem de prioridade do eval: o que o LLM produz é o MENOS urgente de avaliar

**Afirmação revisada.** Briefing Q1: "o que avaliar primeiro — a saída `{score,justificativa,acao}`
do `ai_relevance`? as 7 regras SQL? a skill de 130 tools?"

**Veredito: priorizar por risco×custo inverte a intuição. Ordem: (1) regras SQL + armadilhas
[F1]; (2) grounding da saída do LLM [F2]; (3) skill de roteamento [F5]; (4) por último,
calibração do score do LLM.** [INFER com base em FATO]

**Raciocínio — por que a saída do LLM é a de menor risco relativo.** A invariante de projeto é que
`ai_relevance` **só acrescenta** e as views usam `LEFT JOIN` de propósito: "linha ausente significa
IA-não-rodou, nunca não-é-relevante" (`ai_relevance.py:8-11`, `00-current-architecture.md §2.3`)
[FATO]. Consequência para avaliação: um `score` errado do LLM **mis-ordena** a fila do analista,
mas **não pode sumir com um item** nem produzir um falso-negativo estrutural. Já um bug nas 7 regras
SQL (R3 em toda nuvem, PIR-4 vazio por setor errado) **decide errado o conjunto inteiro** — falso
positivo em massa ou silêncio total. A camada determinística carrega o risco de produto; a
probabilística carrega risco de ergonomia. Avaliar primeiro quem carrega o risco maior.

Isto é o encaixe exato de CAP-32 (determinístico-first) e reforça por que F1 é Critical e a
calibração do judge é a última etapa, não a primeira. O baseline já pratica a filosofia ("o modelo
mede, o código decide", CV-14); o que falta é a rede de testes que a prove.

**Ação Fase 4.** Escrever a estratégia de evals em camadas com esta ordem explícita, e declarar que
o eval do score do LLM é deliberadamente o último porque é o de menor consequência — não porque é o
mais difícil.

---

## F4 — [High] Nenhum dataset externo avalia a tarefa do baseline; é preciso dataset sintético próprio

**Afirmação revisada.** Briefing Q3 e CAP-34: CTI-Bench/CTI-ATE (B06, público, recomputado) vs os
datasets Sigma/KQL de D01/D02 (lock-in). O baseline consegue construir dataset sintético próprio de
correlações rotuladas (empresa×ameaça→relevância)?

**Veredito: sim, e é obrigatório — porque nenhum dos datasets externos avalia a tarefa que o
baseline executa. A pergunta do briefing está certa e os relatórios a confirmam explicitamente.**
[FATO]/[DOC]

**Evidência de que os datasets externos NÃO servem para `ai_relevance`.**
- D01 §13(a) é inequívoco [DOC]: "CTI-REALM **não** avalia relevância de correlação, nem tem o
  triplo `{score,justificativa,acao}`... **você teria de rotular o seu próprio conjunto**."
- B06/CTI-ATE avalia **extração de técnica ATT&CK a partir de texto** (`descrição → lista de T-IDs`),
  macro/micro-F1 sobre conjuntos [FATO]. É outra tarefa: não há "empresa", não há "ativo afetado",
  não há julgamento de relevância contextual. Encaixa num recurso **futuro** de mapeamento ATT&CK
  (ver F6), não no passo de relevância.
- D02/ACES avalia engenharia de detecção (KQL/Sigma) [FATO] — idem, fora da tarefa.

**Formato mínimo proposto** (derivado da assinatura real de `julgar` em `ai_relevance.py:166-178`,
para que o dataset exercite o código sem adaptador). JSONL, uma correlação rotulada por linha:

```jsonl
{"id": "syn-pir1-001",
 "input": {
   "empresa":   {"setor":"financeiro","pais":"BR","porte":"medio"},
   "tipo_correlacao":"cve_x_tech",
   "ameaca":"CVE-2023-22515",
   "ativo_afetado":"confluence.exemplo.com.br",
   "motivo_do_casamento":"KEV + versão exata exposta",
   "score_deterministico":65, "pir":"PIR-1",
   "cvss":9.8, "epss":0.94, "kev":true,
   "descricao":"<até 600 chars, idêntico ao que vai ao modelo>"},
 "gold": {
   "score_band":"agir_hoje",          // 4 bandas = os cortes do SISTEMA (90-100/70-89/40-69/0-39)
   "acao_class":"isolar_ou_corrigir",  // MENU FECHADO de ações (ver F8)
   "grounded_entities":["CVE-2023-22515","confluence.exemplo.com.br"]}}
```

Notas de projeto:
- **Rótulo em BANDA, não número** — pega a intenção do analista e é robusto à variância do LLM
  (D01 usa thresholds; o próprio `SISTEMA` já define 4 bandas, `ai_relevance.py:52`).
- **`acao_class` num menu fechado** — hoje `acao` é texto livre; sem um menu não há como pontuar
  determinística ou Jaccard sobre ela (ligação direta com F8/CAP-03).
- **`grounded_entities`** habilita o teste de grounding de F2 sem LLM.
- **Estratificar pelos 6 PIRs** — ~8-10 casos por PIR → ~50-60 total, alinhado a F2 e a B06.
- **Gerar sintético é aceitável e tem precedente**: Excytin (D02) e os datasets do ACES são
  sintéticos gerados por LLM [FATO/DOC]. Risco a evitar (lição de B06 §9.4): **não derivar o gold
  do mesmo prompt que o sistema segue** — o gold deve vir de rotulagem humana independente, senão o
  dataset é circular e gamificável.

**Ação Fase 4.** Especificar este arquivo (`evals/relevance/cases.jsonl` + `score.py` puro que lê
JSONL → métricas, padrão D02-P1/B06-12.1) e usar CTI-ATE apenas como dataset do recurso de
mapeamento ATT&CK, quando existir.

---

## F5 — [Medium] Eval de trajetória da skill: teste de seleção-de-ferramenta entrega ~80% sem Docker/inspect_ai

**Afirmação revisada.** Briefing Q5 e CAP-30: vale o custo (Docker, inspect_ai) de um eval de
trajetória completo, ou um teste de seleção-de-ferramenta simples entrega 80%?

**Veredito: o teste simples entrega a maior parte do valor para esta skill específica, e os
próprios relatórios D01/D02 descrevem como fazê-lo sem a infra pesada.** [FATO sobre a skill]/[DOC]

**Raciocínio.**
- A skill é um playbook de 7 fluxos procedurais com ordem explícita e critério de parada
  (`SKILL.md:8,30-99`) [FATO]. O que precisa ser avaliado nela é **seleção e ordem de ferramenta**,
  que é exatamente o que os checkpoints de trajetória de D01 (C0 gate de tool-use, C1/C2 Jaccard de
  itens) e D02 (P1, `ToolStep` como dict + asserções puras) medem — e **esses checkpoints não
  precisam do Docker/Kusto**. O peso pesado de D01 (imagem 4.5 GB, emulador Kusto) existe porque o
  alvo DELE executa KQL real; a skill do baseline não executa KQL, ela roteia MCP.
- D02 §12-P1(f) diz textualmente [DOC]: "logar cada tool call como dict `{name,args,output,error}`;
  escrever asserções puras... **Nenhuma dependência de inspect_ai necessária**." É o mínimo viável.

**O mínimo viável concreto** (sobre os logs da própria sessão Claude Code, sem framework):
dado um alvo rotulado, assertar determinísticamente —
1. **MISP primeiro** (gate booleano): a primeira chamada de enriquecimento é `misp.search_*`
   (`SKILL.md:14`) — regra de economia de cota, verificável sem LLM.
2. **Fluxo certo** (classificação): alvo=hash → entra no fluxo Hash (`virustotal.get_file_report`,
   `bazaarHash`...), não no de domínio. Jaccard entre tools-usadas e tools-esperadas do fluxo.
3. **Ordem de custo** (binário): nenhuma tool paga/lenta antes de esgotar as grátis/rápidas
   (`SKILL.md:8`).
4. **Não inventar dado** (anti-alucinação, CAP-33): se uma tool sem key falhou, o relatório final
   marca a lacuna em vez de preencher (`SKILL.md:15`) — assertável no texto de saída.
5. **Confirmar gravação** (read-after-write, CAP-37): se houve `add_attribute`, houve
   `get_event_by_id`/`search_by_attribute` depois (`SKILL.md:109`).

Os 20% que o teste simples NÃO entrega: qualidade do raciocínio intermediário, e comparação
multi-harness (D02-P8, bridge MCP) — que são caros e, para uma skill única num só harness, de valor
marginal agora. Adotar inspect_ai/ACES para isso seria complexidade sem justificativa (viola a
missão).

**Ação Fase 4.** Especificar ~7 casos de trajetória (um por fluxo + 1 com key ausente), com gold =
{gate MISP, conjunto de tools esperado, ordenação de custo}, pontuados por asserção pura sobre o log
de tool-calls. É a reimplementação de D01-C0/C1/C2 e D02-P1 sem a infra.

---

## F6 — [Medium] macro/micro-F1 (CAP-34/B06) é transferível — mas para um recurso que o baseline ainda não tem

**Afirmação revisada.** CAP-34 e `07-research-coverage.md`: "o par macro/micro-F1 com detecção de
over-prediction é diretamente transferível para avaliar a saída de `ai_relevance` e, futuramente, o
mapeamento ATT&CK."

**Veredito: concordo com a segunda metade, discordo da primeira. macro/micro-F1 NÃO se aplica a
`{score,justificativa,acao}` — aplica-se a tarefas de CONJUNTO (listas de T-IDs). O baseline não
tem essa tarefa hoje; ela está nas arestas STIX coletadas-e-descartadas.** [FATO]/[INFER]

**Raciocínio.**
- `ai_relevance` produz um escalar (`score`) + dois textos, não um conjunto de rótulos. F1 de
  conjunto não tem definição natural aqui. O que cabe é erro-de-banda/MAE (F2) e grounding (F2) —
  não F1.
- F1 macro/micro cabe perfeitamente em **extração de técnica ATT&CK** — que é precisamente o que o
  baseline **coleta e joga fora**: `sources.py:659-661` emite `_stix_rel` (ator→técnica) e o
  `ingester.py` não o despacha (`00-current-architecture.md §5.6`) [FATO]. Se a Fase 4 ligar essa
  aresta (CAP-22) e/ou adicionar mapeamento de técnica, CTI-ATE (B06) vira o dataset certo e
  macro/micro-F1 a métrica certa.
- **A lição de over-prediction de B06 é o ponto a reter de verdade** [FATO]: `llama-3.1-8b` teve
  macro-F1 0.2379 mas micro 0.0521 (`total_techniques=2132`) — a divergência ~4.6× é a assinatura
  de "cuspir lista enorme". Qualquer métrica de conjunto no baseline **deve reportar os dois
  números lado a lado**, ou mascara a degeneração (exatamente o que o `ai_extract` PLANNED faria se
  acoplado a regex — cruza com AP-2/CV-6).

**Ação Fase 4.** Reservar macro/micro-F1 + CTI-ATE para o eval do mapeamento ATT&CK (quando as
arestas forem ligadas). Não listá-lo como métrica de `ai_relevance`, para não repetir o erro de
categoria do próprio catálogo.

---

## F7 — [Medium] Framework vs padrão: reimplementar, não adotar

**Afirmação revisada.** D01/D02 integration sections e CV-12.

**Veredito: concordo com os três relatórios — o entregável é padrão, não produto — e acrescento o
corte jurídico que decide a questão.** [FATO]/[DOC]

**Evidência.**
- **Licença** (CV-12): B06 **não tem licença** (`license:null`) → reuso de código vedado [FATO].
  D01 e D02 são MIT, mas D02 depende de **fork de inspect_ai + lib `saber` externa + Azure default
  + Docker** (lock-in alto, `activeRepoStatus=false`, Alpha) e D01 exige **Docker + emulador Kusto
  4.5 GB** [DOC]. Padrões não são licenciáveis — logo, seguros de reusar.
- Os padrões que transferem (D01 §12, D02 §12 P1-P5, B06 §12) são todos reimplementáveis em dezenas
  de linhas de Python puro, coerente com a stdlib-only do baseline e com a proibição da missão de
  introduzir complexidade sem justificativa.

**Ação Fase 4.** Declarar explicitamente: adotar os **padrões** (scorer decomposto+normalizado;
gate determinístico antes do judge; parse JSON tolerante+fallback; grounding por proveniência;
Jaccard/F1 de conjunto; CSV cru separado da métrica; config-de-eval-como-config) e **não** os
frameworks. Nenhuma dependência nova de eval além de `pytest`.

---

## F8 — [Informational] Correções e confirmações

- **Contagem de testes: são 11, não 9.** `grep -c "def test"`: 3 em `test_asm_inventory.py` + 8 em
  `test_harmonize.py` = **11** [FATO]. `00-current-architecture.md §5` e o briefing dizem "9". A
  subcontagem é inofensiva (o ponto substantivo — 2 de 8 módulos, produto sem teste — permanece),
  mas o número deve ser corrigido na consolidação. "8 módulos" confere (`ls src/*/*.py` menos
  `__init__`/`selftest` = 11 arquivos; 8 módulos funcionais).
- **`acao` é texto livre — gap CAP-03 que trava o eval.** `ai_relevance.py:184` grava
  `r.get("acao")` truncado, sem menu [FATO]. Enquanto for texto livre, `acao` não é pontuável por
  asserção determinística nem Jaccard. Transformá-la em menu fechado (como F4 propõe) é
  pré-requisito de avaliá-la — e é o mesmo padrão CV-14 que o projeto já aplica ao `score`.
- **Confirmado, não reabrir:** `ai_relevance` já pratica CAP-32 (só julga correlação que o SQL
  confirmou, `ai_relevance.py:166-171`), CV-14 (clamp do score, `:187`) e CAP-50 (`via_fallback`
  lido, alarma >30%, `:196`). O baseline está à frente nesses eixos; a estratégia de evals deve
  preservá-los, não substituí-los.
- **Honestidade de medição (CAP-39/CV-10):** D01 publica o r=0.48 do seu checkpoint fraco. O
  baseline, que hoje não tem métrica de qualidade, deve publicar "não medido" explicitamente até
  ter o dataset de F4 — mais honesto que omitir.
