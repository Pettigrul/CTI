# Operacionalização de técnicas analíticas de hunting

> Data: 2026-11-27 · Ticket de pesquisa `wayfinder` #10 (mapa #1) · slug `hunting-analytics`.
> Base: `docs/research/th-harness-evolution/` (06-handoff §1–2; T2 §1, §3.2, §4; T4 §1, T4-10; R5-17, R5-18, R5-19).
> Método: só leitura. Documentação oficial via WebFetch (o WebFetch devolve resumo feito por modelo, ver Limitações), código
> por inspeção estática de clones (`/tmp/claude-1000/-home-pettigrul-projetos-CTI/4bb0407f-a5d4-43fb-9cb1-9ec2fb11a2ee/scratchpad/clones/`) e de arquivos
> brutos do GitHub. Nada de terceiros foi executado. Nenhum dado de caso saiu do repositório. Pesquisa, não decisão.
> Rótulos: `[FATO]` código ou arquivo lido; `[DOC]` documentação oficial; `[EXTERNO]` paper ou terceiro; `[INFERÊNCIA]`; `[HIPÓTESE]`.

## Pergunta

Como as técnicas de T2 §3.2 (stacking, raridade, baseline, anomalia, beaconing, séries temporais, sequência de eventos,
grafo e relações, correlação entre fontes, resolução de entidades, *first seen*) são operacionalizadas por implementações
concretas? Para cada uma: biblioteca ou função, entrada e saída mínimas, comportamento com grande volume, armadilhas,
equivalente nativo em YARA-L 2.0 (Google SecOps) e no Datadog (Cloud SIEM e log analytics), e que forma de componente
determinístico ela pede (função SQL, script de skill/CLI, tool MCP, consulta nativa).

Princípio herdado do harness: o LLM escolhe a técnica e interpreta o agregado; o volume de log não passa pelo contexto do LLM.

## Já coberto pela pesquisa anterior

Não repetido aqui; este documento é o delta.

- **Metodologia e divisão de executor** (T2 §3.2.1–3.2.2): cada técnica já tem método de referência e executor D/F/L. O LLM
  não calcula, não conta, não ordena e não decide limiar.
- **RITA como referência de beaconing** (R5-17): os 4 subescores (Bowley+MAD nos intervalos e nos bytes, histograma de 24 h
  com CV ou ajuste bimodal, duração), pesos e modificadores (prevalência, *first seen*, assinatura rara, TI).
- **YARA-L** (R5-18): família `window.*`, `math.geo_distance`, ausência de entropia, *first seen* via entity graph, e
  `window.median/mode` não determinísticos em empate.
- **Datadog** (R5-19): métodos Threshold, New Value, Anomaly, Content Anomaly, Impossible Travel e Sequence; *anomaly*
  e *outlier* de monitores de métrica.
- **Sigma correlation** (R5-20): `event_count`, `value_count`, `temporal`, `temporal_ordered`… e o aviso de FP em backend sem ordem.
- **Substrato local** (T2 §3.2.3, T4-10, T4 §3.2–3.3): DuckDB como store por caso; contrato de query com teto, `truncated`,
  `ev_ref`, `get_event` não confiável, `coverage_state`; sequência perfil → raros → amostra estratificada → bruto por ponteiro;
  Drain3 para texto livre; rsigma e `pySigma.matching` como avaliadores locais de Sigma.
- **Pendências deixadas** que este documento fecha: nomes e semântica de `mad` e `entropy` no DuckDB (T2 §3.2.3c); a página de
  `metrics` do YARA-L (R5-18, 404); os algoritmos "opacos" do Datadog (R5-19).

## Achados

### A. Padrões transversais de operacionalização

**A1. Toda implementação madura tem duas fases: estado agregado no banco e núcleo de escore sobre um vetor limitado.**
- RITA: o SQL do ClickHouse agrega por par (`hash` de src/dst) a partir de *materialized views* com estados
  `AggregateFunction` (`countMerge`, `uniqExactMerge`, `groupArrayMerge`). Corta a lista de timestamps em 86.400 itens e
  filtra antes do escore: `HAVING unique_count >= :unique_thresh AND total_count < 86400`. Só então os *workers* em Go
  calculam o escore `[FATO]` (`analysis/uconns.sql:27,56-58`, commit `bf1a126`,
  https://github.com/activecm/rita/blob/bf1a12609b1d693fd0bef95061535d72f8d0203d/analysis/uconns.sql).
- Pares acima de 1 conexão por segundo não vão para o beacon. Eles viram *strobe*, com categoria fixa "high"
  (`analysis/analysis.go:228,249-253`; `default_config.hjson:106-107`) `[FATO]`.
- Elastic *Network Beaconing Identification*: um *transform pivot* roda de hora em hora sobre as últimas 6 h. Um
  `scripted_metric` monta vetores de 360 *buckets* de 60 s por host e processo. Os testes de CV, desvio e autocorrelação
  rodam sobre esse vetor `[FATO]`
  (https://github.com/elastic/integrations/blob/main/packages/beaconing/elasticsearch/transform/pivot_transform/transform.yml).
- `[INFERÊNCIA]` A forma de componente que sai daí: (1) uma consulta de agregação que roda onde o dado está (DuckDB local,
  YARA-L *search* ou DDSQL) e devolve uma linha por entidade ou par com vetores limitados; (2) um núcleo Python ou SQL puro,
  testável, que transforma o vetor em escore. O LLM recebe o top-N com subescores, denominador e parâmetros, nunca as linhas.

**A2. Série temporal precisa de *buckets* vazios preenchidos com zero, e quase ninguém faz isso por padrão.**
- `GROUP BY time_bucket(...)` não devolve *bucket* sem evento. Mediana, MAD, STL e autocorrelação calculadas sobre essa saída
  ficam enviesadas para cima. Elas também não enxergam silêncio `[INFERÊNCIA]`.
- O huntagent tem exatamente esse viés: o baseline diário de bytes só cria entrada para (host, dia) com evento, então dias
  sem tráfego não entram na amostra `[FATO]`
  (`src/huntagent/baseline.py:38-58`, commit `8e0e4f3`, https://github.com/kogunlowo123/hypothesis-threat-hunting-agent).
- Do lado nativo, o KQL resolve isso no operador `make-series ... default=0`, entrada esperada de `series_decompose_anomalies`
  `[DOC]` (https://learn.microsoft.com/en-us/kusto/query/series-decompose-anomalies-function).
- No DuckDB, faça `range(inicio, fim, INTERVAL ...)` (intervalo semiaberto) com `LEFT JOIN` e `coalesce(cnt, 0)`.
  `generate_series` inclui o fim `[DOC]` (https://duckdb.org/docs/2.0/sql/functions/timestamp.html).
- O `STL` do statsmodels exige `period` (ndarray sem *freq* levanta `ValueError`). A doc não trata NaN na entrada: o próprio
  exemplo preenche com `.ffill()` `[DOC]`/`[FATO]` (https://www.statsmodels.org/stable/generated/statsmodels.tsa.seasonal.STL.html;
  `statsmodels/tsa/stl/_stl.pyx`).
- `[INFERÊNCIA]` Preencher zero não é universal. Para fonte cuja ingestão falhou, zero é falso: o preenchimento precisa
  consultar o sensor de cobertura (T4 P6). Sem isso, vira o "silêncio lido como saúde" de T2 §1.1 item 2.

**A3. "Raro" e "novo" não têm sentido sem denominador e sem período de aprendizado. Todas as plataformas expõem um dos dois, não os dois.**
- RITA: `prevalence = prevalence_total / :network_size` (`uconns.sql:156`) `[FATO]`.
- Elastic ML `rare` e `freq_rare`: análise de população com `over_field_name`. A doc pede "at least 20 buckets" de
  aprendizado e avisa que um valor único é "rare" mesmo aparecendo em todo *bucket* `[DOC]`
  (https://www.elastic.co/docs/reference/machine-learning/ml-rare-functions).
- Prevalência do Chronicle:
  - campos `day_max`, `rolling_max` (o maior `day_max` dos últimos 10 dias) e `day_count`, que "é sempre 10";
  - é do próprio tenant, calculada sobre dado recém-ingerido, **sem recálculo retroativo**;
  - leva cerca de 36 h para ficar pronta.

  `[DOC]` (https://docs.cloud.google.com/chronicle/docs/event-processing/entity-graph)
- Datadog New Value: aprende por N dias (o exemplo usa 7) e esquece em 1 a 30 dias. A doc não diz quantos valores retém.
  Log-based metrics consideram só logs com timestamp dos últimos 20 min, então não há *backfill* `[DOC]`
  (https://docs.datadoghq.com/security/cloud_siem/detect_and_monitor/custom_detection_rules/create_rule/real_time_rule/,
  https://docs.datadoghq.com/logs/log_configuration/logs_to_metrics/).
- `[INFERÊNCIA]` O agregado entregue ao LLM precisa carregar `{numerador, denominador, população consultada, início do
  aprendizado, fim do aprendizado}`. "Novo" num log exportado de 3 dias quer dizer "novo nos 3 dias", e no primeiro dia
  tudo é novo (*cold start*).

**A4. O determinismo quebra em lugares pequenos e documentados.**
- DuckDB:
  - `mode` "affected by ordering";
  - `REPEATABLE(seed)` em amostragem só reproduz com `SET threads=1`.

  `[DOC]` (https://duckdb.org/docs/2.0/sql/functions/aggregates.html, https://duckdb.org/docs/2.0/sql/query_syntax/samples.html)
- YARA-L: `window.median/mode` escolhem um valor qualquer quando há empate (R5-18). Arrays no `outcome` são truncados em 25
  elementos **aleatórios** em regras e em 1.000 na busca `[DOC]` (https://docs.cloud.google.com/chronicle/docs/yara-l/outcome-syntax).
- `IsolationForest`: precisa de `random_state` fixo `[DOC]`.
- PyOD `ECOD.decision_function(X)` concatena o treino com X e recalcula as ECDFs. O escore de um ponto depende do conjunto de
  treino `[FATO]` (https://raw.githubusercontent.com/yzhao062/pyod/master/pyod/models/ecod.py).
- Drain3 é online: o template depende da ordem de chegada (`drain3/drain.py`, `template_miner.py:134-162`) `[FATO]`.
- `[INFERÊNCIA]` O registro de execução de cada analítica deve gravar versão, parâmetros, semente, ordem de entrada e
  `threads`, e cada núcleo precisa de teste com controle positivo, como T2 já pedia.

**A5. Entidade "hub" precisa ser tratada explicitamente, senão domina contagem, grafo e correlação.**
- huntagent: um achado que cita mais de 3 usuários, 10 hosts ou 5 IPs não liga por essas listas, porque "is describing a
  campaign, not one victim" `[FATO]` (`src/huntagent/correlate.py:13-15,48-62`).
- RITA: −15% no escore quando a prevalência passa de 50% (R5-17) `[FATO]`.
- Elastic beaconing: exclui uma *allowlist* de processos e destinos RFC1918 e Microsoft antes do escore `[FATO]` (transform acima).
- BAYWATCH: pipeline de 8 filtros que remove beaconing legítimo antes da investigação, avaliado sobre mais de 30 bilhões de
  eventos de proxy de 130 mil usuários `[EXTERNO]`
  (Hu et al., DSN 2016, https://pure.psu.edu/en/publications/baywatch-robust-beaconing-detection-to-identify-infected-hosts-in/).

**A6. Algoritmo opaco no destino pede um equivalente transparente no harness.**
- Algoritmos não publicados:
  - Datadog: *Anomaly* e *Content Anomaly* do Cloud SIEM (o *Content Anomaly* publica só 70% de similaridade e "minimum
    similar items" = 1), Watchdog e o *matching* de identidade dos Entity Packs `[DOC]`
    (https://docs.datadoghq.com/watchdog/insights/,
    https://docs.datadoghq.com/security/cloud_siem/triage_and_investigate/entities_and_risk_scoring/);
  - Chronicle: as regras curadas de UEBA, que falam só em "historical usage" `[DOC]`
    (https://docs.cloud.google.com/chronicle/docs/detection/risk-analytics-ueba-category).
- Fórmulas publicadas (podem ser reproduzidas):
  - risco de entidade do Chronicle: o maior *finding* + os demais × peso (padrão 0,2), multiplicador temporal, watchlist e
    normalização min-max de 1 a 1000 `[DOC]` (https://docs.cloud.google.com/chronicle/docs/detection/risk-analytics-overview);
  - risco do Datadog: Critical 100, High 50, Medium 5 por sinal, com janela de 14 dias `[DOC]` (página de entities acima).
- Referência aberta de anomalia sazonal: `series_decompose_anomalies` do KQL documenta o algoritmo inteiro:
  1. decompõe em sazonalidade (autodetectada, limiar 0,6) e tendência (`avg`, `linefit` ou `none`);
  2. aplica a cerca de Tukey nos resíduos, com faixa de percentis 10–90 (`ctukey`) e k = 1,5;
  3. devolve `ad_flag` (±1, 0), `ad_score` e `baseline`.

  `[DOC]` (https://learn.microsoft.com/en-us/kusto/query/series-decompose-anomalies-function)
- `[INFERÊNCIA]` Para evidência de hunt, o sinal opaco do SIEM é **lead**. Um núcleo transparente, como STL + cerca robusta
  sobre o mesmo agregado, é o que vira afirmação citável.

### B. Técnica por técnica

Cada item traz: implementação de referência → entrada/saída mínimas → volume → armadilhas → YARA-L → Datadog → forma de componente.

#### B1. Stacking e frequência
- **Referência:** `GROUP BY chave ORDER BY count ASC` no DuckDB, com `approx_count_distinct` (HyperLogLog) e `approx_top_k`
  (Filtered Space-Saving) para cardinalidade alta `[DOC]` (https://duckdb.org/docs/2.0/sql/functions/aggregates.html).
- **Entrada e saída:** em `(tabela, chave[], filtro, janela)`; sai `chave, count, n_entidades_distintas, first_seen, last_seen, ev_ref_exemplo`
  mais `total_linhas` e `total_chaves` (o denominador).
- **Volume:** agregação de hash em streaming, barata. `count(DISTINCT)` exato custa memória, e `approx_*` troca exatidão por
  memória, o que precisa ser declarado no resultado `[INFERÊNCIA]`.
- **Armadilhas:**
  - normalização da chave: caixa, caminho com usuário ou GUID, versão no nome do binário; sem ela, o long tail vira ruído `[INFERÊNCIA]`;
  - a chave precisa contar **entidades distintas**, não eventos: um host barulhento infla `count` (ver B2).
- **YARA-L:** a busca estatística tem `match` (agrupamento), `outcome` (`count`, `count_distinct`, `earliest`, `latest`, `stddev`…)
  e `order` com **`asc` como padrão**. Limites: 100 mil linhas e até 90 dias por consulta `[DOC]`
  (https://docs.cloud.google.com/chronicle/docs/investigation/statistics-aggregations-in-udm-search).
- **Datadog:** Top List ou Table com ordenação "bottom" pela primeira medida, só sobre logs indexados. O DDSQL
  (`dd.logs(...)`) tem `GROUP BY`, `COUNT(DISTINCT)`, `APPROX_PERCENTILE` e janelas `[DOC]`
  (https://docs.datadoghq.com/logs/explorer/visualize/, https://docs.datadoghq.com/ddsql_reference/).
- **Componente:** função SQL parametrizada (macro DuckDB ou template com lista fechada de chaves) exposta como tool MCP
  `stack(field[], by_entity, window, k)` que devolve agregado. No SIEM, uma consulta nativa gerada do mesmo template `[INFERÊNCIA]`.

#### B2. Raridade, long tail e prevalência
- **Referência:**
  - RITA: prevalência populacional com faixas ≤2% e ≥50% (R5-17);
  - Elastic ML `rare` (conta valores raros **distintos**) e `freq_rare` (conta **interações** com valores raros, por população) `[DOC]`
    (https://www.elastic.co/docs/reference/machine-learning/ml-rare-functions).
- **Entrada e saída:** em `(valor, entidade, população)`; sai `valor, n_entidades_com_valor, populacao, prevalencia, peer_group?`.
- **Volume:** é um stacking por `count(DISTINCT entidade)` e escala igual. Raridade por grupo de pares exige uma junção com a tabela de pares.
- **Armadilhas:**
  - população errada (contar só os hosts que apareceram na janela, e não o inventário) superestima a prevalência de tudo;
  - valor raro legítimo (o software do único servidor de X) é a FP dominante; a resposta é o grupo de pares, não um limiar menor `[INFERÊNCIA]`.
- **YARA-L:** `count_distinct` por `match`, e `$e.graph.entity.<tipo>.prevalence.rolling_max` (domínio, hash, IP; 10 dias;
  cerca de 36 h para calcular). Regras e buscas aceitam no máximo 2 e 1 *joins* com o entity graph `[DOC]` (entity-graph acima).
  Exemplo: `rules/community/threat_intel/domain_prevalence.yaral` usa `rolling_max <= 3` `[FATO]` (clone `chronicle_detection-rules`).
- **Datadog:** não tem prevalência nativa. DDSQL `COUNT(DISTINCT host)` por valor, ou Reference Table de inventário para o
  denominador (limites: 200 MB por arquivo, 100 tabelas por org) `[DOC]` (https://docs.datadoghq.com/reference_tables/).
- **Componente:** a mesma tool de B1 com `by_entity` obrigatório e `population_source` declarada (inventário, CMDB ou
  "entidades vistas") no resultado `[INFERÊNCIA]`.

#### B3. First-seen e new value (por entidade e por par)
- **Referência:**
  - SQL: `min(ts) OVER (PARTITION BY entidade, valor)` comparado com o fim do período de aprendizado;
  - Chronicle `metrics.*` com `metric:first_seen`;
  - Datadog New Value.
- **Entrada e saída:** em `(entidade, valor, aprendizado=[t0,t1], detecção=[t1,t2])`; sai `entidade, valor, first_seen,
  dias_de_aprendizado_efetivos, n_valores_no_baseline`.
- **Volume:** um `GROUP BY (entidade, valor)` com `min/max`, linear. Manter histórico entre sessões pede uma tabela persistente
  por caso, nos moldes do `historical_first_seen` do RITA (`uconns.sql`, CTE `historical`) `[FATO]`.
- **Armadilhas:**
  - *cold start* e período de aprendizado curto (A3);
  - rotação legítima: DHCP, IP de VPN, user-agent atualizado;
  - por par: a combinação user×host explode a cardinalidade, e o baseline tem de ser do par, não do usuário `[INFERÊNCIA]`.
- **YARA-L:**
  - entity graph: `first_seen_time` e `last_seen_time` para domínio, hash e IP; só `first_seen_time` para asset e user; "in your environment";
  - `metrics.<função>(period:1h|1d, window:today|30d, metric:first_seen, agg:..., <dimensão UDM>:$x)`, só no `outcome`;
    **janela máxima de 30 d**; a métrica diária fica pronta em até 6 h; sem dado, devolve 0 (teste com `num_metric_periods`).
  - A doc traz um exemplo de "primeiro login" que combina `first_seen` horário e diário.
  - Atenção: `file.first_seen_time` vem do VirusTotal (global), não do tenant.

  `[DOC]` (https://docs.cloud.google.com/chronicle/docs/detection/metrics-functions,
  https://docs.cloud.google.com/chronicle/docs/event-processing/data-enrichment)
- **Datadog:** New Value aceita mais de um atributo (o exemplo é device novo e país novo para o usuário). A doc não diz se a
  combinação vira tupla. *Forget* de 1 a 30 d `[DOC]` (real_time_rule acima).
- **Componente:** função SQL `first_seen(entity, value, learn_window, detect_window)` sobre o store do caso, e uma tabela
  `baseline_<caso>` versionada. No SIEM, uma regra ou consulta com o período de aprendizado gravado no registro de execução `[INFERÊNCIA]`.

#### B4. Baseline e desvio (por entidade e por par)
- **Referência:** z-score robusto `0,6745·(x−mediana)/MAD`. A forma do huntagent cai para o desvio padrão quando MAD = 0, devolve
  **0,0** (e não "indisponível") com menos de 3 pontos ou sem dispersão, e o hunt de rede exige também `diário ≥ 2× mediana`
  (`stats.py:34-47`; `hunts/network.py:306`) `[FATO]`. `[INFERÊNCIA]` O 0,0 silencioso é o mesmo modo de falha de "vazio = benigno":
  o núcleo deveria devolver um estado `insuficiente`.
- **DuckDB e SciPy, a armadilha da escala:**
  - DuckDB: `mad(x) = median(abs(x − median(x)))`, **sem** o fator 1,4826; `entropy(x)` é "log-2", em bits `[DOC]`, conferido nesta
    sessão (https://duckdb.org/docs/2.0/sql/functions/aggregates.html). Isso fecha a pendência T2 §3.2.3(c).
  - SciPy: `median_abs_deviation(..., scale=1.0)` por padrão; `scale='normal'` divide por 0,67449 `[DOC]`
    (https://docs.scipy.org/doc/scipy/reference/generated/scipy.stats.median_abs_deviation.html).
  - `[INFERÊNCIA]` As duas bibliotecas concordam no padrão sem escala. Misturar fórmula com e sem 1,4826 muda o limiar em cerca de 48%.
- **Entrada e saída:** em `(entidade[, par], métrica, bucket, baseline=[t0,t1], alvo=[t1,t2])`; sai `entidade, valor_alvo, mediana,
  mad, z_robusto, n_buckets_baseline, n_buckets_zero`.
- **Volume:** a janela `RANGE BETWEEN INTERVAL ... PRECEDING` do DuckDB é bloqueante e "one of the most memory-intensive
  operators" `[DOC]` (https://duckdb.org/docs/2.0/sql/functions/window_functions.html). `[INFERÊNCIA]` Agregue para o *bucket* antes da janela.
- **Armadilhas:**
  - MAD → 0 em série estável;
  - *buckets* sem zero (A2);
  - sazonalidade semanal: exige pelo menos 3 semanas de baseline, mesmo requisito do `anomalies()` robust/agile do Datadog `[DOC]`
    (https://docs.datadoghq.com/dashboards/functions/algorithms/);
  - fuso do ativo (T2).
- **YARA-L:**
  - regra: `window.avg/stddev/median` em `match` (máximo 48 h); `metrics.*` com `agg:avg|stddev` sobre 30 d;
  - busca: *multi-stage* com até 4 *stages*, 30 dias e 10 mil resultados, **só em busca e dashboards, não em regra**; a doc traz
    um exemplo de **z-score por par de IPs** (soma diária → média e desvio por par → comparação com hoje → `order: $zscore desc`).

  `[DOC]` (https://docs.cloud.google.com/chronicle/docs/investigation/multi-stage-yaral)
- **Datadog:** `anomalies(q, 'basic|agile|robust', bounds)` e `outliers(q, 'dbscan|scaledMAD|mad|...', tol, pct)` sobre
  métrica. Baseline longo exige log-based metric, que retém 15 meses mas começa no dia da criação. Agrupar por usuário é
  desaconselhado pela cardinalidade `[DOC]` (algorithms, logs_to_metrics acima).
- **Componente:** núcleo Python puro (`robust_z(series)`) com teste e versão, mais uma função SQL de agregação por *bucket* que o
  alimenta. Exposto como tool `baseline_deviation(...)` que devolve top-N `[INFERÊNCIA]`.

#### B5. Detecção de anomalia (MAD, Isolation Forest, STL, change-point)
- **MAD univariado:** B4.
- **Isolation Forest:**
  - API: `IsolationForest(n_estimators=100, max_samples='auto' = min(256, n), contamination='auto', random_state=None)`;
  - `score_samples`: quanto menor, mais anômalo; `decision_function = score_samples − offset_` (−0,5 com `auto`);
  - o `n_jobs` não paraleliza o escore.

  `[DOC]` (https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html).
  `[INFERÊNCIA]` A subamostra de 256 por árvore deixa o custo quase independente de n, mas o escore não explica a feature
  responsável. Ele sai como lead, com as features gravadas (T2).
- **ECOD e HBOS (PyOD):**
  - ECOD é "parameter-free", e `contamination` só define o limiar;
  - HBOS tem `n_bins` (`"auto"` = Birgé–Rozenblac por feature) e é barato e explicável por feature.

  Ver A4 para a dependência do treino `[FATO]` (pyod `ecod.py`, `hbos.py`).
- **STL e MSTL:**
  - `STL(endog, period, seasonal=7, robust=False)`; com `robust=True` são 15 iterações externas;
  - `MSTL(endog, periods=(24, 168))` para sazonalidade diária e semanal; descarta com só um `UserWarning` período ≥ nobs/2.

  `[FATO]`/`[DOC]` (`statsmodels/tsa/stl/_stl.pyx`, `mstl.py:238-245`, https://www.statsmodels.org/stable/generated/statsmodels.tsa.seasonal.MSTL.html).
  O resíduo vai para uma cerca robusta, como o `ctukey` do KQL (A6).
- **Change-point:**
  - API: `ruptures.Pelt(model="l2", min_size=2, jump=5).fit(sinal).predict(pen=...)` devolve os índices de quebra, e o último é sempre n;
  - armadilha: `jump=5` só testa múltiplos de 5;
  - custo: `Binseg` é O(Cn log n) e aproximado.

  `[FATO]`/`[DOC]` (https://raw.githubusercontent.com/deepcharles/ruptures/master/src/ruptures/detection/pelt.py,
  https://centre-borelli.github.io/ruptures-docs/user-guide/detection/pelt/).
  CUSUM dá para escrever em SQL com `sum(x − alvo) OVER (ORDER BY t)` `[INFERÊNCIA]`.
- **Diferença entre conjuntos:** o `diffpatterns` do KQL compara dois recortes (ex.: antes × depois da data de
  comprometimento) e devolve combinações de atributos com `PercentDiffAB` (limiar padrão 0,05) `[DOC]`
  (https://learn.microsoft.com/en-us/kusto/query/diffpatterns-plugin). Não há equivalente nativo em YARA-L nem Datadog, e o
  Watchdog Insights "error outliers" é o mais próximo, com algoritmo não documentado `[DOC]`. `[INFERÊNCIA]` Um núcleo
  "facetas sobre-representadas em A vs B" é simples em SQL, com contagem por faceta e diferença de proporção, e serve bem
  para "o que mudou depois de T".
- **Entrada e saída:** matriz `entidade × features` ou série regular; sai `entidade|t, escore, limiar, features_top,
  parâmetros, semente`.
- **Armadilhas:** contaminação do baseline pelo próprio ataque; `contamination` fixa que força uma cota de anomalias; série
  sem zero (A2); `pen` do PELT escolhido depois de ver o dado (*p-hacking*, T2 §3.2.2) `[INFERÊNCIA]`.
- **YARA-L:** não tem modelo de anomalia; só `window.stddev` e `metrics.* agg:stddev`, e a UEBA curada é opaca `[DOC]`.
- **Datadog:** Cloud SIEM *Anomaly* (só pico para cima, opaco); monitores `anomalies()` e `outliers()`; Watchdog for logs
  (padrões novos ou em alta, histórico mínimo de 24 h, ideal de 6 semanas) `[DOC]` (https://docs.datadoghq.com/watchdog/alerts/?tab=logmanagement).
- **Componente:** script de skill em Python (dependência pesada: statsmodels, ruptures, sklearn) chamado por uma CLI com
  entrada Parquet e saída JSON, nunca pelo LLM sobre linhas `[INFERÊNCIA]`.

#### B6. Beaconing e periodicidade
- **Quatro implementações abertas:**

  | Implementação | Unidade | Método | Corte mínimo | Saída |
  |---|---|---|---|---|
  | RITA v5 (GPL-3.0) | par src→dst (IP, FQDN ou SNI) em 24 h | Bowley + MAD dos intervalos e dos bytes; histograma de 24 h (CV ou bimodal); duração (cobertura ou maior sequência de horas, ideal 12) | ≥4 timestamps únicos e ≥3 intervalos não nulos; <86.400 conexões | escore 0–1 + subescores + modificadores |
  | Elastic beaconing (Elastic-2.0, Platinum) | host+processo, 6 h | 360 buckets de 60 s; CV dos bytes ≤0,05 (entre p10 e p80); desvio da contagem ≤0,1×média; autocorrelação ≥0,7 | ≥7 buckets não vazios | `is_beaconing`, `beaconing_score` 0–3, período |
  | Flare (sem *push* desde 2022) | tripla src/dst/porta | histograma dos deltas inteiros; janela de ±2 s na moda | `min_occur=10`, `min_percent=5`, delta ≥2 s | percentual na moda |
  | huntagent | par | CV dos intervalos | — | CV |

  Fontes `[FATO]`:
  - RITA: `analysis/beacons.go:139-190,299-337,341-417`;
  - Elastic: o `transform.yml` acima;
  - Flare: https://raw.githubusercontent.com/austin-taylor/flare/master/flare/analytics/command_control.py;
  - huntagent: `stats.py:21-31`.
- **Espectral, com amostragem irregular:** `astropy.timeseries.LombScargle(t, y)`:
  - fixe `minimum_frequency` e `maximum_frequency`, porque o *grid* automático pode perder o pico;
  - `false_alarm_probability(method='baluev')` é um limite superior, e `bootstrap` custa cerca de 10/P periodogramas;
  - a FAP "não é a probabilidade de ruído".

  `[DOC]` (https://docs.astropy.org/en/stable/timeseries/lombscargle.html).
  O `scipy.signal.periodogram` pressupõe amostragem regular `[DOC]`.
- **Volume:** o custo é dominado pela agregação por par (A1). O núcleo roda só sobre pares que passam o corte mínimo e o
  filtro de popularidade. A RITA corta o vetor em 86.400 itens, e o Elastic usa vetor fixo de 360 `[FATO]`.
- **Armadilhas:**
  - beacon legítimo (atualizador, telemetria, NTP, EDR): filtrar por prevalência antes (A5);
  - *jitter* alto derruba o CV, e o histograma de 24 h da RITA compensa (R5-17);
  - proxy e NAT colapsam pares;
  - beacon lento (< 4 conexões em 24 h) fica invisível por construção;
  - logs de proxy ou DNS, e não de fluxo, mudam a unidade (FQDN em vez de IP).
- **YARA-L:** não há função de periodicidade nem categoria curada de beaconing. No clone só há assinaturas obsoletas
  (`rules/_deprecated/soc_prime_rules/threat_hunting/dns/cobalt_strike_dns_beaconing.yaral`) `[FATO]`/`[DOC]`. `[INFERÊNCIA]`
  O máximo nativo é contar por par em `match ... over 24h` com `window.stddev` de algo pré-calculado. Intervalo entre eventos
  consecutivos não é expressável em regra, porque não há `LAG`.
- **Datadog:** sem detecção nativa de periodicidade. O DDSQL tem `LAG` e `DATE_BIN`, então a variância dos intervalos é
  calculável num Notebook ou numa *scheduled rule* SQL, que só aceita Threshold e roda com frequência ≥ 1 dia `[DOC]`
  (https://docs.datadoghq.com/security/cloud_siem/detect_and_monitor/custom_detection_rules/create_rule/scheduled_rule/).
- **Componente:**
  - agregação SQL por par (local ou exportada do SIEM), com o resultado materializado em Parquet no caso;
  - núcleo de escore reimplementado em Python (o método da RITA é livre; o código é GPL);
  - tool `beacon_candidates(source, unit, window, min_conn)` que devolve top-N com subescores e prevalência.

  Para Zeek completo, rodar a RITA como ferramenta externa é alternativa, com custo de ClickHouse `[INFERÊNCIA]`.

#### B7. Séries temporais (bucketing, sazonalidade, horário)
- **Referência:**
  - `time_bucket(width, ts[, origin])`: a origem padrão é 2000-01-03, uma segunda-feira, para larguras menores que um mês, o
    que alinha a semana `[DOC]`;
  - `date_part('hour', ts AT TIME ZONE 'America/Sao_Paulo')` para hora local `[INFERÊNCIA]`.
- **Entrada e saída:** em `(métrica, entidade, largura, fuso)`; sai uma série regular preenchida (A2) com `n_buckets`,
  `n_zero` e `cobertura_por_bucket`.
- **Armadilhas:**
  - fuso;
  - mudança de horário de verão nos dados históricos;
  - *bucket* parcial no início e no fim da janela;
  - truncamento do export, que vira cauda zerada falsa (T4 §3.2).
- **YARA-L:** `timestamp.get_hour/get_day_of_week`; a busca estatística tem `over every day` como granularidade. Na janela
  de `match`, a página de *match* dá 1 min a 48 h e a de *windowing* dá até 72 h para *tumbling*: uma contradição a conferir `[DOC]`
  (https://docs.cloud.google.com/chronicle/docs/yara-l/match-syntax, https://docs.cloud.google.com/chronicle/docs/yara-l/windowing-logic).
- **Datadog:** `DATE_BIN` e `DATE_TRUNC` no DDSQL; `timeshift` e `calendar_shift` para comparar com período anterior (os
  antigos `week_before` e afins estão depreciados); Flex Logs para retenção de 30 a 450 dias, que **não aceita monitores** `[DOC]`
  (https://docs.datadoghq.com/dashboards/functions/timeshift/, https://docs.datadoghq.com/logs/log_configuration/flex_logs/).
- **Componente:** uma função SQL `series(metric, by, width, tz, fill)` que é a base de B4, B5 e B6. É o primeiro núcleo a
  existir, porque os outros dependem dele `[INFERÊNCIA]`.

#### B8. Sequência de eventos e janelas
- **Referência:**
  - SQL: `LAG/LEAD ... OVER (PARTITION BY entidade ORDER BY ts)` mais `QUALIFY`; `ASOF JOIN` para "o evento B mais recente
    antes de A" (exatamente uma desigualdade; `ASOF LEFT JOIN` mantém os sem par; com `USING` e `SELECT *` o timestamp vem
    da esquerda) `[DOC]` (https://duckdb.org/docs/2.0/sql/query_syntax/from.html);
  - `MATCH_RECOGNIZE`: **não está** no DuckDB v2.0.1. Entrou em `main` (PR #25255, 2026-09-16) e a DuckDB anuncia a 2.1
    para o 1º semestre de 2027 `[FATO]`/`[DOC]` (https://duckdb.org/library/democratize-match-recognize/).
- **Motores de estado:**
  - rsigma: `WindowState::Temporal { rule_hits: HashMap<rule, VecDeque<i64>> }` por correlação × chave de grupo; janelas
    *sliding* (padrão), *tumbling* e *session*;
  - `temporal_ordered` do rsigma: guloso, aceita empate;
  - evento sem campo de `group-by` é **ignorado**;
  - `--max-state-entries` 100.000 por padrão, descartando os mais antigos.

  `[FATO]`/`[DOC]` (https://raw.githubusercontent.com/timescale/rsigma/main/crates/rsigma-eval/src/correlation/window.rs,
  `docs/content/guide/correlations.md`).
  - pySigma `SlidingWindowState`: deque por chave. `[INFERÊNCIA]` Ela pressupõe chegada em ordem
    (`sigma/matching/state.py`) `[FATO]`.
- **Entrada e saída:** em `(passos[] com filtro e chave, janela total, ordenado?)`; sai `chave, ts_passo_i, ev_ref_passo_i,
  delta_entre_passos`.
- **Volume:** o estado cresce com o número de chaves ativas × janela. Os tetos de estado dos motores (100k no rsigma) são
  perda silenciosa se não forem reportados `[INFERÊNCIA]`.
- **Armadilhas:** relógio fora de sincronia entre fontes; empate de timestamp; chave ausente num passo; janela estática (o
  Sigma avisa sobre FN, R5-20).
- **YARA-L:**
  - multi-evento com `match $k over <dur>` e ordem por `$e1.metadata.event_timestamp.seconds < $e2...` em `events`;
  - janela *sliding* `over <d> after $pivô`, só em regra;
  - ausência com `!$e` ou `#e = 0`, que exige ao menos um evento delimitado e adiciona **1 h de latência**;
  - regras compostas leem detecções de outras regras (match ≤ 48 h).

  `[DOC]` (https://docs.cloud.google.com/chronicle/docs/yara-l/condition-syntax,
  https://docs.cloud.google.com/chronicle/docs/yara-l/composite-detection-rules)
- **Datadog:**
  - *Sequence*: passos com *group by* próprio e total ≤ 24 h; não existe em *scheduled rule*;
  - *Signal Correlation*: regra sobre sinais, até 3 atributos;
  - *Historical Jobs*: rodam regra sobre o passado, com API.

  `[DOC]` (https://docs.datadoghq.com/security/cloud_siem/detect_and_monitor/historical_jobs/,
  https://docs.datadoghq.com/security/cloud_siem/signal_correlation_rules)
- **Componente:** o LLM descreve a sequência num formato declarativo (Sigma correlation ou um esquema próprio de passos), e
  o código avalia: rsigma ou SQL local, regra nativa no SIEM. O `ev_ref` de cada passo volta como evidência `[INFERÊNCIA]`.

#### B9. Grafo e relações (processo, logon, rede)
- **Referência:**
  - Hopper (USENIX Sec 2021): grafo de logins entre hosts internos e inferência que liga cada login ao caminho e ao usuário
    causador. Mediu 94,5% de detecção em mais de 300 cenários, com menos de 9 alertas/dia, sobre 780 milhões de logins em
    15 meses `[EXTERNO]` (https://www.usenix.org/conference/usenixsecurity21/presentation/ho);
  - networkx: `connected_components` não funciona em `DiGraph` (use `weakly_connected_components`); `ancestors` e
    `descendants` devolvem conjunto sem a origem; `betweenness_centrality(k=...)` amostra e é O(nm) exato (Brandes);
    `utils.UnionFind` `[FATO]`/`[DOC]`
    (https://raw.githubusercontent.com/networkx/networkx/main/networkx/algorithms/components/connected.py);
  - igraph `betweenness(cutoff=...)` como estimativa limitada `[DOC]`.
- **Dentro do DuckDB:**
  - CTE recursiva com `USING KEY` (*last-write-wins* por chave, `recurring.T` para *connected components*); com `UNION ALL`,
    ciclo não termina `[DOC]` (https://duckdb.org/docs/2.0/sql/query_syntax/with.html);
  - DuckPGQ (extensão *community*, SQL/PGQ, `pagerank`, `weakly_connected_component`), que se declara projeto de pesquisa;
    a compatibilidade com a 2.0 não foi verificada `[DOC]` (https://duckdb.org/community_extensions/extensions/duckpgq.html).
- **Árvore de processos:** a chave é a identidade da instância (ProcessGuid, `product_specific_process_id`), não o PID (T2,
  ATH). `[INFERÊNCIA]` Uma CTE recursiva limitada em profundidade (ex.: 10) sobre `(guid, parent_guid)` resolve ancestralidade
  sem sair do SQL.
- **Entrada e saída:** lista de arestas `(src, dst, tipo, ts, ev_ref)`; sai `subgrafo ≤ N nós` em torno da semente, com
  métricas por nó (grau, raridade da aresta, componente) e caminhos.
- **Volume:** fechamento transitivo sem limite explode com nós hub (A5). Betweenness exato é inviável acima de dezenas de
  milhares de nós. `[INFERÊNCIA]` Trabalhe sempre com o ego-grafo de k saltos a partir da semente.
- **Armadilhas:** reuso de PID; pai anterior à janela de captura; contas de serviço como hubs; NAT e proxy fundindo nós.
- **YARA-L:** não tem travessia de grafo.
  - O entity graph serve para contexto (*joins* de 1 ou 2 entidades).
  - O *process aliasing* recupera o pai via `product_specific_process_id` do EDR na ingestão.
  - Não achei uma vista documentada de árvore de processos.

  `[DOC]` (https://docs.cloud.google.com/chronicle/docs/event-processing/overview-of-aliasing-and-enrichment)
- **Datadog:** o *Investigator* é uma vista de grafo de atividade de nuvem (AWS, GCP, Azure, Audit Trail) sem nós e arestas
  definidos na doc. Não achei grafo de processos sobre logs `[DOC]`
  (https://docs.datadoghq.com/security/cloud_siem/triage_and_investigate/investigator/).
- **Componente:** tool `ego_graph(seed, hops, edge_types, max_nodes)` sobre arestas extraídas para o store do caso, em
  networkx ou SQL recursivo. O LLM propõe a aresta candidata, e o código a confirma por colisão de identificador (T2 P10) `[INFERÊNCIA]`.

#### B10. Correlação entre fontes e resolução de entidades
- **Determinística**, com prioridade de identificador e janela:
  - Chronicle faz *aliasing* na ingestão e grava o enriquecimento no evento;
  - prioridade do usuário: SID > e-mail > userid > employee_id; do asset: hostname > asset_id > MAC > IP;
  - DHCP liga IP, MAC e hostname;
  - a doc não cobre validade temporal do alias nem conflito.

  `[DOC]` (https://docs.cloud.google.com/chronicle/docs/event-processing/aliasing-overview,
  https://docs.cloud.google.com/chronicle/docs/event-processing/data-enrichment).
  - Datadog Entity Packs (Okta, Google Workspace, Entra ID) agrupam contas, sem algoritmo publicado, e o que não resolve
    fica como linha separada `[DOC]` (entities_and_risk_scoring acima).
  - Localmente: tabela de aliases mais `UnionFind`, ou `ASOF JOIN` por IP com a tabela de *lease* DHCP (a desigualdade é o
    início do *lease*) `[INFERÊNCIA]`.
- **Probabilística:**
  - Splink v5 (Fellegi–Sunter, não supervisionado), com *backend* DuckDB; a doc fala em cerca de 1 M de registros em ~1 min num laptop;
  - fluxo: `SettingsCreator(comparisons, blocking_rules)` → EM → `predict(threshold_match_weight)` →
    `cluster_pairwise_predictions_at_threshold`.

  `[FATO]`/`[DOC]` (https://github.com/moj-analytical-services/splink).
  `[INFERÊNCIA]` Para identidade corporativa, a determinística resolve a maior parte. A probabilística é para nomes e e-mails
  sujos (fraude, OSINT), e o resultado é *Provável*, não *Confirmado*.
- **Entrada e saída:** em `(registros de identidade de N fontes, regras de prioridade, janela)`; sai `entity_id, aliases[],
  fonte_de_cada_alias, válido_de/até, regra_que_ligou`. Toda junção posterior devolve `linhas_antes, linhas_depois,
  sem_par` (T2 já pedia a cardinalidade do *join*).
- **Volume:** Splink exige *blocking*, sem o qual o número de pares é n² `[DOC]`.
- **Armadilhas:**
  - alias sem tempo (o IP de ontem era outro host);
  - contas compartilhadas e de serviço;
  - o falso "não observado" por *join* perdido (T2 Q5);
  - Reference Table do Datadog acima de 1 milhão de linhas não filtra regra `[DOC]`
    (https://docs.datadoghq.com/security/cloud_siem/detect_and_monitor/custom_detection_rules/).
- **Componente:** tabela de entidades do caso (`entities.parquet`) mais a função `resolve(id, ts)`. Ela é dado do caso,
  versionado, com a regra de ligação por alias citável no `evidence-log` `[INFERÊNCIA]`.

#### B11. Texto livre: templates (complemento de B1 e B2)
- **Drain3:**
  - configuração: `drain_sim_th=0.4`, `depth=4`, `max_children=100`, `parametrize_numeric_tokens=True`; máscaras por regex antes do Drain;
  - `add_log_message` devolve `change_type`, `cluster_id`, `cluster_size` e `template_mined`;
  - `match(..., full_search_strategy="never")` é O(log n) e pode dar falso negativo;
  - só compara mensagens com o mesmo número de tokens (`JaccardDrain` é a alternativa).

  `[FATO]` (`drain3/template_miner_config.py:16-30`, `drain.py:391-426`).
- **Datadog:** *Patterns* agrupa por similaridade de `message` sobre **10.000 amostras**, sem dizer quais `[DOC]`
  (https://docs.datadoghq.com/logs/explorer/analytics/patterns/).
- **YARA-L:** sem equivalente.
- **Componente:** CLI de skill que gera `templates.parquet` (`template_id, template, count, first_seen, last_seen,
  ev_ref_exemplo`), sobre o qual B1 e B2 rodam.

### C. Síntese: técnica × implementação × nativo × forma de componente

| Técnica | Implementação de referência (local) | YARA-L 2.0 (SecOps) | Datadog | Forma de componente | Executor |
|---|---|---|---|---|---|
| Stacking | DuckDB `GROUP BY … ORDER BY count`, `approx_count_distinct`, `approx_top_k` | busca estatística (`order asc` padrão, 100 mil linhas, 90 d) | Top List/Table "bottom"; DDSQL `GROUP BY` | função SQL + tool MCP de agregado | D |
| Raridade e prevalência | `count(DISTINCT entidade)` ÷ inventário; RITA ≤2%/≥50% | `count_distinct`; `prevalence.rolling_max` (10 d, ~36 h, sem *backfill*) | DDSQL + Reference Table (sem nativo) | mesma tool com `population_source` | D |
| First seen e new value | `min(ts) OVER (PARTITION BY e, v)` + tabela de baseline persistente | entity graph `first_seen_time`; `metrics.* metric:first_seen` (≤30 d) | New Value (aprendizado N d, *forget* 1–30 d) | função SQL + baseline versionado por caso | D |
| Baseline e desvio (entidade ou par) | `median`/`mad` (sem 1,4826) + núcleo `robust_z` | `window.avg/stddev` (≤48 h); `metrics.* agg:avg/stddev` (30 d); z-score por par em *multi-stage* (só busca) | `anomalies()`/`outliers()` sobre log-based metric (sem *backfill*) | função SQL de *bucket* + núcleo Python | D |
| Anomalia multivariada | `IsolationForest` (`random_state`), PyOD ECOD/HBOS | — (UEBA curada opaca) | Cloud SIEM *Anomaly* (opaco, só alta) | script de skill (CLI Parquet→JSON) | F |
| Sazonalidade | statsmodels `STL`/`MSTL` + cerca robusta (KQL `ctukey` como referência) | — | `anomalies(... 'agile'/'robust')` (≥3 semanas) | script de skill | F |
| Change-point e diferença | ruptures `Pelt`/`Binseg`; CUSUM em SQL; diferença de proporção A×B | — | Watchdog Insights (opaco) | script de skill; função SQL A×B | F/D |
| Beaconing | agregação por par + núcleo à RITA ou Elastic; `LombScargle` | — (só contagem por par) | DDSQL `LAG` + `DATE_BIN` (manual); *scheduled rule* ≥1 d | agregação SQL + núcleo Python + tool `beacon_candidates` | F |
| Séries temporais | `time_bucket` + `range` + `LEFT JOIN` + `coalesce` | `timestamp.get_*`; `over every day` | `DATE_BIN`; `calendar_shift`; Flex sem monitor | função SQL `series()` (base de B4–B6) | D |
| Sequência e janelas | `LAG/LEAD`, `ASOF JOIN`, `QUALIFY`; rsigma (estado por chave) | multi-evento, `over`/`by`/`after`; `!$e` (+1 h); compostas | *Sequence* (≤24 h); Signal Correlation; Historical Jobs | spec declarativa (Sigma ou própria) + avaliador | D |
| Grafo e relações | networkx (ego-grafo, `weakly_connected_components`); CTE `USING KEY`; DuckPGQ | entity graph (1–2 *joins*); *process aliasing* | *Investigator* (nuvem, não documentado) | tool `ego_graph(seed, hops, max_nodes)` | D |
| Correlação e resolução de entidades | tabela de alias + `UnionFind` + `ASOF JOIN` de *lease*; Splink (probabilístico) | *aliasing* na ingestão (prioridade publicada) | Entity Packs (opaco); Reference Tables | tabela de entidades do caso + `resolve(id, ts)` | D (F se Splink) |
| Templates de texto | Drain3 | — | *Patterns* (10 mil amostras) | CLI de skill → `templates.parquet` | F |

### D. Formas de componente que aparecem

`[INFERÊNCIA]` Daqui em diante é leitura das fontes; o desenho fica para o ticket de decisão.

1. **Função SQL parametrizada** sobre o store do caso (stacking, raridade, *first seen*, série, sequência simples,
   resolução determinística).
   - Barata, auditável: uma query vira uma linha no `evidence-log`, com hash.
   - Cobre todas as linhas D de C.
   - O LLM escolhe a função e os parâmetros numa lista fechada, não escreve SQL livre.
2. **Núcleo de escore em Python puro**, versionado e com teste de controle positivo: `robust_z`, beacon, STL+cerca,
   PELT, IF. Entrada Parquet, saída JSON com `params`, `seed` e `version`.
3. **Tool MCP de agregado** que encapsula 1 e 2 e aplica o contrato de T4 §3.3.1. O resultado é sempre top-N + denominador
   + cobertura + parâmetros + `ev_ref`, com o bruto só por `get_event`.
4. **Consulta nativa gerada** (YARA-L *search*/*multi-stage*, DDSQL, regra Datadog) quando o dado não sai do SIEM, com o mesmo
   contrato de saída. O registro de execução grava a consulta, o período de aprendizado e os limites do destino (100 mil
   linhas, 25 elementos em array, 48 h de janela, 30 d de métrica).
5. **Ferramenta externa inteira** quando o insumo é completo (RITA para Zeek, rsigma para Sigma, Drain3 para texto). O
   harness consome a saída agregada.

## Implicações para os tickets dependentes

Sem decidir por eles. São só os pontos que a evidência acima levanta.

**"Catálogo de técnicas analíticas e de correlação"**
- Cada entrada do catálogo precisa de campos que as fontes mostram serem críticos, e que a tabela de T2 ainda não tem:
  - denominador e população;
  - período de aprendizado mínimo (20 *buckets* no Elastic; 3 semanas para sazonalidade semanal; 24 h de supressão no
    Impossible Travel; ~36 h para a prevalência do Chronicle);
  - unidade de agregação (par, entidade, entidade×valor);
  - corte mínimo de dado (≥4 conexões na RITA, ≥7 *buckets* no Elastic);
  - fontes de FP conhecidas e o filtro de hub correspondente;
  - equivalente nativo **com o limite que o muda**: o z-score por par existe no SecOps só em busca, não em regra; o
    Datadog não tem periodicidade.
- O catálogo pode separar técnicas cujo equivalente nativo é **transparente** (stacking, *first seen*, sequência) das que
  são **opacas** (Datadog *Anomaly*, UEBA curada). Para as opacas, o próprio catálogo precisaria dizer se o sinal nativo é
  lead ou evidência (A6).
- A técnica "diferença entre conjuntos" (KQL `diffpatterns`) e o *change-point* não estavam em T2 §3.2.1 como linha própria
  e são candidatas.
- Há uma ordem de dependência entre técnicas: série regular (B7) → baseline (B4) → anomalia (B5) e beacon (B6). A
  resolução de entidades (B10) vem antes de qualquer correlação entre fontes.

**"Motor de processamento e análise de logs"**
- O motor parece ter duas camadas, que podem ser decididas separadamente:
  - **agregação** no lugar do dado: DuckDB local ou consulta nativa;
  - **núcleos de escore** em Python, independentes do destino.

  RITA e Elastic seguem essa divisão (A1).
- O DuckDB 2.0 cobre a agregação, mas faltam peças:
  - **não tem** `MATCH_RECOGNIZE` até a 2.1, prevista para 2027;
  - o `mad` vem sem escala;
  - as janelas são bloqueantes em memória;
  - a amostragem só reproduz com `threads=1`.

  São restrições de projeto, não impeditivos.
- Dependências Python pesadas (statsmodels, ruptures, scikit-learn, astropy, networkx, Splink) entram como script de skill
  ou CLI, não no caminho de toda query. Isso afeta a portabilidade entre os 4 runtimes e o `doctor`.
- Licenças:
  - RITA é GPL-3.0 (reimplementar o método é livre);
  - o pacote de beaconing do Elastic é Elastic-2.0 e exige Platinum;
  - Splink, Drain3, ruptures, statsmodels e networkx são permissivos (MIT ou BSD), com licença conferida por metadado,
    não por leitura do arquivo `LICENSE`.
- Os limites dos destinos entram no registro de execução e no estado de cobertura:
  - SecOps: 100 mil linhas na busca, 10 mil no *multi-stage*, 90 ou 30 dias por consulta, 48 h (ou 72 h) de janela,
    `metrics.*` ≤ 30 d;
  - Datadog: agregação só sobre logs indexados, Flex sem monitor, log-based metric sem *backfill*.
- Teto silencioso aparece em três lugares: `max-state-entries` do rsigma, o corte de 86.400 itens da RITA e os arrays de
  25 elementos do YARA-L. Precisa virar `truncated`, como o contrato de T4 já prevê.

## Limitações e pendências

1. **WebFetch resume.** As páginas de DuckDB, statsmodels, scikit-learn, astropy, ruptures, YARA-L e Datadog foram lidas
   por um modelo que resume o conteúdo. Os números (limites, *defaults*) vêm de trechos citados, mas devem ser conferidos no
   original antes de entrar em regra ou em código. Só `mad`, `entropy`, `approx_count_distinct` e `approx_top_k` do DuckDB
   foram reconferidos diretamente nesta sessão.
2. **Contradições na doc do SecOps:** a janela máxima de `match` é 48 h na página de sintaxe e 72 h para *tumbling* na de
   *windowing*. A posição da comparação de timestamp (`events` × `condition`) também diverge. A página `derived-context` deu 404;
   o conteúdo veio de `entity-graph`.
3. **Não documentado pelos fornecedores:**
   - Datadog: algoritmos de *Anomaly*, *Content Anomaly*, Watchdog e Entity Packs; como as 10 mil amostras de *Patterns* são
     escolhidas; limites de linhas do DDSQL e das tools `analyze_*` do MCP; número máximo de passos da *Sequence*;
   - Chronicle: algoritmo da UEBA curada; validade temporal dos aliases.
4. **Não verificado:**
   - a matriz de compatibilidade do DuckPGQ com o DuckDB 2.0;
   - a mudança de semântica de `UNION` em CTE recursiva na 2.0 (vista só por *snippet*);
   - o detalhe do BAYWATCH além do resumo (8 filtros; o estágio de periodicidade não foi lido);
   - o texto completo do Hopper (só o resumo);
   - implementação de referência de CUSUM;
   - o beacon do bc-security.
5. **Nada foi executado.** As afirmações sobre custo e volume vêm da doc ou da leitura do código. Nenhum *benchmark* foi
   rodado, e os limites de memória das janelas do DuckDB sobre logs reais do banco continuam desconhecidos.
6. **Fora de escopo:**
   - analítica antifraude (PIX, contas mula), que T2 Q5 já marcou como hipótese de escopo;
   - Sentinel e Splunk, salvo o KQL usado como referência de algoritmo transparente.
7. **Pendências de maior valor:**
   - (a) conferir no original os limites de janela do YARA-L e do *multi-stage*;
   - (b) ler o paper do BAYWATCH (estágio de periodicidade e os 8 filtros), que é a referência de filtro de popularidade em
     escala de proxy;
   - (c) prototipar `series()` + `robust_z` + `beacon` em DuckDB sobre um dataset público (Security-Datasets, ou o
     `test_data` da RITA) com controle positivo, antes de fixar o desenho do motor.
