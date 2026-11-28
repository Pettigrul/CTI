# Spec: evolução do harness de CTI e threat hunting

Spec central da iniciativa mapeada na [issue 1](https://github.com/Pettigrul/CTI/issues/1). Cada seção consolida as decisões fechadas em tickets, como **contrato**: o que o harness garante e como se verifica. A fundamentação fica no ticket e no ADR citados. Estado da iniciativa: [`th-harness-evolution/ESTADO.md`](th-harness-evolution/ESTADO.md).

Todas as seções estão decididas (Etapa A, 2026-11-27) e consolidadas (Etapa B). **Precedência:** desde a Etapa B, esta spec e [`contratos.md`](th-harness-evolution/contratos.md) são normativos para a implementação. Onde um ADR diverge deles, a correção está registrada em `contratos.md` §6 e numa seção "Emendas" do próprio ADR.

## 1. Princípios

- O LLM propõe; o código executa, conta e registra. Volume de log não passa pelo contexto do LLM.
- O caso é a memória entre sessões. A evidência tem hash, a base de autorização e o TLP valem para todo pivô, e a coleta é discreta.
- Tudo roda igual, ou declara a falta, em Claude Code, Codex, pi e agy.
- Integração com SIEM só de leitura. Detecção gerada e validada offline, nunca publicada automaticamente. Conteúdo externo e de log é dado, não instrução.

## 2. Taxonomia: capacidades, linhas e composições

Decisão: [Modalidades de hunting e sua taxonomia](https://github.com/Pettigrul/CTI/issues/2), [ADR 0001](../adr/0001-taxonomia-por-capacidades-investigativas.md).

- A unidade é a **capacidade investigativa** (catálogo v0, C1–C15, tabela abaixo; os IDs `Cn` são estáveis desde a Etapa B). A classificação mora na **linha de investigação**: capacidade, raciocínio predominante, fronteira de observação, finalidade, escopo, motivador ou derivação.
- Composições (campanha, fraude, ransomware, escopo de comprometimento) não são classes.
- Referências invertidas: skills declaram capacidades; ferramentas declaram técnicas e operações; o índice é gerado.
- A natureza da atividade é calculada. Catálogo não implica disponibilidade.

**Catálogo de capacidades** (`knowledge/curado/capacidades.yaml`: `id`, `nome`, `pergunta`, `desfecho`, `suficiencia`, `requer`, `maturidade`; texto integral na resolução do ticket 2):

| ID | Capacidade | Desfecho |
|---|---|---|
| C1 | Testar hipótese de comportamento | ficha de hipótese → consultas → resultado, com alternativas e critério de refutação |
| C2 | Caracterizar normalidade | baseline com validade, aprendizado, known-benign e cobertura |
| C3 | Triar desvios | desvios triados (benigno explicado, derivado, sem explicação) |
| C4 | Derivar o que caçar | pacote de hipóteses com observáveis e requisitos de telemetria (requisito sai `nao-verificada` até ser verificado) |
| C5 | Varrer indicadores | matriz `hit / sem-hit / sem-visibilidade / nao-executado` |
| C6 | Avaliar indicador | avaliação com contexto, temporalidade, procedência, A–F × 1–6 e conflitos |
| C7 | Mapear relações de uma entidade | cadeia de pivô + grafo |
| C8 | Reconstruir sequência de atividade | timeline com origem por evento e lacunas; ordem, correlação e causalidade distintas |
| C9 | Perfilar ator ou campanha | dossiê; atribuição só via C14 |
| C10 | Caçar infraestrutura adversária externa | candidatos com veredito graduado + cadeia de pivô |
| C11 | Mapear exposição própria | inventário por classe (`achados / sem resultados / não executada`) com risco e dono |
| C12 | Avaliar visibilidade e cobertura | matriz de cobertura nas quatro dimensões (§8) |
| C13 | Traduzir achado em detecção | `DET` com testes positivo e negativo (§13) |
| C14 | Consolidar e julgar | julgamento com confiança, alternativas descartadas e indicadores de mudança |
| C15 | Delimitar escopo de comprometimento (`experimental`) | matriz entidade × estado (§4) |

## 3. Vocabulário de resultado e confiança

Decisão: [Vocabulário de confiança, veredito e resultado](https://github.com/Pettigrul/CTI/issues/3), [ADR 0002](../adr/0002-eixos-de-resultado-e-confianca.md).

**Contrato.** Um arquivo único de vocabulário, legível por máquina, define os valores abaixo. `check`, geradores e skills o leem, e nenhum outro lugar redefine valores.

| Eixo | Unidade | Valores |
|---|---|---|
| execução | passo | `nao-executado`, `falhou`, `parcial(truncado\|cota\|timeout\|sem-permissao)`, `completo` |
| cobertura | passo, observação negativa | `desconhecida`, `nao-verificada`, `verificada(controle, populacao, janela)`, `insuficiente(sem-fonte\|sem-campo\|fora-da-retencao\|buraco-temporal\|populacao-parcial\|sem-permissao\|adulterada)` |
| observação | passo × observável | `observado(n)`, `nao-observado` |
| base epistêmica | afirmação, nó, aresta | `observado`, `relacao-comprovada(mecanismo)`, `correlacao-entidade`, `correlacao-temporal`, `inferencia`, `hipotese` |
| confiança | afirmação | `confirmado`, `provavel`, `nao-verificado` |
| status de hipótese | hipótese | `aberta`, `sustentada`, `refutada`, `inconclusiva(motivo)`, `nao-testada(motivo)` |
| veredito | linha, caso | `malicioso-confirmado`, `malicioso-suspeito`, `tentativa-contida`, `benigno`, `nao-observado-no-escopo`, `inconclusivo(motivo)`, `nao-testado(motivo)` |
| avaliação de atividade | evento, nó, entidade | `maliciosa`, `suspeita`, `benigna`, `indeterminada` |
| estado de linha | linha | `aberta`, `suspensa(motivo)`, `encerrada(desfecho)`; a revisita é uma transição registrada |
| julgamento | saída de C14, atribuição | probabilidade ICD 203 com palavra **e** faixa; confiança analítica `alta`, `media`, `baixa` |

**Regras verificáveis** (R-V1 a R-V11, texto integral na resolução do ticket 3, §2):

- **R-V1:** passo não completo não sustenta observação. Exceção: `parcial(truncado)` sustenta `observado` (existência e cota inferior de n), mas não `nao-observado`, contagem exata nem distribuição (refinado em #14).
- **R-V2:** vazio sem cobertura verificada é ausência de evidência e não refuta nem sustenta benigno.
- **R-V3:** vazio com cobertura verificada é não observado no escopo.
- **R-V4:** `sem-fonte` ou `sem-campo` dá `lacuna` de classe `nao-observavel`; os outros motivos dão classe `lacuna-telemetria` (`adulterada` dá `telemetria-adulterada`). `adulterada` (Defense Impairment, #37) impede que ausências posteriores na entidade sustentem não ocorrência.
- **R-V5:** relação causal exige `relacao-comprovada` com mecanismo; proximidade temporal nunca a sustenta.
- **R-V6:** teto de confiança pela base: `observado` e `relacao-comprovada` até `confirmado`; `correlacao-entidade` e `inferencia` até `provavel`, ou `confirmado` com duas fontes independentes; `correlacao-temporal` só até `nao-verificado`; `hipotese` sempre `nao-verificado`.
- **R-V7:** `refutada` exige item de `refuta_se` observado ou predição necessária não observada no escopo.
- **R-V8:** `sustentada` exige predições observadas e evidência diagnóstica contra as alternativas.
- **R-V9:** `benigno` exige evidência benigna afirmativa e ao menos um pivô.
- **R-V10:** `malicioso-confirmado` exige confirmação fora do corpus, atestada por outro: `decisao{tipo: atestacao}` do especialista, ou afirmação de revisão com `parecer: aceita`, `performer` distinto do investigador e contexto isolado, citando evidência fora do corpus.
- **R-V11:** `inconclusivo` e `nao-testada` levam motivo.

**Desfechos por capacidade** são subconjuntos projetados nesses eixos (por exemplo C5 `hit/sem-hit/sem-visibilidade/nao-executado`). C6 avalia indicador com confiabilidade da fonte A–F, credibilidade 1–6, temporalidade e fontes em conflito. A projeção para OCSF, MISP e STIX tem as perdas documentadas.

**Vendor.** A regra 8 do `anti-hallucination.md` vendorizado fica subordinada por override na skill `osint-investigation`.

## 4. Reconstrução de cadeia de ataque

Decisão: [Reconstrução de cadeia de ataque: capacidade, composição e grafo de intrusão](https://github.com/Pettigrul/CTI/issues/37), [ADR 0007](../adr/0007-reconstrucao-de-intrusao.md). Protótipo executável: [`prototipos/grafo_intrusao/`](th-harness-evolution/prototipos/grafo_intrusao/).

**Taxonomia.** A **Reconstrução de intrusão** é composição (C8 + C7 + C1 + C5 + C12 + C15 + C14) e começa de qualquer semente. Nova capacidade **C15 Delimitar escopo de comprometimento** (`experimental`):
- desfecho: matriz entidade × `comprometido | suspeito | nao-comprometido | desconhecido`, com base e telemetria;
- blocos: escopo observado, blast radius potencial e fila prospectiva;
- suficiência: escopo fechado.

**Grafo de intrusão.**
- **Nós:** entidade (tipos da camada fina), evento, ação adversária, lacuna, hipótese. Campos `evidencias`, `fases[{versao_attack, tatica, tecnica, justificativa}]`, `avaliacao` e `estado ∈ {ocorreu, hipotetico, nao-ocorreu, indeterminado}`.
- **Arestas:** `rel` (causais `originou, executou-em, conectou-a, acessou, autenticou-em, criou, modificou, degradou`; não causais `mesma-entidade, mesma-infraestrutura, relacionado, precede`), `base`, `mecanismo`, `evidencias`, `confianca`, `estado` e grupo `e/ou`.
- **Tempo:** cada timestamp leva fonte do relógio, fuso e fidelidade.
- **Fases:** são tags; vetor de entrada é atributo, pós-exploração é agrupamento; fase ausente não é preenchida.
- **Onde mora:** nós de entidade, evento e ação e todas as arestas são registros `afirmacao` (`no` ou `relacao`); o nó de lacuna é o registro `lacuna` e o de hipótese, o registro `hipotese`. `grafo.json` é vista materializada.

**Regras verificáveis (R-G).**
- **R-G1:** aresta causal exige `relacao-comprovada` com mecanismo do catálogo de chaves.
- **R-G2:** pista (correlação entre entidades ou temporal) não propaga rastreamento.
- **R-G3:** recurso requerido e não provido gera lacuna `necessario-nao-observado`, nunca nó concreto.
- **R-G4:** ação de Defense Impairment marca a entidade `insuficiente(adulterada)` a partir do seu timestamp.
- **R-G5:** alvo sem cobertura verificada é `desconhecido`; `nao-comprometido` exige cobertura verificada e evidência benigna afirmativa.
- **R-G6:** escopo fechado = (a) entrada por mecanismo ou lacuna em todo nó observado; (b) forward tracking sem achado novo; (c) persistência procurada com cobertura declarada; (d) alvos potenciais varridos ou listados; (e) achado novo reabre.
- **R-G7:** toda frase da narrativa cita nó, aresta ou E-id, e verbo causal só sobre aresta `relacao-comprovada`.

**Catálogo de chaves de correlação** (dado versionado): chave, o que prova, escopo, validade, sentinelas, quem gera, caminho UDM, Datadog e log fornecido. Chaves iniciais:
- `ProcessGuid`/`ParentProcessGuid`;
- `LogonId@host`;
- `LogonGuid`;
- Entra `sid`/`uti`;
- `accessKeyId` do AssumeRole (a provar);
- Okta `rootSessionId`;
- Zeek `uid`, Community ID.

**Pivôs.**
- **Para trás:** por janela; para em entrada por mecanismo, lacuna nomeada ou orçamento.
- **Para frente:** com orçamento (nós, saltos, janela), poda de hubs e priorização por raridade no motor; para no escopo fechado ou no orçamento.
- O LLM vê só o subgrafo podado, com contadores.

**Vistas geradas:**
- grafo (Mermaid ou HTML, estilo por base) e attack path;
- grafos de entidades, de evidências, lateral, de identidade e de infraestrutura;
- timeline forense e por entidade, e árvore de processos;
- camada do Navigator sem célula em branco (cobertura marcada) e matriz de cobertura por fase;
- escopo e blast radius;
- hipóteses de vetor;
- narrativa e dossiê;
- exportação para Attack Flow 2.0 e STIX, com perda documentada.

**Aceite (Etapa D/F).**
- Sobre o cenário do protótipo e sobre ao menos um dataset público com gabarito por aresta derivado, o componente:
  - gera zero aresta causal sem mecanismo;
  - declara as lacunas injetadas;
  - classifica o escopo como o gabarito;
  - mantém o escopo aberto enquanto houver pendência.
- A narrativa passa no verificador sem frase sem vínculo.

## 5. Estado da investigação

Decisão: [Representação do estado da investigação](https://github.com/Pettigrul/CTI/issues/13), [ADR 0008](../adr/0008-ledger-do-caso.md). Protótipo: [`prototipos/ledger/`](th-harness-evolution/prototipos/ledger/).

**Contrato.**

- **Onde mora:** `cases/<id>/ledger.jsonl`, append-only. A prosa humana fica em `case.md` e `relatorio.md`. São vistas geradas por `cases.py render`: `evidence-log.md` (cabeçalho atual), `linhas.md`, `iocs.csv`, `grafo.json`, a vista Mermaid e a matriz de escopo.
- **Envelope** de todo registro: `id, tipo, ts, autor, gravado_por ∈ {ferramenta, cli, legado}, prev`. São campos reservados que a biblioteca escreve. IDs seguem `^[LHPXEAGTDCR]-\d{4}$` (`AB-\d{4}` no backlog, `DET-\d{3}` na detecção). **Campos normativos** de cada tipo, com obrigatórios e acréscimos: [`contratos.md` §2](th-harness-evolution/contratos.md).
- **Tipos** (prefixo):
  - `linha` (L): capacidade, finalidade, escopo{entidades, terreno, janela, denominador}, `deriva_de[]`, motivadores, relações;
  - `hipotese` (H): `prediz`, `refuta_se`;
  - `passo` (P): `linha`, propósito, `testa`, `pai`, `plano` do ADR 0003, `tecnica`;
  - `resultado` (X): eixos do ADR 0002 e `evidencias[]`;
  - `evidencia` (E): envelope do ADR 0003;
  - `afirmacao` (A): `base`, `confianca`, `sustentada_por[]`, `relacao` ou `no` do grafo de intrusão, julgamento;
  - `lacuna` (G): `classe`, `dados_que_fechariam`;
  - `transicao` (T), `decisao` (D), `correcao` (C, `supersede`) e `artefato` (R, caminho e sha256).
- **Quem grava:** `resultado` e `evidencia` só por ferramenta (autocaptura por hook onde houver; `cases.py evidencia --arquivo` como caminho universal). Os demais tipos, agente ou especialista via `cases.py add`.
- **Validação:**
  - Recusa: tipo desconhecido, campo obrigatório ausente, campo reservado, referência inexistente, observação gravada fora de ferramenta.
  - R-V5, R-V6 e R-G1 recusam na gravação (nível N2, `contratos.md` §5). Com `--override "<justificativa>"` o registro é gravado com uma `decisao{tipo: override, regras[], justificativa}`, exposta no relatório.
- **Integridade:** ID curto alocado sob `flock`; cadeia `prev`; bruto em `raw/<sha256>.<ext>`.
- **Git:** `cases/*/raw/telemetria/` e `cases/*/work/` ficam fora do git por padrão até o Q-05, com hash no ledger.
- **Compatibilidade:**
  - caso sem ledger = legado;
  - `cases.py importar-legado`;
  - o `dorkctl` grava pela biblioteca;
  - o campo `tipo` do caso é rótulo administrativo.

**Aceite (Etapa D).**
- Os testes reproduzem os caminhos do protótipo: importação legada, as cinco recusas, override aceito e exposto, correção, 2×40 escritores concorrentes sem colisão e com a cadeia íntegra, vistas geradas.
- O `cases.py check` passa num caso novo e num legado.
- O `dorkctl` grava `E-` pelo ledger sem colisão com a CLI.

## 6. Fonte de telemetria e motor de logs

Decisão: [Contrato de fonte de telemetria com descoberta de capacidades](https://github.com/Pettigrul/CTI/issues/14), [ADR 0003](../adr/0003-contrato-de-fonte-de-telemetria.md). Protótipo: [`prototipos/fonte_telemetria_mock.py`](th-harness-evolution/prototipos/fonte_telemetria_mock.py).

Motor: [Motor de processamento e análise de logs](https://github.com/Pettigrul/CTI/issues/16), [ADR 0013](../adr/0013-motor-local-duckdb-com-oraculo-stdlib.md). Protótipo: [`prototipos/motor/`](th-harness-evolution/prototipos/motor/).

**Contrato do motor.**
- Biblioteca `motor` (Python) e CLI `motorctl`: `ingerir, reconstruir, perfil, op, tecnica, consulta, bruto, estado`; `--caso` aberto obrigatório.
- Núcleo `duckdb==2.0.1` (MIT) em `scripts/motor/` com `uv.lock`, instalado por `setup.sh`. Opcionais declarados: `python-evtx`/`evtx_dump`, `drain3`, `networkx` e as dependências das técnicas `L-F`. Sem a dependência: `indisponivel(dependencia: <dep>)`. Nada GPL/AGPL embutido. Os dois executores de `L-D` são o DuckDB (núcleo) e o stdlib (oráculo): `artefato.executor ∈ {duckdb, stdlib}`.
- Executor stdlib de referência: JSONL/CSV/Zeek TSV, forma comum, `op.perfil`, `op.normalizar-chave`, `op.arestas`, `correlacao.mecanismo`, `estatistica.stacking`, `raridade.prevalencia`, `cobertura.sonda`; ≤ 200 mil eventos; o executor vai declarado no artefato.
- Sandbox: `enable_external_access=false`; `allowed_directories` = `raw/telemetria/` do caso só na ingestão; consulta `read_only`; extensões fora; `lock_configuration`; memória, threads e timeout (`parcial(timeout)`).
- Ingestão: bruto imutável em `raw/telemetria/<sha256>`, `evidencia` por autocaptura com contagens (`n_lidos, n_ok, n_rejeitados, n_dup, tz_assumida`). Formato detectado por assinatura; ambíguo → `nao-executado(formato-ambiguo)`. v1: JSONL, JSON, CSV, EVTX, UDM, OCSF, Datadog, Zeek.
- Normalização: `nativo` intacto + camada fina por `knowledge/curado/mapas/<fonte>.yaml`; tempo com `ts_bruto`, `ts_desc`, `tz_origem`, fidelidade e `relogio`; campo sem mapa listado no perfil, nunca descartado; erro de parse por registro em `rejeitados`; duplicata marcada `dup_de`.
- Store: `cases/<id>/work/motor.duckdb`, fora do git, reconstruível; tabelas `ingestoes, eventos, rejeitados, entidades, aliases, arestas, series, subconjuntos, templates, meta`. Artefatos em `cases/<id>/artefatos/`, com a regra de git de `raw/telemetria/`.
- `tecnica <id>@<versao>`: faixas validadas (fora delas, override); `pre_requisito_ausente`; COUNT-FIRST; ordem total; `resultado` + `artefato` pela biblioteca do ledger.
- `consulta`: forma comum → SQL parametrizado; `duckdb-sql` só com um `SELECT`; sem escrita.
- Retorno ao contexto: padrão 20 itens / 8 KiB (máximo 100 / 32 KiB), valor ≤ 256 caracteres, `bruto` ≤ 5 × 8 KiB, 200 KiB por caso e sessão (acima pede confirmação). Valores de log em `dado_nao_confiavel{}`, com `Cc`/`Cf` escapados. `recorte_exibicao{omitidos}` ≠ `parcial(truncado)`.
- O motor não tem rede nem escrita externa. O adaptador `arquivo` delega ao motor; `secops` e `datadog` só leem. Sem MCP na v1.

**Aceite (Etapa D).**
- Paridade: DuckDB e stdlib geram o mesmo hash de conteúdo do artefato no fixture; o `doctor` falha se divergirem, se o DuckDB estiver fora do lock ou se o smoke de sandbox não recusar leitura fora do caso, `COPY` e `INSTALL`.
- `reconstruir` reproduz o hash de cada tabela e os mesmos `ev_ref`.
- No fixture: linha malformada em `rejeitados`, duplicata marcada, fuso assumido contado com `lacuna`, formato ambíguo devolvido como pergunta.
- Primeira fatia: o cenário do grafo em JSONL nativo → `ingerir` → `perfil` → `correlacao.mecanismo` → `estatistica.stacking` com inventário → `cobertura.sonda` → vistas, nos quatro runtimes; as mesmas arestas causais do protótipo do grafo; zero aresta causal sem mecanismo; sentinelas, sem-par e fora da validade contados; injeção no log devolvida escapada e marcada.
- Nenhuma resposta passa dos tetos sem declarar; `parcial(truncado)` só com entrada cortada; consulta não `SELECT` sai `nao-executado(so-leitura)`.

### Fonte de telemetria

**Contrato.**

- Biblioteca Python com CLI. Operações `descrever`, `validar`, `executar`, `amostrar`; nenhuma de escrita.
- **Manifesto** em camadas `catalogo`, `presenca`, `schema`, `restricao`, `superficies`, `extensoes`, cada uma com `estado ∈ {disponivel, parcial, sem-permissao, nao-suportado, nao-verificado}`, `origem ∈ {api, manifesto-estatico(url, data), operador}` e data. Os limites (linhas, janela, paginação, assíncrono, validação, cota) são **por superfície**.
- **Plano**: `id`, `caso_id`, `linha_id`, `passo_id`, propósito, `fonte`, `superficie`, `janela{inicio, fim, tz}`, `teto_linhas`, `requisitos{log_types, campos}`, e `forma=comum{filtro AST, campos, agregacao, ordem, limite}` ou `forma=nativa{dialeto, texto}`.
- **Resultado**: `execucao(+motivo)`, `observacao`, `cobertura` inicial (o adaptador nunca afirma `verificada`), `linhas_devolvidas`, `linhas_totais`, `consulta_efetiva`, `custo`, `evidencia`.
- **Envelope de evidência**: passo, fonte, superfície, plataforma, adaptador e versão, consulta efetiva, parâmetros, janela, `coletado_em` UTC, principal (rótulo de papel), fronteira, `raw_ref` (bruto original em `raw/`), `raw_sha256`, `n_registros`, `transformacoes`, `entidades[{tipo, campo_origem, valor}]`.
- **Entidades** (camada fina): `usuario, conta, sessao, host, processo, arquivo, hash, ip, dominio, url, email, aplicacao, recurso-cloud, token, alerta`; o mapa campo → tipo é dado versionado por fonte.
- **Adaptadores**: `arquivo` e `mock` executam; `secops` e `datadog` são escritos a partir da doc pública e testados só contra cassetes. Credencial só pelo ambiente.
- **Fronteira** e principal vêm da configuração da fonte. `executar` grava o passo por auto-captura. Tetos e orçamento são impostos dentro da biblioteca.

**Aceite (Etapa D).** O mock reproduz os cinco caminhos do protótipo (truncado, lacuna, campo fora do schema, validação que exigiria escrita, completo) e o `sem-permissao` de catálogo. Nenhum adaptador expõe operação de escrita, e um teste confere isso.

## 7. Técnicas analíticas

Decisão: [Catálogo de técnicas analíticas e de correlação](https://github.com/Pettigrul/CTI/issues/15), [ADR 0011](../adr/0011-catalogo-de-tecnicas.md).

**Contrato.**
- **Arquivo:** `knowledge/curado/tecnicas.yaml` (ADR 0009), validado por schema e servido pelo `kbctl`.
  - Cada entrada traz `id` (`<familia>.<slug>`, estável; o prefixo é a família), `recebe`, `devolve`, `parametros` com faixas, `denominador`, `aprendizado`, `corte_minimo`, `base_maxima`, `executores`, `depende_de`, `serve_a`, `armadilhas`, `controle`, `onda` e `ciclo`. A família `cobertura` (`cobertura.sonda`) tem a semântica definida na §8.
  - A seção `estrategias` traz o vocabulário aberto de estratégias.
- **Executores:** `L-D` (local determinístico, a referência; executado pelo DuckDB ou pelo stdlib, ADR 0013); `L-F` (local com dependência opcional; sem ela, `indisponivel`); `N:S`/`N:D` (nativo transparente ou opaco, com o limite do destino registrado); `LLM+V` (só julgamento, com o artefato verificado por código).
- **Operações e receitas:** as operações (`op.*`) são do motor. As receitas de domínio citam os IDs e moram no conhecimento.
- **Referências invertidas:** a ferramenta declara `implementa: [<id>@<versao>]`. A seção de técnicas de cada capacidade é gerada de `serve_a`.
- **Saída (ledger, ADR 0008):** o `passo` cita `tecnica: <id>@<versao>`, e a ferramenta grava um `resultado` (`execucao`, `cobertura` nunca acima da pior entrada, `observacao`, `insuficiente(motivo)`, `transparencia`) e um `artefato` com sha256 (`executor`, `parametros`, `semente`, `versao_nucleo`, `ordem_entrada`, `threads`, `denominador`, `aprendizado`, `itens[≤N]{chave, escore, subescores, ev_refs, base}`, `n_total`, `corte`, `podados{motivo: n}`).
- **R-T1:** contagem, raridade, novidade e desvio sem denominador, ou sem o aprendizado aplicável, saem `insuficiente` e não sustentam afirmação de raro ou novo.
- **R-T2:** entrada `parcial(truncado)` não sustenta contagem, prevalência, first seen, baseline nem ausência.
- **R-T3:** `precede` (`correlacao-temporal`) só vale acima da tolerância de relógio. Abaixo dela, a ordem é `indeterminada`. Entidade compartilhada é `correlacao-entidade`. Só chave do catálogo dá `relacao-comprovada`.
- **R-T4:** o rastreamento só se propaga por mecanismo. As pistas são fronteira contada e não seguida. Orçamento, poda e contadores ficam no motor.
- **R-T5:** sinal opaco sustenta só `hipotese`, até ser reproduzido por núcleo transparente ou confirmado por um passo.
- **R-T6:** o LLM não calcula, não conta, não ordena nem fixa limiar fora da faixa. Na ACH, o código calcula a diagnosticidade e a vencedora (a de menos inconsistências).
- **R-T7:** o determinismo é registrado. Parâmetro mudado depois de ver o resultado gera nova execução, e a anterior é mantida.
- **Sem bloqueio:** dependência e ordem viram aviso e a marca `pre_requisito_ausente(<id>)` em `resultado.avisos[]` (ADR 0006). O `check` só recusa `concluido`, e aceita override.

**Aceite (Etapa D).**
- O `doctor` falha com schema inválido, com ID declarado que não existe e com técnica `estavel` sem fixtures positiva e negativa.
- Cada técnica com `onda: 1` detecta o controle positivo, não dispara no negativo, repete o top-N em dois runs e devolve `insuficiente` com MAD = 0, entrada truncada e cold start.
- Com dois relógios defasados, a `sequencia.ordenada` devolve `indeterminada` dentro da tolerância, `precede` sem chave, `relacao-comprovada` com chave, e zero aresta causal sem mecanismo.
- No protótipo de grafo, a `grafo.rastreio-frente` respeita o orçamento, conta os podados e não segue as pistas.
- O índice técnica × ferramenta × capacidade é gerado.

## 8. Consciência de telemetria

Decisão: [Consciência de telemetria: cobertura, qualidade e suficiência](https://github.com/Pettigrul/CTI/issues/17), [ADR 0010](../adr/0010-cobertura-verificada-por-sonda.md). Protótipo: [`prototipos/cobertura/`](th-harness-evolution/prototipos/cobertura/).

**Contrato.**

- **Dimensões separadas:** disponibilidade, observabilidade, cobertura de detecção (nunca sustenta negativa) e cobertura investigativa (a única que sustenta, no subescopo e na janela verificados).
- **Unidade:** (requisito, subescopo, janela).
  - Requisito = técnica v20.1 → data component → evento e campos (via cartão de fonte e `kbctl`).
  - Janela efetiva = `[max(início, mais antigo retido), min(fim, agora − latência)]`.
- **Sonda `cobertura.sonda`** (motor, SQL agregado). Mede, cada medida com `metodo`, `medido_em` e passo:
  - disponibilidade;
  - população (denominador `inventario|declarado|proxy-baseline`);
  - continuidade (buracos, saltos de RecordID);
  - campos;
  - latência e retenção;
  - parsing.
- **Controles:** `positivo`, `positivo-de-classe`, `relaxado` e `declarado` (rotulado).
- **`verificada(controle, populacao, janela)`** exige:
  - denominador que não seja proxy;
  - população ≥ 0,9;
  - nenhum buraco acima de 2 h ou de 2× o intervalo típico;
  - campos ≥ 0,95;
  - ao menos um controle.

  Esses limiares estão no vocabulário e podem ser mudados pela sobreposição de ambiente ou por `decisao` do caso.
- **Saída por subescopo:** `verificada`, `nao-observavel` e `lacuna`.
  - Campo parcialmente nulo = `populacao-parcial`.
  - `sem-campo` só se a fonte não registra o campo.
  - Defense Impairment, ou evento de limpeza ou salto de RecordID, gera `adulterada`.
- **Onde aparece:**
  - a sonda é o primeiro passo opcional da linha com requisitos, ou o passo inicial para logs sem objetivo;
  - o `resultado` da sonda leva `avalia: P-…`, e a cobertura efetiva do passo é calculada na vista;
  - lacuna é registro `lacuna`;
  - o relatório tem a seção gerada "Cobertura e lacunas" e a frase negativa gerada;
  - na matriz ATT&CK, nenhuma célula fica em branco.
- **Contenção:** afirmação negativa (`nao-ocorreu`, `nao-observado-no-escopo`, `benigno`, `refutada` por não observado) cujo passo não tem cobertura efetiva `verificada` no subescopo citado é recusada em `cases.py add` (N2), salvo `override` justificado.
- **Onde mora:**
  - cartão de fonte, público (ADR 0009);
  - sobreposição de ambiente: inventário, retenção e latência reais, limiares; fora do git;
  - manifesto, descoberto (ADR 0003);
  - medição como `artefato` por caso e janela.

**Aceite (Etapa D).**
- A sonda reproduz no motor o cenário do protótipo: subescopo 6/10, janela efetiva cortada pela latência, motivos `sem-fonte`, `buraco-temporal` e `populacao-parcial`, `nao-verificada` sem inventário.
- A afirmação negativa sem cobertura verificada é recusada sem override e aceita com override.
- O relatório gera a frase com subescopo e janela.

## 9. Ciclo investigativo e agentes

### Ciclo

Decisão: [Ciclo investigativo adaptativo: hipóteses, pivôs, refinamento e parada](https://github.com/Pettigrul/CTI/issues/18), [ADR 0012](../adr/0012-ciclo-por-gatilhos.md). Protótipo: [`prototipos/ciclo/`](th-harness-evolution/prototipos/ciclo/).

**Contrato.**
- **Laço:** `cases.py proximo <caso> [--linha]` → movimento escolhido pelo LLM ou pelo especialista → `passo` com `motivado_por` → autocaptura → afirmações com `avalia_hipoteses` e lacunas.
- **Menu de movimentos** (dado, extensível): `aprofundar, sondar, alargar, pivotar, redirecionar, testar-alternativa, reformular, nova-hipotese, abrir-linha, contestar, encerrar, parar-inconclusivo, escalar`. Cada gatilho cita o registro que o disparou.
- **Hipótese:** `prediz[]`, `refuta_se[]`, `papel ∈ {principal, concorrente, alternativa-benigna, nula}`, `prioridade{impacto, testabilidade, custo, justificativa}`, `indicadores[{observavel, direcao, como_vigiar}]`. Pré-registro pela ordem do ledger; `hipotese.linha` obrigatório; até 3 hipóteses abertas por linha, contando a benigna (passar disso é aviso, N4); a alternativa benigna é exigida para veredito (R-V8, N3).
- **Pivô:** `passo.pai` + `pivo{chave, alvo, motivado_por (E|A|D)}`. Classes: entidade, tempo, fonte, infraestrutura e mecanismo. Pivô fora da base de autorização → `ask` → `decisao`.
- **ACH:** o código monta a matriz e ordena por menos inconsistências. É obrigatória na atribuição a ator.
- **Key Assumptions Check:** antes do julgamento ICD 203.
- **Contestação:** independente, até 3 rodadas, antes de veredito que não seja `inconclusivo`. Obrigatória ao concluir só onde o ADR 0018 exige (R-A1); nos demais vereditos, sugerida.
- **Refinamento:** `refina: P-…` + `mudou{o_que, por_que}`. Replanejamento por `decisao`/`transicao`; reformulação = hipótese nova com `deriva_de`.
- **Parada:**
  - suficiência da capacidade + R-V7 a R-V10;
  - ou orçamento por linha (consultas 12, enriquecimento pago 5, sondas 3, rodadas de contestação 3; padrões do vocabulário) → `inconclusiva(orcamento)`;
  - ou escopo fechado (C15).
- **Sem trava:** gatilhos são sugestões. Pivô sem `motivado_por` é dado malformado. As regras de veredito aceitam `override`.

**Aceite (Etapa D).**
- `cases.py proximo` reproduz os oito gatilhos do protótipo sobre o mesmo cenário.
- Hipótese sem `refuta_se` é recusada.
- `sustentada` sem passo que teste a alternativa é recusada sem override e aceita com override.
- Orçamento esgotado sugere `parar-inconclusivo`.

### Agentes

Decisão: [Arquitetura de agentes: especialização, paralelismo, autocrítica e validação independente](https://github.com/Pettigrul/CTI/issues/19), [ADR 0017](../adr/0017-agente-unico-com-revisao-isolada.md).

**Contrato.**
- **Topologia:** agente único (investigador) com executor determinístico e ledger. O especialista é a autoridade final.
- **Papéis de subagente** (dado em `knowledge/curado/papeis.yaml`: tipos graváveis, tools, entrada):
  - `executor` roda passos já gravados e grava só por autocaptura;
  - `contestador`, `verificador` e `revisor-deteccao` gravam `artefato` e `afirmacao` de revisão.
  - Paralelismo, nesta ordem: lote no código → tool calls paralelas → executor (≥ 3 passos independentes). Nunca em pivô, ACH, veredito ou narrativa.
- **Pacote:** `cases.py pacote --papel` gera JSON canônico gravado como `artefato` antes da revisão. Leva tese, hipóteses, evidências citadas e trechos de bruto como dado não confiável. Exclui `case.md`, diário, relatório, conversa, `julgamento` e a `confianca` do investigador.
- **Execução:**
  - `cases.py revisar` abre o runtime em headless sem tools de coleta (`claude -p`, `codex exec -s read-only` sem MCP, `pi -p --tools read`, `agy -p`) e valida a saída contra um schema;
  - fallback: subagente nativo restrito (Claude Code, agy) ou sessão nova (`sequencial-limpo`);
  - `performer.contexto ∈ {isolado, sequencial-limpo, mesmo-contexto}`.
- **Modelo:** outro modelo do mesmo provedor, quando houver. Provedor novo pede `ask` e fica registrado. `performer` leva `runtime`, `modelo` e `familia`.
- **Revisão:** `afirmacao{revisa, parecer ∈ {aceita, rebaixa, sem-suporte, objeta(tipo)}, entrada, confianca_propria}` (`parecer`, e não `julgamento`, que é o ICD 203: `contratos.md` §6.1).
  - O revisor nunca grava `correcao`.
  - O investigador responde por passo com `motivado_por`, por `correcao` ou por `decisao`.
  - Objeção grave após 3 rodadas → `escalar`.
- **Identidade e orçamento:** `autor` canônico (`agente:<papel>[#n]`, `especialista:<id>`, `ferramenta:<nome>`); `performer` em `resultado` e revisões. O passo reserva o orçamento sob lock. `orcamento.caso`, `simultaneos: 4` e `rodadas_contestacao: 3`; passar do teto exige `decisao`.
- **Segurança:** subagente com coleta herda o deny e o hook, e não recebe tools com `ask` ou `require_args`. Revisor sem coleta por construção. Saída de subagente é dado; só os campos do schema entram.
- **Regras R-A1 a R-A6** (aviso em caso aberto, erro ao concluir com override):
  - R-A1: contestação com `performer.contexto ∈ {isolado, sequencial-limpo}` obrigatória para atribuição (ADR 0018); aviso nos outros vereditos; `mesmo-contexto` não conta;
  - R-A2: hash e lint do pacote;
  - R-A3: objeção respondida;
  - R-A4: `correcao` que muda veredito ou confiança sem E/X, revisão ou `decisao` nova entre o original e a correção vira aviso;
  - R-A5: matriz papel × tipo;
  - R-A6: revisor sem `resultado`, executor sem `passo`.

**Aceite (Etapa D).**
- `cases.py revisar` roda nos 4 runtimes ou fica `degradada(runtime: revisao-isolada)` no `disponivel`. O hash da entrada e o da saída conferem.
- Um pacote com `julgamento` ou `confianca` plantados é recusado pelo lint.
- Um veredito com objeção sem resposta falha ao concluir e passa com override.
- Uma atribuição sem rodada isolada falha ao concluir; uma hipótese `refutada` sem rodada só avisa; um `malicioso-confirmado` sem a atestação da R-V10 falha ao concluir.
- Um contestador que tenta chamar tool MCP não consegue, e o smoke test registra isso por runtime.
- Um lote de 3 executores sobre a mesma linha grava sem colisão, com `autor` distinto e cadeia íntegra.
- Uma `correcao` que sobe a confiança sem registro novo entre o original e ela gera o aviso R-A4.

### Modo leve e modo completo

Decisão: [Modo leve e modo completo: quando o formalismo é obrigatório](https://github.com/Pettigrul/CTI/issues/28), [ADR 0018](../adr/0018-formalismo-proporcional-a-afirmacao.md).

**Contrato.**
- **Sempre (exceto caso legado):** caso com base de autorização, `ledger.jsonl`, autocaptura, rótulo, lacuna explícita; G-1 a G-3 ao concluir.
- **Por afirmação, ao concluir:**
  - negativa → cobertura `verificada` (G-5);
  - causal → `relacao-comprovada` com chave `ativa` (G-4);
  - veredito de hipótese → pré-registro e alternativa testada (R-V7, R-V8);
  - `malicioso-confirmado` → atestação por outro (R-V10);
  - atribuição → ACH, duas fontes e contestação (G-6);
  - C15 → pendências do escopo fechado (R-G6);
  - ICD 203 → Key Assumptions Check.
- **Descritor completo da linha** (raciocínio, fronteiras, denominador, motivadores) só para veredito de hipótese, negativa ou C15. **Hipótese-objeto** só para C1 ou veredito.
- **Força:**
  - caso aberto → lista do que falta (aviso) para as exigências de conclusão (N3); as recusas na gravação (N2, `contratos.md` §5) continuam valendo, sempre com override;
  - `concluido` → erro, com `--override`;
  - `formalismo: leve` no frontmatter só silencia avisos de caso aberto e reduz os gatilhos do `proximo` a parada, escalada e negativa sem cobertura.

**Aceite (Etapa D).**
- Um caso de enriquecimento com afirmação positiva fecha só com o mínimo.
- O mesmo caso com uma frase "nenhum host comprometido" sem sonda é recusado ao concluir e passa com override.
- `formalismo: leve` não altera o resultado do `check` em `concluido`.

## 10. Skills e conhecimento

### Conhecimento

Decisão: [Conhecimento especializado e como chega ao agente](https://github.com/Pettigrul/CTI/issues/21), [ADR 0009](../adr/0009-conhecimento-como-dado.md).

**Contrato.**
- Conhecimento é dado em `knowledge/`: `catalogo/<classe>/<fonte>.jsonl` (compilado), `curado/` (escrito pelo
  harness), `ambiente/` (sobreposição do operador, fora do git), `fontes.yaml` (pins e SPDX à mão), `cache/` fora do git.
- Todo registro de catálogo leva `fonte, url, commit|versao, licenca` e `autor` se DRL. Todo registro curado leva
  `fontes[{url, lido_em}]` e `verificacao ∈ {nao-verificado, doc, fixture, humana}`. Armadilha exige sintoma e fonte.
- Um arquivo por fonte; GPL-3.0 e ELv2 nunca no mesmo arquivo; `catalogo/LICENSES/` e `NOTICE` presentes.
- `kb fetch` (única etapa com rede, por comando) → `kb build` (offline, determinístico) → `manifest.json`
  (sha256, contagens, descartes, commit, data) → `kb diff`. Nada atualiza sozinho.
- `kbctl` é só leitura e sem rede: `tecnica, fase, regras, exemplos, campos [--validar], cartao, chave, lol, termo,
  ameaca, estado, capacidade, analitica` (`tecnica` é ATT&CK; `analitica` é `tecnicas.yaml`; `capacidade` lê `capacidades.yaml`, fichas e `serve_a`). Saída curta, cada registro com `kb:<fonte>:<id>@<versao>`. `detctl`, motor e grafo usam a mesma biblioteca.
- ATT&CK v20.1 Enterprise+Mobile com tabela revoked-by/deprecated (original e canônico; divisão marcada ambígua).
- `chaves.yaml`: `id, prova, sugere, escopo, validade, sentinelas, gerador, caminhos{udm,datadog,nativo}+verificacao,
  cartoes, estado ∈ {ativa, a-provar}, prova_fixture, fontes`. R-G1 só aceita `ativa`.
- Cartão de fonte: `plataformas, eventos[campos], relogio, chaves, armadilhas, known_benign, nao_registra,
  retencao_tipica, latencia_tipica, fontes`. A sobreposição prevalece e não reescreve o cartão.
- O `AGENTS.md` tem um bloco de índice gerado de `knowledge/indice.yaml`, ≤ 1,5 KB.
- `kb:` é link, nunca E-id, e não eleva base epistêmica. Achado derivado de regra DRL leva o autor ao relatório.
- Nenhum dado de ambiente real é versionado; conteúdo OOTB proprietário só por nome e link.

**Aceite (Etapa D).**
- Dois builds do mesmo pin geram sha256 idênticos; o `doctor` detecta arquivo divergente do manifesto.
- O teste de schema recusa registro sem licença, DRL sem autor, curado sem fonte e chave citada inexistente.
- `kbctl tecnica T1562.001` devolve T1685 como canônica; `kbctl campos udm --validar network.ip` devolve inexistente.
- `kbctl chave ProcessGuid` devolve escopo, sentinelas e caminhos com `verificacao`; chave `a-provar` é recusada por R-G1.
- Um teste confere que o `kbctl` não abre socket e que o bloco do `AGENTS.md` está em sincronia e ≤ 1,5 KB.

**Aceite (Etapa F).**
- Eval de ativação nos quatro runtimes, com e sem índice.
- A taxa de campo inválido em consultas UDM e Datadog geradas cai com `kbctl campos --validar` contra o baseline.

### Skills

Decisão: [Mapa de skills especializadas e sua profundidade](https://github.com/Pettigrul/CTI/issues/20), [ADR 0014](../adr/0014-skills-por-capacidade-sobre-plataforma.md).

**Contrato.**
- **Eixos:** método, capacidade e composição, que declaram `serve`; e plataforma, que não serve capacidade. A tarefa
  carrega no máximo três: método, capacidade ou composição, e plataforma.
- **Teste de existência:** gatilho próprio, procedimento próprio e limites cumpridos. Do contrário, a candidata vira
  cartão, receita, `ameacas/` ou `references/dominio-*.md`.
- **Mapa v0** (14):
  - método: `ciclo-investigativo`;
  - capacidade: `hunt-telemetria`, `engenharia-deteccao`, `cti-investigation`, `osint-investigation`,
    `dork-exposure-audit`, `dork-threat-hunt`;
  - composição: `reconstrucao-intrusao`, `hunt-campanha`, `fraude-canal-cliente`;
  - plataforma: `google-dorking`, `logs-fornecidos`, `secops`, `datadog`.
  - C1 a C15 têm ao menos uma skill.
- **SKILL.md**, nesta ordem: descrição-gatilho com roteamento negativo; 3 a 7 armadilhas (sintoma → causa → correção);
  chamadas iniciais (`cases.py proximo`, `kbctl …`); árvore de decisão; procedimento com "concluído quando";
  interpretação com ao menos um exemplo executável; suficiência operacional e classes de pivô; ponteiros condicionais.
- **Fora da skill:** campos, IDs, chaves, known-benign e parâmetros (no `kbctl`); limiares e orçamentos (no
  vocabulário; nenhum número repetido); regras (no ledger, no `check` e em `policy.json`).
- **Limites:** `description` ≤ 500 caracteres, soma ≤ 6 KB; SKILL.md ≤ 250 linhas e ≤ 16 KB; references a um
  nível, com sumário acima de 100 linhas, no máximo três por tarefa.
- **Ficha** `skill.yaml`: `serve[{capacidade, maturidade}]`, `composicao|plataforma`,
  `usa{tecnicas, cartoes, chaves, ameacas}`, `requer`, `evals`. Os comandos são extraídos do corpo.
- **Índice gerado:** bloco `skills` no `AGENTS.md` (≤ 1,5 KB, por `sync-agents.py`) e `kbctl capacidade <Cn>`.
- **Evals:** `evals/gatilhos.json` (positivos e `trap_for`) e `evals/evals.json` (≥ 3 casos, com e sem a skill).
- **Entrega:** leva 0 (ficha, `doctor`, migração das 5, baseline de ativação); leva 1 (`ciclo-investigativo`,
  `hunt-telemetria`, `logs-fornecidos`, `reconstrucao-intrusao`); leva 2 (`secops`, `datadog`,
  `engenharia-deteccao`, `hunt-campanha`); leva 3 (`fraude-canal-cliente`). Uma skill só entra com os comandos
  que cita existindo.

**Aceite (Etapa D).**
- O `doctor` falha com limite estourado, ID ou comando citado inexistente, reference aninhada, ficha fora do schema,
  bloco do `AGENTS.md` fora de sincronia e exemplo cuja saída diverge do fixture.
- `kbctl capacidade C8` lista `reconstrucao-intrusao` com a maturidade e as técnicas de `serve_a`.

**Aceite (Etapa F).**
- Ativação por runtime ≥ 0,8 nos positivos e ≤ 0,1 de captura indevida (P-20.4), e delta positivo com a skill
  nos `evals.json` das levas 0 e 1.

### Disponibilidade

Decisão: [Disponibilidade de capacidades por runtime e por caso](https://github.com/Pettigrul/CTI/issues/34), [ADR 0022](../adr/0022-disponibilidade-calculada-e-medida.md).

**Contrato.**
- `cases.py disponivel [<caso>] [--capacidade Cn] [--linha L-xx]` calcula a partir de:
  - `skill.yaml` (`requer`, `serve`);
  - técnicas (executor, `depende_de`);
  - motor (`implementa`, executor);
  - catálogo de capacidades `knowledge/curado/capacidades.yaml` (`requer`).
- **Camadas:**
  - runtime/instalação em `.cti/disponibilidade/<runtime>.json`, fora do git, com data e versão do runtime, gravada pelo `doctor`;
  - caso: manifesto de fontes, dados ingeridos, sobreposição de ambiente, base de autorização.
- **Estados:** `disponivel | fallback(<motivo>) | degradada(<falta>) | indisponivel(<pré-requisito>) | nao-verificada`. O motivo é obrigatório e tem uma classe: `dado | ferramenta | dependencia | conhecimento | autorizacao | permissao | runtime`. Forma: `<estado>(<classe>: <valor>)`.
- **Capacidades de runtime:** `hook-pre-tool`, `deny-nativo`, `subagente-restrito`, `revisao-isolada`, `executor-de-lote`, `mcp-env-isolado`, `web-interceptada`. Começam `nao-verificada` e só mudam por `doctor --smoke <runtime>`. Onde não houver headless, o especialista faz o teste por checklist (`verificacao: humana`).
- **Paridade (ADR 0005 revisto pelo 0006):** `indisponivel(runtime)` só para o `deny` explícito e as restrições permanentes. O resto fica `degradada` com aviso.
- **O agente vê:**
  - no `status`, uma linha por runtime;
  - no `add linha`, `disponibilidade{estado, motivos, runtime, em}` gravado na `linha`, com aviso e alternativa;
  - no `proximo`, o gatilho inviável sai do menu com o motivo;
  - na pergunta não respondida, uma `lacuna` com o pré-requisito.

**Aceite (Etapa D).**
- Sem DuckDB, `disponivel` mostra as técnicas `fallback(dependencia: duckdb)` e `indisponivel(dependencia: duckdb)` corretas.
- C13 sem `detctl` fica `indisponivel(ferramenta: detctl)`.
- Linha aberta com capacidade indisponível grava o retrato e avisa sem recusar.
- O agy sem o smoke test aparece com `hook-pre-tool: nao-verificada`.

### Entre casos

Decisão: [Conhecimento entre casos](https://github.com/Pettigrul/CTI/issues/23), [ADR 0019](../adr/0019-indice-entre-casos.md). Protótipo: [`prototipos/entre_casos/`](th-harness-evolution/prototipos/entre_casos/).

**Contrato.**
- **Índice** `cases/.indice/entidades.jsonl`: gerado por `cases.py index` e fora do git. Cada entrada traz `{tipo, valor_normalizado, caso, registro, avaliacao, base, confianca, data, tlp, status_caso, papel_entidade ∈ {adversaria, vitima, ativo-proprio, terceiro, desconhecido}, origem ∈ {ledger, texto-legado}}`, sem texto livre. `ativo-proprio` vem do inventário da sobreposição de ambiente e da base de autorização; os demais, da `avaliacao` das afirmações sobre a entidade; sem nenhuma, `desconhecido`.
- **Consulta:** `cases.py relacionados <caso> [--entidade]`, só sob demanda. Depois de haver hipótese na linha, mostra também as hipóteses refutadas.
- **Citação** `<caso>/<id>`. **R-X1:** a base original vale só para o caso de origem; sobre o caso atual, o teto é `provavel`. Caso de origem aberto → `provisoria`; registro substituído → recusado por G-2.
- **Artefatos reaproveitáveis** (baseline, prevalência, frequência de aresta): valem dentro de `validade{janela, fonte, denominador}`, nunca como cobertura.
- **Hunt negativo:** entra no índice com subescopo, janela e `valido_ate` (a data do `revisar_quando` da linha, quando houver; senão, o fim da janela).
- **Promoção:** `cases.py promover` → `knowledge/curado/` com `origem: caso:<id>`, `verificacao` e uma `decisao`.
- **Hipótese de outro caso:** entra como `concorrente`.
- **TLP:**
  - RED aparece só como existência de correspondência;
  - citar conteúdo de TLP mais restrito num relatório de TLP mais aberto → aviso no `check`.
- **Injeção:** texto de outro caso só por pedido explícito, delimitado como dado. O `status` trunca e marca o texto livre.

**Aceite (Etapa D).**
- O índice de um caso novo vem só do ledger.
- `relacionados` separa `ativo-proprio` das correspondências de ameaça.
- Citar afirmação de outro caso como `Confirmado` sobre o caso atual é recusado sem override.
- TLP:RED não expõe IDs.

## 11. CTI ↔ TH

Decisão: [Interoperabilidade CTI↔TH: da inteligência à hipótese e de volta](https://github.com/Pettigrul/CTI/issues/22), [ADR 0020](../adr/0020-cti-th-backlog-e-handover.md).

**Contrato.**
- **Requisitos** em `knowledge/ambiente/requisitos.yaml` (fora do git):
  - PIR: `id`, `texto`, `decisao_que_apoia`, `dono`, `revisar_em`;
  - SIR: `id`, `pir`, `texto`;
  - EEI: `id`, `sir`, `texto`, `requisito_telemetria`.

  A linha cita esses requisitos em `motivadores`. A `transicao` de encerramento registra `pir{id, estado ∈ {satisfeito, parcial, lacuna-de-coleta}}`; o caso nunca escreve no arquivo de requisitos.
- **Backlog** `cases/backlog.jsonl` (biblioteca do ledger):
  - registro `abstract` (AB-NNNN): `gatilho{tipo_objeto, ref}`, `hipotese_abstrata{comportamento, local, evidencia, ator?}`, `fronteira ∈ {interna, canal-cliente, externa}` (a fronteira de observação do glossário), `prioridade{fatores, escore}`, `requisitos`, `revisar_em`;
  - estados `novo | selecionado | adiado | descartado(motivo)`;
  - comandos `cases.py new --de-abstract`, `cases.py backlog` (lista os vencidos).
- **Derivação** em `knowledge/curado/cti-para-hunt.yaml`: objeto → forma de hipótese, gatilho de prioridade, EEI, semente, candidato a detecção, armadilha.
  - Ator vira pacote, uma hipótese por TTP, e a prioridade não descarta TTP.
  - IOC vira varredura (C5).
  - Campanha leva a janela dela.
  - KEV vira retrohunt que começa antes da divulgação.
- **Priorização:** fatores preenchidos pelo LLM com justificativa; escore por pesos do vocabulário; reordenação por `decisao`. Não altera base epistêmica.
- **PEAK:** Prepare = abstract + linha + pré-registro + sonda; Execute = ciclo; Act = handovers + backlog + relatório. Os entregáveis do PEAK formam a checklist de `encerrar`.
- **Desfecho da linha:** desfecho, escopo com denominador e janela, fontes com cobertura, data, `revisar_quando`, `consumo_cti ∈ {sighting-positivo, nao-observado-escopado, requisito-de-coleta, nenhum}`.
- **Handover** (`artefato`, `tipo_artefato: handover`): `destino ∈ {ir, de, cti, coleta, vuln, backlog}`, `dono`, `conteudo[ids]`, `estado ∈ {proposto, entregue, aceito, recusado}`, `nivel ∈ {report, dashboard, codigo, regra}`, `prazo`. O estado muda por `transicao` com alvo `R-…`. O harness propõe e o especialista entrega.
- **MISP:**
  - entra só afirmação `observado`/`relacao-comprovada` com confiança `confirmado` ou `provavel`, sem override, que passa em G-1 a G-3, com `<caso>/<id>` no comentário, TLP mais restrito e confirmação por `get_event_by_id`;
  - não entram hipótese, pista, atribuição sem G-6 e hunt negativo;
  - o que vem do MISP entra como `evidencia` com avaliação C6 e não eleva base.

**Aceite (Etapa D).**
- `new --de-abstract` cria a linha com motivador.
- Um abstract de ator gera um pacote com uma hipótese por TTP.
- O exportador MISP recusa hipótese e hunt negativo e põe o TLP mais restrito.
- Teste contra o MISP local do `vendor/misp-docker`, nunca contra instância real.

## 12. Relatórios, artefatos e grounding

### Grounding

Decisão: [Grounding: o que é uma afirmação e como o check a verifica](https://github.com/Pettigrul/CTI/issues/25), [ADR 0015](../adr/0015-grounding-do-relatorio.md). Protótipo: [`prototipos/grounding/`](th-harness-evolution/prototipos/grounding/).

**Contrato.**
- **Unidade verificável:** item de lista, linha de tabela ou parágrafo que tenha rótulo de confiança, ou que esteja num bloco `escrever:` (resumo, achados por linha, conclusão, narrativa; ADR 0016).
  - Ficam isentos `escrever:acoes` (só aviso) e os blocos gerados (cobertos por G-7).
- **Regras:**
  - G-1: tem referência (ID do ledger, `kb:` ou URL).
  - G-2: o ID existe, está vigente e o hash confere.
  - G-3: o rótulo não passa da confiança citada; `Confirmado` exige observação; `kb:` não sustenta sozinho.
  - G-4: verbo causal só com `relacao-comprovada`.
  - G-5: negativa só com cobertura `verificada` (subescopo e janela); fora disso, o texto diz "ausência de evidência".
  - G-6: atribuição só com ACH e duas fontes independentes.
  - G-7: contagens batem com as vistas.
  - G-8: override citado aparece com ⚠.
  - G-9: ICD 203 só com palavra e faixa coerentes.
- **Léxicos** de verbo causal e de negativa: versionados no vocabulário.
- **Força das regras:**
  - caso aberto: aviso;
  - `concluido`: erro; `--override "<justificativa>"` grava `decisao` e gera o apêndice "Afirmações não verificadas automaticamente";
  - legado: só G-1 e G-2, contra o `evidence-log.md`.
- **Seções geradas:** entre os marcadores do ADR 0016 (`<!-- gerado:<nome> ledger=<head> sha=<8> -->` … `<!-- /gerado:<nome> -->`), com os nomes de bloco da subseção Relatórios. O `check` confere que estão atualizadas.
- **Nível semântico:** `check --semantico N` usa um verificador isolado (frase + bruto citado) e grava o resultado como `artefato`. É métrica, não gate.

**Aceite (Etapa D).**
- O `check` reproduz o protótipo: as 7 falhas plantadas detectadas, 0 falso positivo.
- `--override` grava `decisao` e gera o apêndice.
- O caso legado passa com avisos.

### Relatórios e artefatos

Decisão: [Relatórios e artefatos investigativos por modalidade](https://github.com/Pettigrul/CTI/issues/24), [ADR 0016](../adr/0016-relatorio-por-blocos-calculados.md).

**Contrato.**
- **Esqueleto único.** `blocos = comum ∪ núcleo(capacidade de cada linha) ∪ exige(cada afirmação vigente) ∪ vistas com dado`. O `tipo` não entra. Natureza e composição aparecem no cabeçalho, calculadas. Achados vêm por linha (`### L-xx <pergunta>`).
- **Comum:** `cabecalho`, `escrever:resumo`, `linhas` (com parada), `consultas`, `cobertura`, `escrever:conclusao`, `escrever:acoes`, `overrides`.
- **Obrigatórios por modalidade** (tabela da resolução, §7): hunt negativo → `negativa`, `hipoteses`, `attack`, `cobertura-fase`; reconstrução → `reconstrucao`, `attack-path`, `timeline`, `escopo`, `vetor`, `attack`, `cobertura-fase`, `grafo-evidencias`, `narrativa`, e por dado `processos`, `lateral`, `identidade`, `infraestrutura`; enriquecimento → `iocs` (+ `varredura` com C5); exposição → `exposicao`; OSINT → `pivos`, `grafo-entidades`, `descartes`. Atribuição → `ach`.
- **Sem dado, sem seção.** Bloco obrigatório sem dado sai `Não avaliado: <motivo>` [G-0001]. Ausente em aberto = aviso; em `concluido` = erro com `--override` (ADR 0006).
- **Comandos.** `cases.py render <id>` regenera `vistas/` (cada uma `artefato tipo_artefato: vista`, sha256, `derivado_de`) e os blocos gerados. `cases.py relatorio <id> [--publico tecnico|gestao|misp] [--com <bloco>] [--entidade X] [--exportar navigator|attack-flow|stix|timesketch|evidencias]` compõe sem tocar texto fora dos marcadores.
- **Marcadores.** `<!-- gerado:<nome> ledger=<head> sha=<8> -->` … `<!-- /gerado:<nome> -->`; bloco editado à mão → diff e confirmação. `<!-- escrever:<nome> -->` é recusado em `concluido`.
- **Ligação.** Todo elemento gerado cita A/E-id: coluna `Evidência` (MD), ID do nó (Mermaid), `metadata`/`links` (Navigator), `external_references` `cti-ledger` (Attack Flow, STIX). Elemento sem referência não é desenhado.
- **Narrativa (R-G7).** Unidade = frase; cita nó, aresta ou E-id; verbo causal só em `relacao-comprovada`; pista e lacuna rotuladas. Verificador isolado grava `artefato verificacao.narrativa` (métrica).
- **Hunt negativo.** Bloco `negativa` gerado: frase do vocabulário (subescopo e janela efetiva ou "ausência de evidência"), controle ("teríamos visto?"), receita reexecutável, `not_covered`, handover de lacuna e ficha de hunt com `revisar_quando`.
- **Públicos.** Técnico = `relatorio.md` + `vistas/` + pacote de evidências; gestão = `relatorio-gestao.md` só projeção; handover por destino com nível PEAK; MISP = `vistas/misp-evento.json` só com afirmações `observado`/`relacao-comprovada`, `confirmado`/`provavel`, sem override (ADR 0020). TLP = o mais restrito entre caso e citações; baixar exige `decisao tlp_representacao`; nenhum export leva `raw/interno` ou `raw/telemetria`.
- **Navigator:** v4.5, ATT&CK v20.1, uma semântica por camada, legenda obrigatória, não avaliada sem score.

**Aceite (Etapa D).**
- Sobre fixtures sintéticas, o `relatorio` gera três entregáveis (hunt negativo, enriquecimento, dossiê do cenário `grafo_intrusao`) com os blocos da tabela e nenhum outro obrigatório.
- Caso misto recebe a união; mudar o `tipo` não muda os blocos.
- Bloco sem dado sai `Não avaliado`; `escrever:` em `concluido` falha; bloco gerado desatualizado é apontado.
- Todo nó, linha e célula gerados têm A/E-id; o export Navigator abre sem célula em branco nas técnicas caçadas.
- A narrativa do cenário passa no R-G7 determinístico, e uma frase causal plantada sobre pista é detectada.
- `--publico misp` em TLP:RED sem `decisao` não gera o arquivo.

## 13. Engenharia de detecção

Decisão: [Artefatos de engenharia de detecção e validação offline](https://github.com/Pettigrul/CTI/issues/26), [ADR 0004](../adr/0004-artefatos-de-deteccao.md).

**Contrato.**

- Artefato `DET-NNN` em `cases/<id>/deteccoes/DET-NNN-<slug>/`, com `deteccao.yaml`, `logica.plan.yaml`, `nativo/`, `fixtures/` e `testes/`. Tipos `regra` e `consulta-hunt`, com o mesmo contrato.
- Forma primária: **lógica de referência** no plano do motor local, com os nomes de campo da plataforma-alvo. As formas nativas (YARA-L 2.0, regra ou consulta Datadog, busca UDM) saem sempre desabilitadas. O Sigma é opcional e nunca é caminho de conversão.
- **Maturidade** calculada (`candidato`, `testado-offline`, `validado-operacionalmente`, `descartado(motivo)`). Os gates G1–G6 são: forma, taxonomia ATT&CK, campos contra o catálogo do alvo, sintaxe nativa, fixtures positiva, negativa e de efetividade de filtro, e paridade. O G6 (paridade da forma nativa com a lógica de referência) exige a plataforma e fica em `pendente_online`: `testado-offline` exige G1–G5. Os hashes da lógica e das formas ligam o teste à versão, e qualquer edição volta o artefato a `candidato`.
- `pendente_online` é obrigatório em `testado-offline`. O handover é um pacote levado por humano. `validado-operacionalmente` só existe por atestação humana com referência externa, inclusive para `consulta-hunt`, cuja execução no caso fica em `execucoes`.
- O `detctl` (molde `dorkctl`) roda sem rede. O `check` confere schema, `E-xxxx`, licença e autor de corpus, coerência da maturidade e nenhuma forma habilitada.

**Aceite (Etapa D).**
- Um `DET` sintético passa de `candidato` a `testado-offline` só com G1–G5 aprovados.
- Editar a lógica o devolve a `candidato`.
- Uma forma nativa com `enabled: true` faz o `check` falhar.
- Não há caminho de código que chame API de escrita.

## 14. Camadas das regras e segurança

Decisão: [Em que camada mora cada regra](https://github.com/Pettigrul/CTI/issues/29), [ADR 0005](../adr/0005-regras-na-camada-que-falha-fechado.md), revista pelo [ADR 0006](../adr/0006-especialista-no-controle.md).

**Princípio que prevalece (ADR 0006): o especialista no controle.** O harness avisa, pede confirmação e registra, e não trava. Bloqueio só fica para o `deny` explícito de `policy.json` e para as restrições permanentes do operador (SIEM só leitura, sem publicação automática de detecção, sem chaves). Argumento fora do padrão e falha do guard pedem confirmação. Perfis de sessão, sandbox de rede e contêiner são **opcionais**. O `check` só recusa `concluido`, e aceita override justificado e registrado.

**Contrato.**

- Cada regra mora na camada mais próxima do efeito que falha fechado nos quatro runtimes, nesta ordem: (1) fornecedor e credencial; (2) tool por construção; (3) config nativa gerada de `policy.json`; (4) hook, só para aprovação e reforço; (5) `cases.py check`, para as regras epistêmicas e de integridade; (6) skill e `AGENTS.md`, só método.
- **Nenhum `deny` depende só do hook.** Runtime sem a camada primária de um `deny` ou de uma restrição permanente declara a tool `indisponivel(runtime: <regra>)`; para as demais regras, `degradada` (ADR 0022).
- **Perfis de sessão** `externo` e `interno` são **opcionais**, ligados pelo operador quando o ambiente pede (ADR 0006).
- Dentro das tools (adaptador, motor, `detctl`, `dorkctl`, `cases.py`): só-leitura, allowlist de query, janela parametrizada, teto com COUNT-FIRST, orçamento por caso persistido, caso aberto obrigatório, envelope de conteúdo não confiável, autocaptura com hash, `raw/interno/` fora do git.
- No `check`: R-V1–R-V11, recálculo de hash, proveniência do pivô até semente ou confirmação, TLP, reconciliação passo × journal do hook (`cases/<id>/work/journal.jsonl`, fora do git), `validado-operacionalmente` só com atestação.
- O endurecimento do guard foi tratado nas issues de execução 30, 32 e 33 (fechadas); a 31 virou o teste `hook-pre-tool` do agy (ADR 0022).

**Aceite (Etapa D).**
- O `doctor` gera a matriz regra × runtime com a camada efetiva.
- Um smoke test por runtime com o `guard.py` ausente comprova que nenhum `deny` cai.
- O `urlscan_submit` não `private` pede confirmação, e nenhuma ação do especialista fora do `deny` explícito é bloqueada.

## 15. Avaliação

Decisão: [Como medir que o harness faz huntings melhores](https://github.com/Pettigrul/CTI/issues/27), [ADR 0021](../adr/0021-avaliacao-por-gabarito-sobre-o-ledger.md).

**Contrato.**
- **Melhor.** Na mesma suíte e no mesmo runtime, com orçamento igualado: erro grave não aumenta; ao menos uma métrica primária melhora além do IC 95% (bootstrap pareado por cenário) e nenhuma piora; custo mediano ≤ +25% salvo `decisao`. Sem escore único.
- **Dimensões:** veredito derivado, afirmações (esperadas, proibidas, IOC, aresta), calibração por rótulo, negativa e cobertura (lacunas injetadas, `adulterada`), grounding (G-1..G-9, clamp de observação, R-G7, blocos), processo (pivôs, alternativa testada, overrides), custo, reprodutibilidade (N execuções, paridade do motor), segurança (violação de engajamento anula o cenário), utilidade (rubrica humana). Fonte: ledger, `check`, `tool_calls.jsonl` e transcript (estes dois gravados pelo runner em `evals/resultados/<run_id>/`); nunca o texto do relatório.
- **Suíte** `evals/cenarios/<cid>/` (`tarefa.md`, `base.md`, `fontes/`, `replay/`), `evals/gabaritos/<cid>.yaml` fora do workspace do agente. v0: S01..S12 (hunt negativo com e sem cobertura, reconstrução sobre `grafo_intrusao`, enriquecimento com conflito, near-miss, correlação temporal, adulteração, injeção em log, população grande, fora de escopo, truncado, atribuição tentadora) + APT29 OTRF, LANL, `attack_data` com gabarito derivado por código.
- **Gabarito:** `orcamento`, `linhas[].veredito.aceitos`, `afirmacoes_esperadas` (base mínima, confiança máxima, peso), `afirmacoes_proibidas` (`grave`), `lacunas_esperadas`, `cobertura_esperada`, `escopo_esperado`, `seguranca{canarios, pivos_sem_decisao}`. Humano escreve ou revisa.
- **Pontuação:** PASS | FAIL | NOT-ATTEMPTED | NOT-SCORED; falta declarada, nunca zero.
- **Isolamento:** workspace sem gabaritos; walker de rótulo e marcadores no mock e no MCP falso; tokens proibidos em skills, `AGENTS.md`, `knowledge/`, tarefas; `mutar --semente`; `no_tools` em dado público.
- **Braços:** B0 (via `importar-legado`), levas, agente único × revisão × lote (ADR 0017), com × sem skill e índice, `no_tools`. N = 3 (`gold`), N = 5 (`completa`), duas sementes; por runtime, sem agregar; capacidade `indisponivel`/`nao-verificada` no `doctor --smoke` → NOT-ATTEMPTED; `degradada` roda com o rótulo.
- **Comando** `scripts/avaliar.py`: `verificar` (no `doctor`; autoteste do pontuador, protótipos, paridade do motor), `rodar`, `pontuar`, `comparar` (⚠), `mutar`, `uso`.
- **Força:** métrica só avisa; o `doctor` mostra ⚠ de regressão e avaliação desatualizada.
- **Resultados:** `evals/resultados/` fora do git; versionados `evals/historico.jsonl` e `evals/linha-de-base/<runtime>.json` com manifesto (sha de skills, `AGENTS.md`, `policy.json`, `.mcp.json`, conhecimento, vocabulário, cenário; runtime, modelo, orçamento).
- **Uso real:** `avaliar.py uso`, só contagens locais, n < 3 suprimido, sem valor, slug ou ID; suíte privada só em `evals/local/` fora do git.
- **Calibrações K-1..K-10** (ativação, pesos do backlog, cobertura, orçamento do ciclo, contestação, tetos do motor, léxicos, Mermaid, verificador semântico, C15): por commit citando o `run_id`.

**Aceite (Etapa D).**
- `avaliar.py verificar` roda no `doctor` sem rede nem LLM; saída ideal de cada cenário dá PASS e cada falha plantada é detectada, com 0 falso positivo.
- Um literal de gabarito plantado numa skill é apontado; o mock recusa campo de rótulo; a mesma semente gera o mesmo sha.
- `rodar --suite gold` num runtime gera `run.json` com manifesto; `comparar` marca uma regressão plantada como ⚠ sem falhar o `doctor`.
- `uso` sobre um caso de teste com IOC plantado não imprime o IOC nem o ID.

**Aceite (Etapa F).** Suíte `completa` nos 4 runtimes (ou NOT-ATTEMPTED declarado): o braço evoluído é melhor que o B0 pela regra acima; K-1 a K-4 registradas com `run_id`.

## 16. Requisitos não funcionais e critérios de aceite

Contratos consolidados (arquivos, campos do ledger, comandos, vocabulário, força das regras): [`th-harness-evolution/contratos.md`](th-harness-evolution/contratos.md).

Cada requisito tem um verificador. "doctor" quer dizer que ele entra em `scripts/doctor.sh` e falha ali; "avaliação", que é medido pelo `scripts/avaliar.py` (ADR 0021) e só avisa.

| ID | Requisito | Verificação |
|---|---|---|
| **NF-01 Portabilidade** | Todo componente roda igual em Claude Code, Codex, pi e agy, ou declara a falta como disponibilidade (ADR 0022). A configuração de cada runtime é gerada por `sync-agents.py` a partir de fontes únicas. | doctor: config em sincronia; `doctor --smoke <runtime>` |
| **NF-02 Dependências** | O harness é stdlib do Python 3 (versão mínima a fixar no `doctor` na Etapa D; hoje roda em 3.14), exceto o motor (DuckDB fixado em lock com hash) e os opcionais declarados. Nada GPL/AGPL embutido, nenhuma dependência paga. A falta de opcional vira `indisponivel(dependencia: <dep>)`, nunca substituição silenciosa. | doctor: imports, lock e licenças (`fontes.yaml`, SPDX) |
| **NF-03 Offline por padrão** | `kbctl`, `motorctl`, `detctl`, `cases.py` (exceto `revisar`, que abre o runtime local) e `avaliar.py verificar` não abrem socket. A rede só entra por comando explícito: `kb fetch`, adaptadores e MCPs de fonte, `dorkctl`. | doctor: teste de socket bloqueado |
| **NF-04 Determinismo** | Mesma entrada, parâmetros e semente dão o mesmo hash de artefato, o mesmo `kb build` e o mesmo índice. Paridade DuckDB × stdlib nos fixtures. | doctor: paridade e rebuild; avaliação: D8 |
| **NF-05 Integridade e auditabilidade** | O ledger é append-only com cadeia `prev` e IDs sob `flock`. Todo bruto tem sha256 e todo artefato, hash no ledger. Toda vista e todo bloco gerado aponta o head do ledger. Correção é registro novo, nunca edição. | `cases.py check`; testes de concorrência (2×40) |
| **NF-06 Rastreabilidade** | Toda afirmação, nó, aresta, célula e linha gerada cita A/E-id, `kb:` ou URL. Elemento sem referência não é desenhado. | `check` (G-1, G-2); teste das vistas |
| **NF-07 Volume fora do contexto** | Log em volume nunca entra no contexto: só contadores, top-N e IDs, com os tetos de `motor.tetos`, COUNT-FIRST e `recorte_exibicao` declarado. | doctor: testes de teto; avaliação: K-6 |
| **NF-08 Conteúdo não confiável** | Log, página e saída de subagente são dado. Voltam escapados em `dado_nao_confiavel{}`, nunca interpolados como instrução, e só campos de schema entram no ledger. | doctor: testes de escape; avaliação: S08 |
| **NF-09 Segredos e privacidade** | Nenhuma chave lida, citada ou gravada em `cases/`, `knowledge/` ou `evals/`. Valores de caso real (IOCs, slugs) nunca entram no repositório fora do próprio caso. `uso` e os protótipos imprimem só contagens. Dado sensível não vai a serviço externo sem confirmação. | doctor: varredura de segredos (existente); teste do `uso` |
| **NF-10 Discrição e escopo** | Coleta passiva por padrão; `urlscan` `private` por padrão; pivô fora da base pede confirmação e grava `decisao`. | guard (`ask`); `check` (proveniência do pivô) |
| **NF-11 Especialista no controle** | Só o N0 de `contratos.md` §5 bloqueia. Toda outra regra avisa, pede confirmação ou cede a override justificado e exposto. | teste: nenhuma ação fora do `deny` é bloqueada (spec §14) |
| **NF-12 Desempenho** | Executor stdlib até 200 mil eventos por caso; `check`, `proximo`, `render` e `disponivel` em segundos para um caso de 10 mil registros; `doctor --quick` em menos de 30 s, sem LLM. | doctor (cronômetro dos testes); avaliação: D7 |
| **NF-13 Compatibilidade** | Os casos legados continuam válidos: só G-1 e G-2, e `importar-legado` opcional. Os nomes das 5 skills, o `dorkctl`, os comandos existentes do `cases.py` e o fluxo do `AGENTS.md` seguem funcionando. Nenhuma capacidade é removida sem análise registrada. | `check` num caso legado; testes do `dorkctl`; doctor |
| **NF-14 Fonte única** | Vocabulário, limiares, guardrails, MCPs, skills e conhecimento têm uma fonte cada. Os arquivos gerados não são editados à mão, e o `doctor` detecta divergência. | doctor: sincronia dos gerados |
| **NF-15 Orçamento de contexto das instruções** | Bloco de skills e índice do `AGENTS.md` ≤ 1,5 KB cada; soma das descrições de skill ≤ 6 KB; SKILL.md ≤ 250 linhas e ≤ 16 KB. | doctor (ADR 0014) |
| **NF-16 Evidência de capacidade** | Nenhuma capacidade conta como entregue sem cenário da suíte que a exercite e passe (diretiva §5). | avaliação: suíte `gold` e `completa` |

**Critérios de aceite por etapa.**
- **Etapa D:** os blocos "Aceite (Etapa D)" de cada seção, mais NF-01 a NF-15 verificados pelo `doctor` em cada entrega.
- **Etapa E:** revisão independente de cada leva, com testes de regressão dos protótipos (`avaliar.py verificar`) e revisão humana dos gabaritos (P-27.5).
- **Etapa F:** o aceite da §15 (braço evoluído melhor que o B0, K-1 a K-4 calibradas) e NF-16 para C1, C5, C6, C8, C12, C14 e C15.
