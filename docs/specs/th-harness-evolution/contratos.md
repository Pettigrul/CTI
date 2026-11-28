# Contratos consolidados

Spec complementar da [spec central](../th-harness-evolution.md) (Etapa B). Reúne num lugar só os contratos que as decisões espalharam por várias seções e ADRs. São eles: onde cada coisa mora, os campos de cada registro do ledger, os comandos, as chaves do vocabulário e a força de cada regra.

A spec central e os ADRs continuam sendo a fonte da decisão. Este arquivo é o índice para implementar. Se divergir deles, prevalece o ADR mais recente, e a divergência é bug deste arquivo.

## 1. Onde cada coisa mora

### 1.1 Repositório

| Caminho | Conteúdo | Git | Dono (ADR) |
|---|---|---|---|
| `knowledge/catalogo/<classe>/<fonte>.jsonl`, `manifest.json`, `fontes.yaml`, `LICENSES/`, `NOTICE` | conhecimento compilado de terceiros | sim | 0009 |
| `knowledge/curado/` (`tecnicas.yaml`, `chaves.yaml`, `cartoes/`, `mapas/<fonte>.yaml`, `ameacas/`, `cti-para-hunt.yaml`, `papeis.yaml`, `yaral/`, `datadog/`, `udm-event-types.yaml`) | conhecimento escrito pelo harness | sim | 0009, 0011, 0013, 0017, 0020 |
| `knowledge/curado/vocabulario.yaml` | o arquivo único de vocabulário (§4) | sim | 0002 |
| `knowledge/indice.yaml` | fonte do bloco de índice do `AGENTS.md` | sim | 0009 |
| `knowledge/ambiente/` (`inventario`, `limiares`, `requisitos.yaml`, cartões sobrepostos) | sobreposição do operador | **não** | 0009, 0010, 0020 |
| `knowledge/cache/` | download do `kb fetch` | **não** | 0009 |
| `.agents/skills/<nome>/{SKILL.md, skill.yaml, references/, evals/}` | skills (fonte única) | sim | 0014 |
| `.agents/agents/` | definição dos papéis de subagente (fonte de `.claude/agents/`, `.codex/agents/`) | sim | 0017 |
| `scripts/motor/` (`pyproject.toml`, `uv.lock`), `scripts/motorctl` | motor | sim (`.venv` não) | 0013 |
| `scripts/avaliar.py`, `evals/cenarios/`, `evals/gabaritos/`, `evals/historico.jsonl`, `evals/linha-de-base/` | avaliação | sim | 0021 |
| `evals/resultados/`, `evals/dados/`, `evals/local/` | brutos de avaliação, datasets e suíte privada | **não** | 0021 |
| `.cti/disponibilidade/<runtime>.json` | disponibilidade medida | **não** | 0022 |

### 1.2 Caso (`cases/<id>/`)

| Caminho | Conteúdo | Git | Dono |
|---|---|---|---|
| `case.md` | prosa humana, frontmatter (`tipo` administrativo, `tlp`, `base`, `formalismo: leve` opcional) | sim | AGENTS.md, 0008, 0018 |
| `ledger.jsonl` | estado estruturado, append-only | sim | 0008 |
| `relatorio.md`, `relatorio-gestao.md` | relatório por blocos | sim | 0016 |
| `evidence-log.md`, `linhas.md`, `iocs.csv`, `grafo.json`, `vistas/` | vistas geradas | sim | 0008, 0016 |
| `raw/<sha256>.<ext>` | bruto de fontes externas | sim, como hoje | AGENTS.md |
| `raw/interno/`, `raw/telemetria/` | bruto interno e de telemetria | **não**, até o Q-05 | 0005, 0008 |
| `artefatos/<R-id>-<tecnica>.json` | artefatos de técnica | **não**, até o Q-05 (hash no ledger) | 0013 |
| `work/` (`motor.duckdb`, `tmp/`, `revisao/`) | store e pacotes de trabalho, reconstruíveis | **não** | 0008, 0013, 0017 |
| `mapas/` | mapa de dados do caso (proposto pelo agente, com `decisao`) | sim | 0013 |
| `deteccoes/DET-NNN-<slug>/` | artefato de detecção | sim | 0004 |

### 1.3 Entre casos

| Caminho | Conteúdo | Git | Dono |
|---|---|---|---|
| `cases/INDEX.md` | índice gerado, como hoje | sim | AGENTS.md |
| `cases/.indice/entidades.jsonl` | índice de entidades entre casos | **não** | 0019 |
| `cases/backlog.jsonl` | backlog de abstracts | sim | 0020 |

## 2. Registros do ledger

**Envelope** (reservado e escrito pela biblioteca): `id`, `tipo`, `ts`, `autor`, `gravado_por ∈ {ferramenta, cli, legado}`, `prev`.

`autor` é canônico (ADR 0017): `agente:investigador`, `agente:executor#<n>`, `agente:contestador#<rodada>`, `agente:verificador`, `agente:revisor-deteccao`, `especialista:<id>`, `ferramenta:<nome>` ou `legado`.

Campos marcados † são acréscimos de ADRs posteriores ao 0008. Todos são compatíveis: um registro sem eles continua válido onde o campo é opcional.

| Tipo (prefixo) | Campos | Origem |
|---|---|---|
| `linha` (L) | `capacidade`, `finalidade`, `escopo{entidades, terreno, janela, denominador}`, `deriva_de[]`, `motivadores[]` (inclui `AB-`, PIR/SIR †), `relacoes`; † `disponibilidade{estado, motivos, runtime, em}`; descritor completo (`raciocinio`, `fronteiras`) só onde o ADR 0018 exige | 0008, 0020, 0022, 0018 |
| `hipotese` (H) | `prediz[]`, `refuta_se[]`; † `papel ∈ {principal, concorrente, alternativa-benigna, nula}`, `prioridade{impacto, testabilidade, custo, justificativa}`, `indicadores[{observavel, direcao, como_vigiar}]`, `deriva_de`, `origem_caso` (ADR 0019) | 0008, 0012, 0019 |
| `passo` (P) | `linha`, `proposito`, `testa`, `pai`, `plano` (ADR 0003), `tecnica: <id>@<versao>`; † `motivado_por (E\|A\|D)`, `pivo{chave, alvo, motivado_por}`, `refina`, `mudou{o_que, por_que}`, `orcamento_reservado` | 0008, 0011, 0012, 0017 |
| `resultado` (X) | eixos do ADR 0002 (`execucao`, `cobertura`, `observacao`), `evidencias[]`, `transparencia`; † `avalia: P-…` (sonda), `custo{tokens?, bytes_contexto, chamadas, tempo_s}`, `performer{tipo, papel, runtime, modelo, familia, contexto, sessao}` | 0008, 0010, 0011, 0013, 0017 |
| `evidencia` (E) | envelope do ADR 0003; da ingestão, † `n_lidos`, `n_ok`, `n_rejeitados`, `n_dup`, `tz_assumida`, `ts_min`, `ts_max` | 0003, 0013 |
| `afirmacao` (A) | `base`, `confianca`, `sustentada_por[]` (E/X/A locais, `<caso>/<id>`, `kb:`, URL), `relacao` ou `no` do grafo, `julgamento` (ICD 203); † `avalia_hipoteses[]`, `provisoria` (citação de caso aberto) | 0008, 0007, 0012, 0019 |
| `afirmacao` de revisão (A) | `revisa: <id>`, `parecer ∈ {aceita, rebaixa(confianca_sugerida), sem-suporte, objeta(tipo)}`, `entrada: R-<pacote>`, `confianca_propria`, `sustentada_por[]`, `dados_que_fechariam`, `performer` | 0017 (campo renomeado nesta spec, §6.1) |
| `lacuna` (G) | `classe ∈ {necessario-nao-observado, nao-observavel, lacuna-telemetria, telemetria-adulterada}`, `motivo` (um dos `insuficiente(...)` do ADR 0002, ou um pré-requisito do ADR 0022), `subescopo`, `janela`, `dados_que_fechariam` | 0007, 0002, 0022 |
| `transicao` (T) | `de`, `para`, `alvo` (linha, hipótese, abstract); ao encerrar a linha, † `desfecho`, escopo com denominador e janela, fontes com cobertura, `revisar_quando`, `consumo_cti` | 0008, 0020 |
| `decisao` (D) | `tipo` (`override`, `pivo-fora-da-base`, `tlp_representacao`, `rejeita-objecao`, `reordena-backlog`, `orcamento`, `promocao`, `mapa-do-caso`, `limiar`), `justificativa`, `regras[]` (no override), `alvo` | 0008, 0006, 0012, 0016, 0019, 0020 |
| `correcao` (C) | `supersede: <id>`, `motivo`, o registro corrigido | 0008 |
| `artefato` (R) | `caminho`, `sha256`, `tipo_artefato ∈ {tecnica, vista, pacote-revisao, saida-revisao, handover, ficha-hunt, verificacao, julgamento.ach, sonda}`; por tipo: técnica (`executor`, `parametros`, `semente`, `versao_nucleo`, `ordem_entrada`, `threads`, `denominador`, `aprendizado`, `itens`, `n_total`, `corte`, `podados`); vista (`derivado_de`); handover (`destino`, `dono`, `conteudo[]`, `estado`, `nivel`, `prazo`, `motivo`); ficha de hunt (`hipotese`, `consultas`, `testado_em`, `veredito`, `cobertura_no_teste`, `revisar_quando`); reaproveitável (`validade{janela, fonte, denominador}`) | 0008, 0011, 0016, 0017, 0019, 0020 |

**Matriz papel × tipo** (R-A5; o especialista grava qualquer tipo):

| Papel | Pode gravar |
|---|---|
| `ferramenta:*` | `resultado`, `evidencia`, `artefato`, `lacuna` (falha de fonte) |
| `agente:investigador` | `linha`, `hipotese`, `passo`, `afirmacao`, `lacuna`, `transicao`, `decisao`, `correcao`, `artefato` |
| `agente:executor#n` | nada diretamente; a autocaptura grava como `ferramenta:*` com `performer.papel: executor` |
| `agente:contestador#n`, `agente:verificador`, `agente:revisor-deteccao` | `afirmacao` de revisão, `artefato` (`saida-revisao`, `verificacao`) |

Os registros do backlog (`cases/backlog.jsonl`, biblioteca do ledger) são `abstract` (AB) e `transicao`. A forma está na spec §11.

## 3. Comandos

| Comando | Faz | Grava | Rede | ADR |
|---|---|---|---|---|
| `cases.py new <slug> [--de-abstract AB-…]` | abre o caso e cria o ledger | `case.md`, ledger | não | AGENTS.md, 0008, 0020 |
| `cases.py add <tipo> …` | grava registro de agente ou especialista; aceita `--override` | ledger | não | 0008 |
| `cases.py evidencia --arquivo` | caminho universal de autocaptura | `evidencia` | não | 0008 |
| `cases.py importar-legado` | importa o `evidence-log.md` legado | ledger | não | 0008 |
| `cases.py render <id>` | regenera vistas e blocos gerados | vistas, `artefato` | não | 0008, 0016 |
| `cases.py relatorio <id> [--publico] [--com] [--entidade] [--exportar]` | compõe o relatório | `relatorio*.md`, `vistas/` | não | 0016 |
| `cases.py check <id> [--override] [--semantico N]` | regras epistêmicas e de integridade | `decisao` (override), `artefato` (semântico) | não (o semântico abre o runtime local) | 0015, 0018 |
| `cases.py proximo <caso> [--linha]` | gatilhos de movimento | nada | não | 0012 |
| `cases.py status` | casos abertos, próximo passo, disponibilidade por runtime | nada | não | AGENTS.md, 0022 |
| `cases.py index` | `INDEX.md` e índice entre casos | `INDEX.md`, `.indice/` | não | 0019 |
| `cases.py relacionados <caso> [--entidade]` | correspondências entre casos | nada | não | 0019 |
| `cases.py promover <caso>/<id> --destino` | promove para `knowledge/curado/` | `decisao`, arquivo curado | não | 0019 |
| `cases.py backlog` | abstracts vencidos e ordem | nada | não | 0020 |
| `cases.py pacote <caso> --papel <p> [--alvo]` | pacote de revisão | `work/revisao/`, `artefato` | não | 0017 |
| `cases.py revisar <caso> --papel <p>` | revisão em processo isolado | `artefato`, `afirmacao` de revisão | runtime local headless | 0017 |
| `cases.py disponivel [<caso>] [--capacidade] [--linha]` | disponibilidade calculada | nada | não | 0022 |
| `kbctl tecnica\|fase\|regras\|exemplos\|campos [--validar]\|cartao\|chave\|lol\|termo\|ameaca\|estado\|capacidade\|analitica` | consulta ao conhecimento | nada | **nunca** | 0009, 0014 |
| `kb fetch` / `kb build` / `kb diff` | atualiza o catálogo; só o `fetch` usa rede, e só por comando | `knowledge/catalogo/` | só `fetch` | 0009 |
| `motorctl ingerir\|reconstruir\|perfil\|op\|tecnica\|consulta\|bruto\|estado --caso` | motor local | `raw/telemetria/`, `work/`, `artefatos/`, ledger | **nunca** | 0013 |
| `fonte descrever\|validar\|executar\|amostrar` (biblioteca e CLI) | contrato de fonte | `evidencia`, `resultado` | conforme o adaptador; só leitura | 0003 |
| `detctl` | detecção offline | `deteccoes/` | **nunca** | 0004 |
| `dorkctl` | dorks (mantido) | ledger pela biblioteca | Google, conforme a campanha | AGENTS.md, 0008 |
| `scripts/avaliar.py verificar\|rodar\|pontuar\|comparar\|mutar\|uso` | avaliação | `evals/` | `rodar` abre o runtime local | 0021 |
| `scripts/doctor.sh [--quick] [--smoke <runtime>]` | verificação do harness | `.cti/disponibilidade/` | não | AGENTS.md, 0022 |
| `scripts/sync-agents.py` | gera configs, bloco de skills e índice | arquivos gerados | não | AGENTS.md, 0014 |

## 4. Chaves do vocabulário (`knowledge/curado/vocabulario.yaml`)

Valores mudam por commit (calibração K-1 a K-10 do ADR 0021), pela sobreposição de ambiente ou por `decisao` do caso. Nenhuma skill repete um número daqui (ADR 0014).

| Chave | Conteúdo | ADR |
|---|---|---|
| `eixos.*` | os valores da spec §3 | 0002 |
| `cobertura.limiares` | população 0,9; buraco 2 h ou 2×; campos 0,95 | 0010 |
| `cobertura.frases` | frase negativa e "ausência de evidência" | 0010, 0016 |
| `ciclo.orcamento.linha` | consultas 12, enriquecimento pago 5, sondas 3, contestação 3; 3 pivôs sem novidade | 0012 |
| `ciclo.hipoteses_abertas_max` | 3 | 0012 |
| `agentes` | `orcamento.caso`, `simultaneos: 4`, `rodadas_contestacao: 3`, `amostra_semantica` | 0017 |
| `motor.tetos` | a tabela de tetos do ADR 0013 §10 | 0013 |
| `backlog.pesos` | pesos iguais por fator | 0020 |
| `grounding.lexicos` | verbos causais e de negativa (pt-BR) | 0015 |
| `relatorio.mermaid` | 40 nós ou 60 arestas | 0016 |
| `navigator.estados` | estados de célula, cor e legenda | 0016 |
| `skills.ativacao` | ≥ 0,8 nos positivos; ≤ 0,1 de captura indevida | 0014 |
| `avaliacao.custo_max` | +25% | 0021 |

## 5. Força de cada regra

O ADR 0006 manda não travar o especialista. Na prática há quatro níveis, e toda regra está em exatamente um deles:

| Nível | Quando age | O que acontece | Regras |
|---|---|---|---|
| **N0 — bloqueio** | sempre | a ação não acontece | `deny` de `policy.json`; SIEM só leitura; nenhuma forma de detecção habilitada; chave nunca lida |
| **N1 — dado malformado** | na gravação | o registro é recusado, e não há override porque não é julgamento: é registro sem sentido | tipo desconhecido, campo obrigatório ausente, campo reservado, referência inexistente, `resultado`/`evidencia` fora de ferramenta, tipo fora da matriz do papel (R-A5), hipótese sem `refuta_se`, pivô sem `motivado_por` |
| **N2 — julgamento com override** | na gravação (`cases.py add`) | o registro é recusado com o motivo; com `--override "<justificativa>"` é gravado, junto com uma `decisao` exposta no relatório | R-V5, R-V6, R-G1, contenção de negativa (spec §8), R-X1, `sustentada` sem alternativa testada (R-V8) |
| **N3 — exigência de conclusão** | aviso em caso aberto; erro só ao marcar `concluido` | `concluido` exige `--override`, que grava `decisao` e entra no apêndice | G-1 a G-9; R-V7 a R-V11; R-G5, R-G6, R-G7; R-A1 a R-A4, R-A6; blocos obrigatórios (ADR 0016); marcador `escrever:` (ADR 0016) |
| **N4 — aviso** | sempre | só informa | disponibilidade `degradada`/`indisponivel` (ADR 0022); `pre_requisito_ausente` (ADR 0011); R-A1 fora de atribuição, `malicioso-confirmado` e C15; TLP mais restrito citado; verificador semântico; métricas de avaliação |

O N2 vale na gravação porque ali o erro é mais barato de corrigir, e o override o torna uma confirmação, não uma trava (ADR 0006). O N2 não se aplica a `passo`: nenhum passo de coleta é recusado por regra epistêmica (ADR 0018).

## 6. Decisões de consolidação

Ajustes feitos na Etapa B para que os contratos fechem entre si. Cada um é a correção mínima e aponta de onde veio.

### 6.1 `julgamento` × `parecer`

O ADR 0008 usa `afirmacao.julgamento` para o julgamento ICD 203. O ADR 0017 usou o mesmo nome para o parecer do revisor (`aceita`, `rebaixa`, `sem-suporte`, `objeta`). O nome do revisor passa a ser **`parecer`**, e `julgamento` fica com o sentido do ADR 0008. O ADR 0017 ganha nota de emenda.

## 7. Requisitos funcionais por componente

Cada requisito aponta a seção da spec que o contrata e o aceite que o verifica. A ordem dos componentes é a de dependência: cada um usa só os que vêm antes. Essa é a base da decomposição da Etapa C.

| Componente | ID | Requisito | Spec | Aceite |
|---|---|---|---|---|
| **Vocabulário** | RF-01 | `vocabulario.yaml` único com os eixos, limiares, orçamentos, tetos, léxicos e pesos do §4; schema validado | §3 | doctor: schema; nenhum valor redefinido fora dele |
| **Biblioteca do ledger** | RF-02 | `acrescentar` com envelope, IDs sob `flock`, cadeia `prev`, validação N1 e N2 do §5 e override | §5 | os seis caminhos do protótipo; 2×40 escritores |
| | RF-03 | campos do §2, inclusive os acréscimos †, e matriz papel × tipo | §5, §9 | R-A5 recusa; registro legado válido |
| | RF-04 | `importar-legado` e leitura de caso sem ledger | §5 | `check` num legado |
| **cases.py núcleo** | RF-05 | `new`, `add`, `evidencia --arquivo`, `status`, `index` sobre o ledger | §5, AGENTS.md | fluxo do `AGENTS.md` inalterado |
| | RF-06 | `render`: vistas do §1.2 com `derivado_de` | §5, §12 | vista reproduz o ledger; desatualização apontada |
| **kbctl e catálogo** | RF-07 | `kb fetch/build/diff`, `manifest.json`, licenças | §10 | dois builds iguais |
| | RF-08 | `kbctl` com os subcomandos do §3, sem rede | §10 | teste de socket; `T1562.001 → T1685`; `campos --validar` |
| | RF-09 | `tecnicas.yaml` (31), `chaves.yaml`, cartões iniciais, mapas de dados | §7, §10, §6 | schema; `estavel` com fixtures |
| **Contrato de fonte** | RF-10 | biblioteca `fonte` com `mock` e `arquivo`; manifesto, plano, resultado, envelope | §6 | cinco caminhos do mock; nenhuma escrita |
| | RF-11 | `secops` e `datadog` só contra cassetes | §6 | cassetes; credencial só do ambiente |
| **Motor** | RF-12 | fundação: store, ingestão JSONL/CSV, sandbox, tetos, COUNT-FIRST, `op.*`, executor stdlib e paridade | §6 | aceite do motor, primeira parte |
| | RF-13 | técnicas da onda 1 e formatos UDM, OCSF, Datadog, Zeek, EVTX | §6, §7 | controle positivo e negativo por técnica |
| | RF-14 | onda 2 e `L-F` opcionais | §7 | `indisponivel(<dep>)` sem a dependência |
| **Sonda de cobertura** | RF-15 | `cobertura.sonda` nos dois executores; cobertura por subescopo; contenção N2 da negativa | §8 | cenário do protótipo; negativa recusada e aceita com override |
| **Grafo de intrusão** | RF-16 | `op.arestas` por chave `ativa`, rastreio para trás e para frente com orçamento, lacunas R-G3, C15 | §4 | zero aresta causal sem mecanismo; escopo do gabarito |
| **Ciclo** | RF-17 | `proximo` com o menu, orçamento, pivô com `motivado_por`, ACH por código, Key Assumptions Check | §9 | oito gatilhos do protótipo |
| **Disponibilidade** | RF-18 | `disponivel` em duas camadas; retrato na `linha`; `doctor --smoke` | §10 | sem DuckDB; C13 sem `detctl`; agy `nao-verificada` |
| **Grounding e check** | RF-19 | G-1 a G-9, os níveis N3 e N4, `--override` com apêndice, legado só G-1 e G-2 | §12 | 7/7 falhas, 0 falso positivo |
| **Relatório** | RF-20 | `relatorio` por blocos calculados, marcadores com hash, ligação a A/E-id, públicos e TLP, exportações | §12 | três entregáveis; `--publico misp` em RED |
| **Agentes** | RF-21 | `pacote` e `revisar` nos quatro runtimes; `papeis.yaml`; R-A1 a R-A6 | §9 | hash de entrada e saída; lint do pacote |
| **Entre casos** | RF-22 | índice, `relacionados`, `promover`, R-X1, TLP RED | §10 | `ativo-proprio` separado; RED sem IDs |
| **CTI↔TH** | RF-23 | backlog, `new --de-abstract`, `cti-para-hunt.yaml`, handover, exportador MISP | §11 | MISP local do `vendor/misp-docker` |
| **Detecção** | RF-24 | `detctl`, `DET-NNN`, gates G1–G6, maturidade calculada | §13 | `candidato → testado-offline`; forma habilitada falha |
| **Skills** | RF-25 | leva 0: `skill.yaml`, verificações do `doctor`, bloco gerado, migração das 5 skills, baseline de ativação | §10 | doctor; `kbctl capacidade` |
| | RF-26 | levas 1 a 3, cada skill só quando os comandos que ela cita existem | §10 | evals por skill |
| **Avaliação** | RF-27 | `avaliar.py verificar` no `doctor`, cenários S01–S12 e gabaritos | §15 | autoteste do pontuador |
| | RF-28 | `rodar`, `pontuar`, `comparar` e `uso`; baseline B0 | §15 | regressão plantada vira ⚠ |
