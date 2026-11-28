# Contratos consolidados

Spec complementar da [spec central](../th-harness-evolution.md) (Etapa B). Reúne num lugar só os contratos que as decisões espalharam por várias seções e ADRs. São eles: onde cada coisa mora, os campos de cada registro do ledger, os comandos, as chaves do vocabulário e a força de cada regra.

Os ADRs guardam a fundamentação de cada decisão. A partir da Etapa B, a spec central e este arquivo são **normativos** para a implementação. A numeração dos ADRs não segue a ordem em que foram escritos, então "o mais recente" não decide nada sozinho. Toda divergência entre ADRs foi resolvida no §6, e o ADR afetado ganhou uma seção "Emendas" que aponta para ele. Uma divergência nova é bug a corrigir no §6, nunca escolha de quem implementa.

## 1. Onde cada coisa mora

### 1.1 Repositório

| Caminho | Conteúdo | Git | Dono (ADR) |
|---|---|---|---|
| `knowledge/catalogo/<classe>/<fonte>.jsonl`, `manifest.json`, `fontes.yaml`, `LICENSES/`, `NOTICE` | conhecimento compilado de terceiros | sim | 0009 |
| `knowledge/curado/capacidades.yaml` | catálogo C1–C15 (`id, nome, pergunta, desfecho, suficiencia, requer, maturidade`) | sim | 0001, spec §2 |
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
| `work/` (`motor.duckdb`, `tmp/`, `revisao/`, `journal.jsonl`) | store, pacotes de revisão e journal do hook (chamadas de tool, para a reconciliação passo × journal) | **não** | 0008, 0013, 0017 |
| `mapas/` | mapa de dados do caso (proposto pelo agente, com `decisao`) | sim | 0013 |
| `deteccoes/DET-NNN-<slug>/` | artefato de detecção | sim | 0004 |
| `handover/DET-NNN-<logica8>/` | pacote de handover de uma DET (`detctl pacote`), um por versão da lógica | sim | 0004, §6.17 |

### 1.3 Entre casos

| Caminho | Conteúdo | Git | Dono |
|---|---|---|---|
| `cases/INDEX.md` | índice gerado, como hoje | sim | AGENTS.md |
| `cases/.indice/entidades.jsonl` | índice de entidades entre casos | **não** | 0019 |
| `cases/backlog.jsonl` | backlog de abstracts | sim | 0020 |

## 2. Registros do ledger

**Envelope** (reservado e escrito pela biblioteca): `id`, `tipo`, `ts`, `autor`, `gravado_por ∈ {ferramenta, cli, legado}`, `prev`.

- **IDs:** `^[LHPXEAGTDCR]-\d{4}$`, como no protótipo (`E-0001`). No backlog, `AB-\d{4}`; na detecção, `DET-\d{3}`. O texto do relatório cita sempre a forma de quatro dígitos. É ela que separa `G-0001` (lacuna) de `G-1` (regra de grounding), `C-0001` (correção) de `C1` (capacidade) e `P-0001` (passo) de `P-20.4` (premissa).
- **`autor`** é canônico (ADR 0017): `agente:investigador`, `agente:executor#<n>`, `agente:contestador#<rodada>`, `agente:verificador`, `agente:revisor-deteccao`, `especialista:<id>`, `ferramenta:<nome>` ou `legado`.

Na tabela, os campos em **negrito** são obrigatórios: a falta deles é dado malformado (N1). Os campos marcados † foram acrescentados por ADRs posteriores ao 0008 e são opcionais, salvo onde se diz outra coisa.

| Tipo (prefixo) | Campos | Origem |
|---|---|---|
| `linha` (L) | **`titulo`**, **`capacidade`** (`Cn`), **`finalidade`**, **`escopo{entidades, terreno, janela, denominador}`**, `deriva_de[]`, `motivadores[]` (`AB-`, PIR/SIR †), `relacoes`; † `disponibilidade{estado, motivos, runtime, em}` (gravado pelo `add`); descritor completo (`raciocinio`, `fronteiras`) exigido só onde o ADR 0018 manda (N3) | 0008, 0018, 0020, 0022 |
| `hipotese` (H) | **`linha`**, **`texto`**, **`prediz[]`**, **`refuta_se[]`**; † `papel ∈ {principal, concorrente, alternativa-benigna, nula}`, `prioridade{impacto, testabilidade, custo, justificativa}`, `indicadores[{observavel, direcao, como_vigiar}]`, `deriva_de`, `origem_caso` | 0008, 0012, 0019 |
| `passo` (P) | **`linha`**, **`proposito`**, `testa`, `pai`, `plano` (ADR 0003), `tecnica: <id>@<versao>` (técnica analítica); † **`motivado_por` (E\|A\|D) quando há `pivo`**, `pivo{chave, alvo}`, `refina`, `mudou{o_que, por_que}`, `orcamento_reservado` | 0008, 0011, 0012, 0017 |
| `resultado` (X) | **`passo`**, **`execucao`**, **`observacao`**, **`cobertura`**, `evidencias[]`, `transparencia`, `linhas_devolvidas`, `linhas_totais`, `consulta_efetiva`; † `avalia: P-…` (sonda), `avisos[]` (ex.: `pre_requisito_ausente(<id>)`), `custo{tokens?, bytes_contexto, chamadas, tempo_s}`, `performer{tipo, papel, runtime, modelo, familia, contexto, sessao}` | 0003, 0008, 0010, 0011, 0013, 0017 |
| `evidencia` (E) | **`fonte`**, **`consulta`**, **`coletado_em`**, **`raw_sha256`** e o resto do envelope do ADR 0003; da ingestão, † `n_lidos`, `n_ok`, `n_rejeitados`, `n_dup`, `tz_assumida`, `ts_min`, `ts_max` | 0003, 0013 |
| `afirmacao` (A) | **`texto`**, **`base`**, **`confianca`**, **`sustentada_por[]`** (E/X/A locais, `<caso>/<id>`, `kb:`, URL), `linha`, `relacao` ou `no` (entidade, evento, ação), `avaliacao`, `julgamento` (ICD 203: palavra, faixa, confiança analítica); † `avalia_hipoteses[]`, `provisoria` | 0007, 0008, 0012, 0019 |
| `afirmacao` de revisão (A) | **`revisa: <id>`**, **`parecer ∈ {aceita, rebaixa(confianca_sugerida), sem-suporte, objeta(tipo)}`**, **`entrada: R-<pacote>`**, **`performer`**, `confianca_propria`, `sustentada_por[]`, `dados_que_fechariam`; `objeta(tipo)` com `tipo ∈ {explicacao-alternativa, premissa-fragil, evidencia-insuficiente, cobertura, regra-mal-aplicada, ancoragem}` | 0017, §6.1 |
| `lacuna` (G) | **`classe ∈ {necessario-nao-observado, nao-observavel, lacuna-telemetria, telemetria-adulterada}`**, **`texto`**, **`dados_que_fechariam`**, `motivo` (um `insuficiente(...)` do ADR 0002 ou um pré-requisito do ADR 0022), `linha`, `no`, `subescopo`, `janela` | 0002, 0007, 0008, 0022 |
| `transicao` (T) | **`alvo`** (L, H, AB, ou R de handover ou de detecção, §6.17), **`de`**, **`para`**, **`motivo`**; ao encerrar a linha, † `desfecho`, escopo com denominador e janela, fontes com cobertura, `revisar_quando`, `consumo_cti`, `pir{id, estado}` | 0008, 0020 |
| `decisao` (D) | **`texto`**, **`autor`**, `tipo ∈ {override, atestacao, pivo-fora-da-base, tlp_representacao, rejeita-objecao, reordena-backlog, orcamento, promocao, mapa-do-caso, limiar}`, `regras[]` (obrigatório no `override`), `alvo` | 0006, 0008, 0012, 0016, 0019, 0020 |
| `correcao` (C) | **`supersede: <id>`**, **`motivo`**, o registro corrigido | 0008 |
| `artefato` (R) | **`tipo_artefato`**, **`caminho`**, **`sha256`**; `tipo_artefato ∈ {tecnica, vista, pacote-revisao, saida-revisao, handover, ficha-hunt, verificacao, julgamento.ach, sonda}`; por tipo: técnica (`executor ∈ {duckdb, stdlib, …}`, `parametros`, `semente`, `versao_nucleo`, `ordem_entrada`, `threads`, `denominador`, `aprendizado`, `itens`, `n_total`, `corte`, `podados`); vista (`derivado_de`); handover (`destino`, `dono`, `conteudo[]`, `estado`, `nivel`, `prazo`, `motivo`; o estado muda por `transicao`); ficha de hunt (`hipotese`, `consultas`, `testado_em`, `veredito`, `cobertura_no_teste`, `revisar_quando`); reaproveitável (`validade{janela, fonte, denominador}`); verificação (`subtipo ∈ {narrativa, semantico}`) | 0008, 0011, 0016, 0017, 0019, 0020 |

**Datas de revisão.**
- `revisar_em` é sempre data (PIR, abstract).
- `revisar_quando` é condição ou data (desfecho da linha, ficha de hunt).
- `valido_ate` (índice entre casos) é derivado: a data do `revisar_quando`, se houver; senão, o fim da janela.

**Matriz papel × tipo** (R-A5; o especialista grava qualquer tipo):

| Papel | Pode gravar |
|---|---|
| `ferramenta:*` | `resultado`, `evidencia`, `artefato`, `lacuna` (falha de fonte) |
| `agente:investigador` | `linha`, `hipotese`, `passo`, `afirmacao`, `lacuna`, `transicao`, `decisao` (menos `atestacao`), `correcao`, `artefato` |
| `agente:executor#n` | nada diretamente; a autocaptura grava como `ferramenta:*` com `performer.papel: executor` |
| `agente:contestador#n`, `agente:verificador`, `agente:revisor-deteccao` | `afirmacao` de revisão, `artefato` (`saida-revisao`, `verificacao`) |

Os registros do backlog (`cases/backlog.jsonl`, pela biblioteca do ledger) são `abstract` (AB) e `transicao`. A forma está na spec §11, com `fronteira ∈ {interna, canal-cliente, externa}`.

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
| `kbctl tecnica\|fase\|regras\|exemplos\|campos [--validar]\|cartao\|chave\|lol\|termo\|ameaca\|estado\|capacidade\|analitica` | consulta ao conhecimento (`tecnica` = ATT&CK; `analitica` = `tecnicas.yaml`) | nada | **nunca** | 0009, 0014 |
| `kb fetch` / `kb build` / `kb diff` | atualiza o catálogo; só o `fetch` usa rede, e só por comando | `knowledge/catalogo/` | só `fetch` | 0009 |
| `motorctl ingerir\|reconstruir\|perfil\|op\|tecnica\|consulta\|bruto\|estado --caso` | motor local | `raw/telemetria/`, `work/`, `artefatos/`, ledger | **nunca** | 0013 |
| `fonte descrever\|validar\|executar\|amostrar` (biblioteca e CLI) | contrato de fonte | `evidencia`, `resultado` | conforme o adaptador; só leitura | 0003 |
| `detctl novo\|validar\|traduzir\|testar\|listar\|registrar-validacao\|lint\|estado\|pacote\|descartado` | detecção offline | `deteccoes/`, `handover/`, ledger (`artefato`; `transicao` no descarte e `decisao` no override, do autor) | **nunca** | 0004, §6.17 |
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
| `handover.nivel` | `report, dashboard, codigo, regra` | 0016, 0020 |

## 5. Força de cada regra

O ADR 0006 manda não travar o especialista. Na prática há cinco níveis, e toda regra está em exatamente um:

| Nível | Quando age | O que acontece | Regras |
|---|---|---|---|
| **N0 — bloqueio** | sempre | a ação não acontece | `deny` de `policy.json`; SIEM só leitura; nenhuma forma de detecção habilitada (é a restrição permanente "sem publicação automática"); chave nunca lida |
| **N1 — dado malformado** | na gravação | o registro é recusado, sem override: não é julgamento, é registro sem sentido | tipo desconhecido; campo obrigatório ausente (§2); campo reservado; referência inexistente; `resultado`/`evidencia` fora de ferramenta; tipo fora da matriz do papel (R-A5); hipótese sem `refuta_se`; pivô sem `motivado_por`; comando de caso sem caso aberto (`--caso`), porque sem caso não há onde gravar |
| **N2 — julgamento na gravação, com override** | em `cases.py add` | o registro é recusado com o motivo; com `--override "<justificativa>"` é gravado junto com `decisao{tipo: override, regras[]}`, exposta no relatório | R-V5, R-V6, R-G1; contenção de negativa (spec §8); R-X1; `sustentada` sem alternativa testada (R-V8) |
| **N3 — exigência de conclusão** | aviso em caso aberto; erro só ao marcar `concluido` | `concluido` exige `--override`, que grava `decisao` e entra no apêndice | G-1 a G-9; R-V7, R-V9, R-V10, R-V11; R-G5, R-G6, R-G7; R-A1 (só atribuição), R-A2, R-A3, R-A6; blocos obrigatórios e marcador `escrever:` (ADR 0016); descritor completo da linha (ADR 0018) |
| **N4 — aviso** | sempre | só informa | disponibilidade `degradada`/`indisponivel` (ADR 0022); `pre_requisito_ausente` (ADR 0011); R-A1 nos outros vereditos; R-A4; mais de 3 hipóteses abertas por linha; checklist PEAK do `encerrar`; TLP mais restrito citado; verificador semântico; métricas de avaliação |

- **Por que o N2 age na gravação:** ali o erro é mais barato de corrigir, e o override faz da recusa uma confirmação, não uma trava (ADR 0006).
- **O N2 não se aplica a `passo`:** nenhum passo de coleta é recusado por regra epistêmica (ADR 0018).
- **Caso sem próximo passo:** o `cases.py check` sai com erro para caso aberto sem **Próximo passo** (regra atual do `AGENTS.md`). Isso é N1 do `case.md`, porque o caso é a memória entre sessões e fica sem o que a próxima precisa. Não impede coleta nem investigação.

## 6. Decisões de consolidação (Etapa B)

Correções mínimas para que os contratos fechem. Cada uma diz de onde vem a divergência e qual lado prevalece. Os ADRs citados ganharam uma seção "Emendas" que aponta para cá.

### 6.1 `julgamento` × `parecer`

O ADR 0008 usa `afirmacao.julgamento` para o julgamento ICD 203. O ADR 0017 usou o mesmo nome para o parecer do revisor. O revisor passa a gravar **`parecer`**, e `julgamento` fica só com o sentido do ADR 0008.

### 6.2 Recusa na gravação × aviso em caso aberto

O ADR 0010 e a spec (§5, §8, §9, R-X1) recusam na gravação. O ADR 0018 diz que, em caso aberto, o que falta é só aviso. Os dois valem, em níveis diferentes:
- a "lista do que falta" do ADR 0018 é o N3: G-*, R-V7 a R-V11, blocos;
- as recusas na gravação são o N2, sempre com override.

Isso emenda o ADR 0018 e o ADR 0006. Este último dizia que o `check` só recusa ao concluir; o `cases.py add` também recusa, mas o override torna a recusa uma confirmação.

### 6.3 Onde mora o override

O ADR 0006 falava em override "no `case.md`", e o ADR 0008 num campo embutido no registro. Prevalece o ADR 0015: `decisao{tipo: override, regras[], justificativa}` no ledger, e o registro gravado com override aponta para ela. O `case.md` pode resumir em prosa.

### 6.4 R-A1

A contestação isolada é obrigatória só para atribuição, como manda o ADR 0018. O ADR 0017 já se subordinava a ele, mas a spec tinha copiado uma lista mais larga.
- `malicioso-confirmado` exige a atestação da R-V10, que pode ser uma revisão isolada com `parecer: aceita` ou uma `decisao{tipo: atestacao}` do especialista.
- O escopo de C15 exige as pendências da R-G6.
- `mesmo-contexto` nunca conta.

### 6.5 `indisponivel(runtime)`

O ADR 0005 e partes da spec usavam `indisponivel(runtime)` para qualquer falta de camada. Prevalece o ADR 0022: `indisponivel` só para `deny` e restrições permanentes, e `degradada` para o resto, inclusive a falta de revisão isolada.

### 6.6 Controle da cobertura verificada

O ADR 0003 exigia "controle positivo". Prevalece o ADR 0010: qualquer controle (`positivo`, `positivo-de-classe`, `relaxado`, `declarado`), rotulado.

### 6.7 `formalismo: leve` no `proximo`

O ADR 0018 dizia que o campo "só silencia avisos". A spec acrescentou que ele também reduz os gatilhos do `proximo` a parada, escalada e negativa sem cobertura. Fica valendo o efeito da spec, já que ele também só reduz ruído e não muda o que a conclusão exige. O ADR 0018 foi emendado.

### 6.8 Lacunas e nós do grafo

- "Não observável" é a classe `nao-observavel` do registro `lacuna`, separada de `lacuna-telemetria`. A grafia é com hífen em todos os enums; o ADR 0010 usava `nao_observavel`.
- Os nós de lacuna e de hipótese do grafo são os próprios registros G e H. `afirmacao.no` vale só para entidade, evento e ação.

### 6.9 Relatório

- O esqueleto comum ganha `escrever:conclusao`, porque o ADR 0016 manda o LLM escrever a conclusão.
- As unidades verificáveis do grounding são as dos blocos `escrever:`. Os blocos gerados ficam isentos, cobertos por G-7.
- Prevalece o marcador do ADR 0016, com `ledger`, `sha` e fechamento.

### 6.10 Executores do motor

`L-D` tem dois executores, `duckdb` (núcleo) e `stdlib` (oráculo); `L-F` é classe de técnica, não dependência.

### 6.11 Handover e MISP

- `destino` segue o ADR 0020.
- `nivel ∈ {report, dashboard, codigo, regra}` fica no vocabulário.
- O estado do handover muda por `transicao` com alvo `R-…`, porque o registro é imutável.
- No MISP não entra afirmação com override; o ADR 0020 foi emendado com isso.

### 6.12 Fronteira × superfície

O abstract do ADR 0020 usava `superficie ∈ {corporativo, canal-digital, externo}`. O glossário já tinha esse conceito como **fronteira de observação**, com o _Evite_ "superfície". O campo passa a ser `fronteira ∈ {interna, canal-cliente, externa}`, e `superficie` fica só para a superfície de API de uma fonte (ADR 0003).

### 6.13 Nomes e formas

- `indisponivel`, `fallback` e `degradada` seguem a forma `<estado>(<classe>: <valor>)`.
- `kbctl tecnica` = ATT&CK; `kbctl analitica` = técnica analítica. O _Evite_ "analítica" do glossário passa a valer só para a prosa.
- O `papel` da entidade no índice se chama `papel_entidade`, e a origem dele está na spec §10.
- `verificacao` ganha `humana`.
- A disponibilidade lê `depende_de`, e não `pre_requisitos`, das técnicas.
- O requisito do C4 sai `nao-verificada`, e não `desconhecida`.
- As capacidades de runtime são sete, incluindo `executor-de-lote`.
- As ferramentas novas recebem o caso como `--caso`; o `dorkctl` mantém `--case` por compatibilidade, e o `cases.py` recebe o caso como argumento posicional.

### 6.14 Detecção

O G6 (paridade da forma nativa com a lógica de referência) depende da plataforma. Por isso fica em `pendente_online`, e `testado-offline` exige G1–G5.

### 6.16 `decisao.tipo_decisao` (Etapa C)

O campo `tipo` da `decisao` (`override`, `atestacao`, …) colidia com o `tipo` reservado do envelope. Por isso passa a ser `tipo_decisao`, em paralelo a `tipo_artefato`. Isso vale onde quer que este arquivo, a spec ou um ADR escreva `decisao{tipo: …}`.

### 6.15 Catálogo de capacidades

Os IDs `C1`–`C15` são estáveis desde a Etapa B. O catálogo mora em `knowledge/curado/capacidades.yaml`, e a tabela está na spec §2.

### 6.17 Subcomandos do `detctl` (H-14)

A spec §13 e o ADR 0004 dão a maturidade e o handover, mas não os subcomandos. O que se decidiu:

- **`lint`** é só leitura e não muda a maturidade. Reaproveita G1–G3, confere N0, traduz em memória e passa o lint estrutural das formas (aviso se `nativo/` difere da tradução), confere se as fixtures existem e se leem (sem executá-las) e se a origem cita afirmação e evidência vigentes e do tipo certo. Não grava `gates.json`, `nativo/`, `README.md`, `status:` nem ledger; sai 1 com erro.
- **`estado`** é só leitura e usa o mesmo cálculo de maturidade do `validar`. Mostra o que falta para o próximo status: gates e edições em `candidato`; G6, pacote e atestação em `testado-offline`. O histórico são os artefatos da DET, as decisões com `alvo` nela e as transições sobre esses artefatos, na ordem do ledger.
- **`descartado`** é decisão de `agente:investigador` ou `especialista:*`, nunca da ferramenta (R-A5). Grava `transicao{alvo: <último artefato deteccao da DET>, para: descartado(<motivo>)}` do autor, o que estende `transicao.alvo` R, antes só de handover. Grava também `descarte.json` e um `artefato` da ferramenta com esse status. O descarte é terminal e vale para qualquer versão da lógica: para retomar, abre-se outra DET, e o número não é reaproveitado. `registrar-validacao` e `pacote` passam a recusar a DET; o `validar` ainda roda, só como histórico. Handover aberto vira aviso.
- **`pacote`** grava em `handover/<DET>-<logica8>/`, fora de `deteccoes/` para não mudar o hash da DET, um por versão da lógica. Leva a regra, as formas (todas desabilitadas), as fixtures, os gates, `origem.json` (os registros citados, copiados do ledger), `manifesto.json` (status, `pendente_online`, FP declarado, das fixtures, do corpus `--eventos` e o medido, hashes por arquivo, TLP) e `HANDOVER.md`. É registrado como `artefato handover` (destino `de`, nível `regra`, estado `proposto`) por `ferramenta:detctl`, e o estado muda pelo `cases.py handover`. O pacote é determinístico: repetir não grava registro novo. DET `candidato` só entra com `--override`, que grava `decisao{tipo_decisao: override, regras: [pacote-de-candidato]}` do autor, exposta no manifesto (ADR 0006). Forma habilitada (N0) e DET descartada são recusadas sem override.

### 6.18 Mock com perfis e forma comum nos SIEMs (H-12, H-13)

O ADR 0003 dá a forma comum e o mock, mas não o mapeamento. O que se decidiu:

- **Mock.** Perfis em `knowledge/curado/fonte/mock-perfis.yaml`, cada um com `espera` (estado de execução e cobertura da sonda), sobreponíveis por `--config`. O mock só aceita a forma comum, avaliada por `casa_filtro` como no `arquivo`; nativa é `nao-executado(validacao)`, e regra YARA-L é recusada como "validação que exigiria escrita". Campo de `nao_registra` no filtro e campo de rótulo (gabarito, veredito) são erro de validação. Restrição de leitura parcial torna a contagem inexata (sem atalho pelo zero) e devolve `parcial(sem-permissao)` com o visível.
- **Sonda.** O manifesto ganha `sem_permissao` (lista de entidades ou `"*"`), que vira `insuficiente(sem-permissao)` por entidade (`lacuna-telemetria`). A sonda pela fonte cobre `arquivo` e `mock`; leitura que falha (cota, timeout, credencial) grava `lacuna` e sai 1, sem sonda vazia.
- **Tradução.** `secops` e `datadog` aceitam `{"filtro": …}` (o Datadog também com `dialeto`/`corpo` para agregar). A tradução inverte o mapa da fonte com a semântica de `aplicar_mapa` e `casa_filtro`; `ts_de`/`ts_ate` estreitam a janela. A consulta traduzida é a `consulta_efetiva`, e `evidencia.parametros.forma_comum` guarda filtro, tradução, ressalvas e notas. Condição sem tradução exata é erro de validação, nunca descartada; tradução com semântica diferente (campo repetido no UDM, maiúsculas no Datadog, presença de enum) vira aviso `tradução:`.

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
| | RF-09 | `capacidades.yaml` (C1–C15), `tecnicas.yaml` (31), `chaves.yaml`, cartões iniciais, mapas de dados | §7, §10, §6 | schema; `estavel` com fixtures |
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

## 8. Mudanças no `AGENTS.md` por entrega

O `AGENTS.md` muda **junto com a entrega que torna a regra nova real**, nunca antes. Enquanto isso, o fluxo atual vale para todos os casos. Caso legado continua como hoje.

| Entrega (RF) | Trecho atual do `AGENTS.md` | Passa a dizer |
|---|---|---|
| ledger e `cases.py` núcleo (RF-02 a RF-06) | passo 3: "Registre cada coleta em `evidence-log.md` (`E-0001`…), as respostas brutas em `raw/` e os indicadores em `iocs.csv`" | a coleta é gravada por ferramenta (autocaptura ou `cases.py evidencia`); `evidence-log.md` e `iocs.csv` são gerados por `cases.py render`. O `templates/case/` perde os dois arquivos editáveis |
| idem | passo 1: "Pronto quando `case.md` tiver pergunta ou hipótese, escopo e base" | pergunta e escopo como `linha` no ledger; `case.md` com base e resumo |
| idem | "Escopo ancorado": "registre a resposta em `case.md`" | grave a `decisao{tipo: pivo-fora-da-base}`; prosa opcional no `case.md` |
| idem | "Lacuna explícita": "vira linha em **Lacunas**" | vira registro `lacuna`; o `case.md` só resume |
| idem | passo 5: "Pronto quando o `check` estiver limpo" | "sem erro": avisos de caso aberto são a lista do que falta |
| `cases.py relatorio` (RF-20) | passo 4: "no formato de `templates/case/relatorio.md`" | gere com `cases.py relatorio` e escreva só os blocos `escrever:` |
| `cases.py revisar` (RF-21) | "Atribuição a ator exige ACH e duas fontes independentes" | acrescenta a contestação isolada (`cases.py revisar`) |
| skills leva 0 (RF-25) | lista manual "Investigue com a skill do tipo de alvo" | bloco `skills` gerado por `sync-agents.py` |
| cada entrega | tabela "Mapa" | acrescenta `knowledge/`, `evals/`, `scripts/motor/`, `.cti/`, `cases/.indice/`, `cases/backlog.jsonl` conforme existirem |
