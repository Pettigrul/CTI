# 00 — Arquitetura atual sob a ótica de Threat Hunting (BASELINE CONGELADO)

> **Data da auditoria:** 2026-10-13
> **Escopo:** `~/projetos/CTI` — pipeline de CTI + camada agentic do Claude Code.
> **Método:** inspeção estática de código, schema, config, workflows e testes.
> **Regra aplicada:** documentação NÃO é prova de implementação. Toda classificação aponta
> arquivo e, quando possível, linha.
> **Status:** congelado. Não reinterpretar retroativamente para favorecer soluções externas.
> **Relação com auditoria anterior:** existe um baseline de 2026-10-13 com foco em CTI em
> `research/cti-benchmark/00-current-architecture.md`. Este documento **não o substitui**:
> reusa e re-verifica seus achados estruturais e os reavalia sob a ótica de Threat Hunting,
> que é um domínio diferente. Divergências de classificação entre os dois documentos são
> esperadas e intencionais (a mesma capacidade pode ser "alta" para CTI e "ausente" para TH).

---

## 1. O achado que condiciona toda a auditoria

**Este projeto não é um projeto de Threat Hunting, e isso é uma decisão arquitetural
declarada, não um esquecimento.**

`CTI-pipeline/docs/LIMITES.md` §8, seção "O que esta arquitetura NÃO faz":

> **Detecção.** Isto é inteligência, não SIEM. A pipeline produz blocklist e contexto;
> quem detecta é outra ferramenta.

Evidência corroborante por varredura de código. Varredura de 20 termos canônicos de threat
hunting sobre **todo o código do projeto** (`CTI-pipeline/src`, `CTI-pipeline/config`,
`CTI-pipeline/tests`, `CTI-pipeline/docs`, `.claude/`, `docs/`, `scripts/` — excluídos
`refs/`, `vendor/` e `ASM/`, que não são o projeto):

| Termo | Arquivos | Natureza dos hits |
|---|---|---|
| `hunt` | **0** | — |
| `hypothesis` | **0** | — |
| `kql`, `spl`, `es\|ql`, `sigma`, `osquery`, `velociraptor` | **0** | — |
| `splunk`, `sentinel`, `defender`, `crowdstrike`, `kibana` | **0** | — |
| `langgraph`, `langchain`, `chroma`, `faiss`, `embedding` | **0** | — |
| `elastic` | 2 | ambos citando Elastic como **custo evitado** (`docs/ARCHITECTURE.md:64`, `schema.sql:7`) |
| `vector` | 4 | todos `cvss_vector` — campo de CVSS, não embedding |
| `spl` (substring) | 6 | todos `.split()` / `rsplit()` — falso positivo léxico |

Conclusão: **zero capacidade de threat hunting implementada, e zero vestígio de intenção
de implementá-la.** Não há SIEM, EDR, telemetria de endpoint, linguagem de consulta de
telemetria, Sigma, nem framework agentic.

Isto significa que a Fase 4 (gap analysis) **não é um exercício de preencher lacunas de um
sistema de hunting incompleto**. É uma decisão de produto: revisitar deliberadamente uma
fronteira arquitetural que o projeto documentou e defendeu, ou construir um sistema irmão.
Tratar os ~28 "gaps" de hunting como dívida técnica deste projeto seria um erro de leitura.

---

## 2. Inventário do workspace — quatro coisas distintas

| Diretório | Natureza | Volume | É "o projeto"? |
|---|---|---|---|
| `CTI-pipeline/` | Pipeline de CTI próprio | **3.366 linhas** em `src/` (12 `.py` + 1 `.sql`) | **Sim** |
| `.claude/` | Harness do Claude Code: 1 skill + settings | 2 arquivos | **Sim** (camada agentic) |
| `ASM/` | Projeto irmão de Attack Surface Management | ~8,2k arquivos · 2,9 GB | Não (fonte do inventário) |
| `refs/` | 5 clones de referência (IntelMQ, IntelOwl, OpenCTI, Tenzir, Yeti) | ~21k arquivos · 3,4 GB | Não (material de estudo) |
| `vendor/` | MCP servers vendorizados (shodan, misp, cti-extra, misp-docker) | ~3,3k arquivos | Não (dependência do harness) |

Workspace total: 7,1 GB, ~31,9k arquivos. **Menos de 0,02% disso é código do projeto.**
Qualquer métrica de "tamanho do projeto" que inclua `refs/` ou `ASM/` está errada.

**Duas camadas que não se conhecem** (achado estrutural central, re-verificado):

1. **Pipeline determinística** (`CTI-pipeline/`): Python stdlib, batch, orientada a PIR.
   Não é agentic, não usa MCP. LLM entra em **um** passo de scoring aditivo.
2. **Camada agentic** (`.claude/`): uma skill de 125 linhas sobre 8 MCP servers, em sessão
   interativa do Claude Code.

A pipeline não invoca MCP; a skill não lê o banco `cti.*`. Um IOC investigado na skill não
vira evento em `cti.events`; uma correlação do banco não dispara investigação.

---

## 3. A pipeline determinística (`CTI-pipeline/`)

### 3.1. Stack

| Camada | Tecnologia | Evidência |
|---|---|---|
| Linguagem | Python 3, **stdlib apenas** no core (`urllib`, `json`, `concurrent.futures`) | `src/collect/sources.py` (`_req` sobre `urllib`) |
| Deps externas | `pyyaml`, `psycopg2`/`pg8000` — opcionais e degradáveis | `src/orchestrator/manifest.py:60-64` |
| Persistência | PostgreSQL, schema `cti` — 20 tabelas + 7 views | `src/ingester/schema.sql` (405 ln) |
| Orquestração | GitHub Actions por cadência + CLI | `.github/workflows/intel-collect.yml` (131 ln) |
| Infra | OpenTofu/Terraform → AWS (RDS, Lambda, S3) | `infra/main.tf` |
| Visualização | Grafana, dashboard gerado por código | `Grafana/gen_intel.py` |
| LLM | Gateway OpenAI-compatível de terceiro | `src/enrich/ai_relevance.py:36` |

**Ausência deliberada de framework.** Sem LangChain, LangGraph, LlamaIndex, Celery,
FastAPI, ORM. O core degrada para DEFAULTS sem o YAML (`manifest.py:77`).

### 3.2. Módulos (LOC verificado)

```
src/
├── orchestrator/  run_intel.py 297 · manifest.py 138
├── collect/       sources.py 774 · asm_inventory.py 210 · selftest_sources.py 91
├── normalize/     harmonize.py 215
├── correlate/     asm_join.py 303
├── enrich/        ai_models.py 242 · ai_relevance.py 205
└── ingester/      ingester.py 334 · schema.sql 405 · db.py 78 · lambda_entry.py 74
                                                              TOTAL 3.366
```

### 3.3. Fluxo

```mermaid
flowchart TD
    A["GitHub Actions<br/>cadência 6h/24h/7d"] --> B["run_intel.py"]
    B --> C{"manifest.M<br/>config/feeds.yaml + DEFAULTS"}
    C --> D["ioc_reputation"]
    C --> E["vuln_intel"]
    C --> F["brand"]
    C --> G["adversary"]
    D & E & F & G --> H["harmonize_many<br/>ontologia IntelMQ + dedup_hash"]
    H --> I["desscoring GreyNoise"]
    I --> J["&lt;fase&gt;.jsonl"]
    J --> K["asm_inventory<br/>inventário do ASM-recon"]
    J --> M["ingester.py → Postgres cti.*"]
    M --> N["asm_join: 7 regras SQL → cti.correlations"]
    N --> O["ai_relevance: LLM → cti.relevance (ADITIVO)"]
    O --> P["views v_pir_* → Grafana"]
    B --> Q["resumo.json: erros/avisos/fontes vazias"]

    style N fill:#2d5016,color:#fff
    style O fill:#5c3a00,color:#fff
```

**Invariantes de engenharia** (verificáveis no código — e são a parte mais forte do projeto):

- Cada etapa é **aditiva e isolada**: fonte que quebra não derruba a fase; fase que quebra
  não derruba a rodada; IA que quebra não impede o banco de receber (`run_intel.py:16-19`).
- **Nunca falhar em silêncio**: todo erro vira linha no resumo e em `cti.sources.ultimo_erro`
  (`run_intel.py:70`, view `v_saude_fontes` em `schema.sql:399`).
- **Zero resultados ≠ sucesso**: fonte vazia é registrada separadamente (`run_intel.py:82-84`).
- **A IA só ACRESCENTA**: anotação vive em `cti.relevance` e as views usam `LEFT JOIN` de
  propósito — linha ausente significa "IA não rodou", nunca "não é relevante"
  (`ai_relevance.py:8-11`).
- **Erro de fonte não falha o workflow; erro de banco sim** (`run_intel.py:292`).

Estas cinco invariantes são diretamente transplantáveis para um harness de hunting e são o
ativo de maior valor do projeto para a arquitetura-alvo. Ver §7.

### 3.4. Dados

| Camada | Tabelas | Função |
|---|---|---|
| **Evento** | `events`, `observables`, `sources`, `runs` | linha canônica append-only (ontologia IntelMQ/RSIT) |
| **Grafo STIX-lite** | `entities`, `relationships`, `observable_entity`, `attack_techniques`, `entity_techniques`, `reports` | modelo do OpenCTI em forma relacional, sem Elastic |
| **Inventário** | `assets`, `asset_tech`, `asset_cve_lead`, `asset_exposure` | espelho do ASM-recon — correlação como JOIN local |
| **Produto** | `correlations`, `relevance`, `vulns`, `brand_alerts`, `ransomware_victims` | o que o analista consome |

Decisões de modelagem relevantes para hunting:

- `dedup_hash` é hash de **conteúdo semântico**, não do JSON cru (`schema.sql:49-51`, testado
  em `tests/test_harmonize.py:33`). Padrão reusável para deduplicar achados de hunt.
- Três tempos separados: `time_source` / `time_observed` / `first_seen` (`schema.sql:56-61`).
  Pré-requisito de qualquer análise temporal séria.
- `confiabilidade` da fonte entra no score mas **nunca é portão** (`schema.sql:21-23`).
- `benigno` (desscoring GreyNoise) **marca, não apaga** (`schema.sql:102-104`).
- `pg_trgm` + GIN para similaridade de nome de ator e typosquat (`schema.sql:12,130`).

**Grafo sem arestas — RE-VERIFICADO nesta auditoria.** `ingester.py` escreve 14 tabelas
(`cti.sources:53`, `events:63`, `observables:77`, `vulns:91`, `brand_alerts:113`,
`ransomware_victims:124`, `reports:130`, `attack_techniques:137`, `entities:146`,
`assets:157`, `asset_tech:169`, `asset_cve_lead:174`, `asset_exposure:179`, `runs:307`)
e **nunca** escreve `cti.relationships`, `cti.observable_entity` nem `cti.entity_techniques`
(grep: zero ocorrências). Consequência: existem nós de ator e nós de técnica ATT&CK, mas
**nenhuma aresta ator→técnica**. O PIR-6 ("que TTPs os atores do meu setor passaram a
usar") depende exatamente da ligação ausente, e sua view (`schema.sql:392-395`) faz JOIN
sobre `entity_techniques` — uma tabela que nunca recebe linha. **A view retorna vazio por
construção.**

Isto é relevante para hunting: a tabela `attack_techniques` sugere mapeamento ATT&CK, mas o
mapeamento não é navegável.

### 3.5. Correlação — o produto final

7 regras, **SQL determinístico sem LLM**, cada linha com `motivo` auditável em português
(`src/correlate/asm_join.py`):

| Regra | O que casa | PIR | Estado |
|---|---|---|---|
| R1 `cve_x_tech` | CVE (KEV/EPSS) × tecnologia+versão exposta | PIR-1 | **bloqueada** (`ASM_RECON_TOKEN`) |
| R2 `cve_x_lead` | CVE × lead do próprio ASM | PIR-1 | **bloqueada** (idem) |
| R3 `ioc_x_meu_ip` | IOC apontando para IP/domínio próprio | PIR-5 | destravada |
| R4 `typosquat_x_marca` | domínio parecido, vivo, com MX/cert | PIR-2 | destravada |
| R5 `leak_x_dominio` | credencial/stealer no domínio próprio | PIR-3 | destravada |
| R6 `ransomware_x_setor` | grupo ativo no setor/país | PIR-4 | destravada |
| R7 `ator_x_setor` | ator cujo alvo histórico é o setor | PIR-6 | destravada |

Score é **soma de sinais explicáveis, não modelo** — pesos centralizados em `SCORES`:
`kev`=40, `epss_alto`=20, `cvss_critico`=15, `versao_exata`=25, `produto_apenas`=8,
`host_vivo`=10, `origem_confirmada`=10. Justificativa no código: *"score espalhado pelo SQL
vira folclore"*.

**Nota crítica de leitura:** estas são regras de correlação de *inteligência* (IOC × ativo
próprio), **não** analytics de detecção sobre telemetria. Confundir as duas coisas é o erro
mais fácil de cometer nesta auditoria. R3 é o mais próximo de um "hunt": procura IOC
externo apontando para infraestrutura própria — mas opera sobre feeds de reputação, não
sobre logs de endpoint ou rede.

**Bloqueio de prioridade:** R1/R2 — as únicas de severidade crítica no PIR-1 — são
justamente as que não rodam, por falta de `ASM_RECON_TOKEN`.

### 3.6. Camada de IA

Um único ponto de uso de LLM: `ai_relevance.anotar()`.

- **Entrada:** correlações já confirmadas, só metadado (CVE, produto, host, motivo). Nunca
  corpo de página, credencial ou conteúdo de paste (`ai_relevance.py:18-19`).
- **Saída:** `{score, justificativa, acao}` JSON estrito (`ai_relevance.py:49-52`).
- **Cadeia de fallback** sobre 4 famílias de provedores distintos, porque "família cai
  junta" (`ai_models.py:74-79`).
- **Descoberta dinâmica de modelos** via `/v1/models`, com interseção contra lista de
  preferência de bench real (`ai_models.py:15-18,46-61`).
- **Orçamento por rodada** (default 400), gastando nos de maior score determinístico
  primeiro; o resto tenta na rodada seguinte (`ai_relevance.py:144-147`).
- **Alarme de degradação**: >30% de respostas via fallback → grita (`ai_relevance.py:196`).
- Viés do modelo primário **medido e documentado** (15 achados, 3 repetições): conservador,
  erra para baixo (`ai_models.py:63-73`). A análise de variância é explícita ("com 5 casos,
  a variância engole a diferença de qualidade").

Esta é a parte do projeto com maior maturidade de **disciplina de LLM** e é diretamente
reusável num harness de hunting (orçamento, fallback, minimização de dados, alarme de
degradação, bench com variância).

---

## 4. A camada agentic (`.claude/`)

### 4.1. O que existe

| Componente | Estado | Evidência |
|---|---|---|
| Skills | **1**, 125 linhas | `.claude/skills/cti-investigation/SKILL.md` |
| MCP servers | **8 configurados** | `.mcp.json` |
| Subagents | **nenhum** | não existe `.claude/agents/` |
| Hooks | **nenhum** | `settings.local.json` sem chave `hooks` |
| Harness próprio | **nenhum** | é o harness do Claude Code |

### 4.2. Os 8 MCP servers

| Servidor | Transporte | Domínio | Relevância p/ hunting |
|---|---|---|---|
| `virustotal` | npx | hash/URL/IP/domínio + comportamento de sandbox | enriquecimento de IOC |
| `gti` | uvx | Google TI: atores, campanhas, ATT&CK tree | **research de TTP** |
| `shodan` | node (vendor) | infra exposta, CVE/KEV/EPSS | superfície, não telemetria |
| `misp` | uv (vendor) | consulta/criação de eventos e atributos | **store de caso** |
| `dnstwist` | binário | permutações de domínio | brand abuse |
| `mitreattack` | uvx | ATT&CK estruturado (9 tools) | **mapeamento ATT&CK** |
| `cti-extra` | uv (próprio) | Censys, urlscan, WhoisXMLAPI (7 tools) | infra, evidência visual |
| `darknet` | npx | ~60 tools / 16 fontes | reputação, vazamento, ransomware |

**Nenhum dos 8 acessa telemetria interna.** Todos são fontes externas de inteligência ou
de superfície de ataque. Não há conexão com SIEM, EDR, XDR, data lake, nem endpoint.
Para hunting, a camada de ferramentas atual cobre **threat research** e **IOC enrichment**,
e nada do ciclo de investigação sobre dados próprios.

### 4.3. A skill

`cti-investigation` é um **playbook procedural de tool routing**: 7 fluxos por tipo de alvo
(domínio, IP, hash, URL, e-mail, brand/typosquat, ator/campanha), com ordem explícita de
custo ("grátis/rápido primeiro, pago/lento por último") e critério de parada ("pare cedo se
já houver evidência suficiente").

Pontos fortes reais, com linha:
- Política de escopo e autorização no topo (`SKILL.md:12`).
- Regra de não submeter amostra interna a sandbox público sem confirmar (`SKILL.md:13`) —
  justificada por consequência operacional (alertar o operador da campanha).
- "Consulte o MISP primeiro" como economia de cota (`SKILL.md:14`).
- Instrução anti-alucinação: ferramenta sem key → sinalizar lacuna, **não inventar dado**
  (`SKILL.md:15`).
- Exigência de **confirmar a gravação** no MISP após escrever, motivada por bug observado
  (`SKILL.md:109`).
- Seção "Gaps conhecidos" declarando o que NÃO existe (`SKILL.md:121-125`).

O padrão "declare seus gaps dentro da própria skill" é bom design de harness e vale manter.

### 4.4. O que a camada agentic NÃO tem

- Nenhum subagent — toda investigação roda no contexto principal.
- Nenhum contrato de entrada/saída formal (sem schema, sem exemplo validável).
- Nenhuma memória entre investigações — cada sessão começa do zero.
- Nenhum estado persistente, checkpoint ou retomada.
- Nenhum eval, nenhuma regressão.
- Nenhuma defesa técnica contra prompt injection vindo de conteúdo externo (relatório de
  vendor, página escaneada por urlscan, README de IOC, comentário de MISP).
- Nenhuma contabilidade de custo/token por investigação.
- Nenhum gate técnico de aprovação humana para escrita (criar evento MISP, submeter
  amostra) — apenas instrução em linguagem natural, que o modelo pode ignorar.

### 4.5. Achado de segurança — credenciais em claro

`.claude/settings.local.json` contém **11 chaves de API em texto plano** no bloco `env`
(Censys, Shodan, VirusTotal, urlscan, WhoisXMLAPI, OTX, Pulsedive, AbuseIPDB, abuse.ch,
Hybrid Analysis). *(Valores não reproduzidos aqui, por política.)*

Mitigação existente: o arquivo está no `.gitignore` (linha `.claude/settings.local.json`),
e `.env*` também. Portanto **não há exposição por versionamento**.

Risco residual real:
1. **Duplicação da fonte de verdade.** As mesmas chaves vivem em `.env` e em
   `settings.local.json`. Rotação precisa acontecer em dois lugares; esquecer um deixa
   credencial velha ativa.
2. `.mcp.json` já referencia `${VAR}` — o mecanismo de indireção existe e está em uso,
   o que torna o bloco `env` em claro redundante, não necessário.
3. Qualquer ferramenta, hook ou subagent com leitura de arquivo no workspace lê as chaves.
   Num harness com subagents (o que esta auditoria recomenda avaliar), isso deixa de ser
   teórico.

Classificação: **MEDIUM** — não é vazamento, é sprawl de credencial com caminho de correção
barato. Detalhado em `reviews/security-review.md`.

---

## 5. Matriz das 30 capacidades de Threat Hunting

Legenda: **IMPLEMENTED** · **PARTIAL** · **PLANNED** (documentado, sem código) ·
**ABSENT** · **UNKNOWN** (evidência insuficiente)

Regra aplicada: a capacidade é classificada **no domínio de threat hunting**, não por
analogia generosa. Onde existe um análogo em CTI, ele é nomeado explicitamente na coluna
de evidência — análogo não é implementação.

### 5.1. Planejamento e pesquisa (1–4)

| # | Capacidade | Estado | Evidência / análogo |
|---|---|---|---|
| 1 | Threat research | **PARTIAL** | Fluxo "Threat actor / campanha" (`SKILL.md:93-100`) + MCP `gti` + `mitreattack` (9 tools) + coletor `vendor_reports_rss` (`sources.py`). É research de **ator/IOC**, não de comportamento a caçar. Sem extração de TTP: `ai_extract` é PLANNED (`manifest.py:32`, sem arquivo em `src/`) |
| 2 | Hypothesis development | **ABSENT** | zero ocorrências de `hypothesis`/`hipótese` no código. Análogo: `config/pirs.yaml` (6 PIRs) são **requisitos de inteligência**, não hipóteses testáveis — não têm telemetria, janela, nem critério de falsificação |
| 3 | Hunt planning | **ABSENT** | — |
| 4 | ATT&CK mapping | **PARTIAL** | `cti.attack_techniques` (`schema.sql:154-161`) e `cti.entity_techniques` (`:162-168`) existem; nós são escritos (`ingester.py:137`), **arestas nunca** (§3.4). MCP `mitreattack` resolve técnica→nome/tática em sessão. Resultado: mapeamento **consultável ao vivo, não persistido nem navegável** |

### 5.2. Telemetria (5–7)

| # | Capacidade | Estado | Evidência / análogo |
|---|---|---|---|
| 5 | Telemetry discovery | **ABSENT** | nenhuma conexão a SIEM/EDR/data lake. Nenhuma tool de descoberta de tabela/índice/schema |
| 6 | Data source mapping | **ABSENT** | `cti.sources` são **feeds de inteligência**, não fontes de telemetria. Análogo parcial de conhecimento de ambiente: `cti.assets`/`asset_tech` (inventário do ASM) — diz o que existe, não o que é logado |
| 7 | Telemetry coverage analysis | **ABSENT** | nenhum modelo de cobertura (sem OSSEM, DeTT&CT ou equivalente) |

### 5.3. Consultas (8–10)

| # | Capacidade | Estado | Evidência / análogo |
|---|---|---|---|
| 8 | Query generation | **ABSENT** | zero KQL/SPL/ES\|QL/VQL/osquery no projeto. O único SQL é escrito à mão por humano (`asm_join.py`, `schema.sql`) |
| 9 | Query syntax validation | **ABSENT** | nenhum parser, linter ou validador de consulta. `tests/check_config.py` valida **config**, não query |
| 10 | Query execution | **ABSENT** | executa SQL no **próprio** Postgres (`db.py`), que é store de inteligência, não de telemetria |

### 5.4. Investigação (11–21)

| # | Capacidade | Estado | Evidência / análogo |
|---|---|---|---|
| 11 | Behavioral analytics | **ABSENT** | nenhuma analytic comportamental. Scoring é soma de sinais de reputação (`SCORES`) |
| 12 | Entity investigation | **PARTIAL** | nós `cti.entities` com merge de alias (`ingester.py:146`); fluxos por tipo de alvo na skill. Sem travessia de grafo (arestas ausentes), sem entidade "usuário"/"processo"/"host interno" |
| 13 | Event correlation | **PARTIAL** | 7 regras SQL determinísticas e explicáveis (`asm_join.py`) — **correlação de inteligência × inventário**, não de eventos de telemetria. R1/R2 bloqueadas |
| 14 | Temporal analysis | **PARTIAL** | 3 tempos separados (`schema.sql:56-61`), `first_seen`/`last_seen` via dedup. Nenhuma análise de sequência, janela deslizante ou timeline |
| 15 | Baseline behavior analysis | **ABSENT** | — |
| 16 | Anomaly investigation | **ABSENT** | — |
| 17 | Pivoting | **PARTIAL** | pivôs documentados e reais na skill: behaviour summary → IOC de rede → refluxo nos fluxos de domínio/IP (`SKILL.md:66`); fingerprint de certificado → outros hosts (`SKILL.md:88`). É pivô **manual guiado por prosa**, decidido pelo LLM, sem registro estruturado |
| 18 | Iterative investigation | **PARTIAL** | o loop existe só como capacidade nativa do agente + instrução "pare cedo se já houver evidência suficiente" (`SKILL.md:9`). Sem limite de iteração, de consultas, de custo ou de tempo; sem critério objetivo de encerramento |
| 19 | Evidence collection | **PARTIAL** | escrita no MISP como store de caso (`SKILL.md:102-112`), com referência de fonte por atributo e confirmação de gravação. Sem store de evidência próprio, sem proveniência estruturada da sessão |
| 20 | Evidence validation | **ABSENT** | `motivo` determinístico cobre a **correlação** da pipeline; a saída do LLM não é verificada contra fonte. Nenhum verificador de citação/groundedness |
| 21 | False-positive investigation | **PARTIAL** | FP tratado com honestidade **documental**: `LIMITES.md` §2 mede e declara taxa alta de FP em match produto-sem-versão, e o código marca o motivo em vez de suprimir; `benigno` marca sem apagar (`schema.sql:102-104`); desscoring GreyNoise (`run_intel.py:94-128`). Não há loop de feedback que aprenda do FP |

### 5.5. Detecção (22–24)

| # | Capacidade | Estado | Evidência |
|---|---|---|---|
| 22 | Detection engineering | **ABSENT** — por decisão declarada | `LIMITES.md` §8: *"Isto é inteligência, não SIEM… quem detecta é outra ferramenta"* |
| 23 | Sigma generation | **ABSENT** | zero `sigma` no código |
| 24 | Detection testing | **ABSENT** | — |

### 5.6. Operação e qualidade (25–30)

| # | Capacidade | Estado | Evidência / análogo |
|---|---|---|---|
| 25 | Hunt reporting | **ABSENT** | análogo forte: formato de relatório de investigação em 5 seções com **"Lacunas" obrigatória** (`SKILL.md:114-120`). É relatório de IOC, não de hunt (sem hipótese, telemetria consultada, nem veredito de falsificação) |
| 26 | Hunt knowledge retention | **ABSENT** | nenhuma memória entre sessões. O MISP retém IOC de caso, não conhecimento de investigação |
| 27 | Hunt scheduling | **PARTIAL** | cadência real existe para **coleta** (`intel-collect.yml`, 6h/24h/7d). Para investigação, só prosa: "Rode isso periodicamente (semanal/mensal)" (`SKILL.md:91`) — sem agendador |
| 28 | Continuous hunting | **ABSENT** | — |
| 29 | Human approval | **PARTIAL** | políticas boas, **sem controle técnico**: autorização de escopo (`SKILL.md:12`), confirmar antes de submeter amostra (`:13`), `publish_event` só quando pronto (`:111`). Nenhum hook, nenhum gate, nenhuma allowlist. O modelo pode ignorar prosa |
| 30 | Evaluation and regression | **ABSENT** | 11 funções de teste em `tests/` cobrindo **2 de 8** módulos (`test_harmonize.py`, `test_asm_inventory.py`) + `check_config.py`. Sem teste: `sources.py` (774 ln), `ingester.py` (334 ln), `asm_join.py` (303 ln — o produto final). Zero eval de agente ou de skill |

### 5.7. Placar

| Estado | Quantidade | Capacidades |
|---|---|---|
| **IMPLEMENTED** | **0** | — |
| **PARTIAL** | **11** | 1, 4, 12, 13, 14, 17, 18, 19, 21, 27, 29 |
| **PLANNED** | **0** | (nenhuma capacidade de hunting é sequer planejada) |
| **ABSENT** | **19** | 2, 3, 5, 6, 7, 8, 9, 10, 11, 15, 16, 20, 22, 23, 24, 25, 26, 28, 30 |
| **UNKNOWN** | **0** | — |

Nenhuma das 11 PARTIAL é parcial *no caminho de* threat hunting: todas são capacidades de
CTI que tangenciam o ciclo de hunting por analogia. A leitura honesta é
**0 de 30 implementadas**, com 11 pontos de apoio reusáveis.

---

## 6. Limitações e dívidas técnicas observadas

1. **A pipeline nunca rodou ponta-a-ponta.** Coleta validada ao vivo (14.139 eventos
   harmonizados em 2026-09-19, sem nenhuma API key — `ROADMAP.md` F0). Ingestão,
   correlação e IA têm código escrito e **não exercitado contra banco real**.
2. **Correlação é zero sem curadoria.** `LIMITES.md` §1: sem `config/profile.yaml`
   preenchido, `cti.correlations` fica vazia e **todos os PIRs com ela**. A própria doc
   chama isso de "o trabalho principal do projeto", não de configuração.
3. **6 capacidades declaradas em config não têm implementação**: `ai_extract`, `ai_digest`,
   `stix_bundle`, `misp_push`, `blocklist`, `discord` (só em `manifest.py:32-37`). Risco
   concreto: `manifest.py:83` trata fase ausente como **ligada** — a config pode prometer o
   que não existe.
4. **R1/R2 bloqueadas** por `ASM_RECON_TOKEN` — o PIR-1, de severidade crítica, é o que
   não roda.
5. **Grafo STIX-lite sem arestas** (§3.4) — a view do PIR-6 retorna vazio por construção.
6. **Decay de score é config sem implementação** — `decay_days` existe (`manifest.py:21`) e
   é repassado às fontes (`:126`), mas nenhum código o aplica. O comentário
   `schema.sql:101` ("reputação agregada COM decay") **superestima o estado**.
7. **Cobertura de teste desigual**: 2 de 8 módulos; os três maiores sem teste.
8. **Nenhuma proteção contra conteúdo adversário.** `vendor_reports_rss` e `ct_brand_watch`
   trazem texto de terceiros; `ai_relevance` envia `descricao` (600 chars) ao LLM
   (`ai_relevance.py:172`). Sem sanitização declarada. Na camada agentic é pior: urlscan
   retorna conteúdo de página controlada pelo atacante direto para o contexto do modelo.
9. **Dependência de gateway LLM de terceiro** com oferta de modelos instável — já
   documentado como causa de incidente (`ai_models.py:3-9`).
10. **Skill única e monolítica** (125 ln, 7 fluxos heterogêneos); sem decomposição, sem
    contrato, sem teste.
11. **Credenciais duplicadas em claro** em `settings.local.json` (§4.5).
12. **Decisão de infra em aberto** (RDS × Postgres no homelab) bloqueia o teste
    ponta-a-ponta.

---

## 7. Ativos reusáveis para um harness de hunting

Esta seção é a contraparte construtiva de §5. O projeto não tem capacidades de hunting, mas
tem **padrões de engenharia maduros** que um harness de hunting precisaria e que a maioria
dos projetos externos de agentic hunting (a avaliar na Fase 2) não demonstra ter.

| Ativo | Onde está | Por que importa para hunting |
|---|---|---|
| **Isolamento aditivo de falha** | `run_intel.py:16-19` | um hunt que falha numa fonte não deve perder as demais evidências |
| **Nunca falhar em silêncio** | `run_intel.py:70`, `v_saude_fontes` | "nenhum resultado" por bug × por ausência real é a falha mais perigosa num hunt |
| **Zero resultados ≠ sucesso** | `run_intel.py:82-84` | hipótese não falsificada ≠ hipótese testada |
| **LLM nunca filtra, só acrescenta** | `ai_relevance.py:8-11` + `LEFT JOIN` | impede que o modelo esconda evidência silenciosamente |
| **Score como soma de sinais nomeados** | `SCORES` em `asm_join.py` | hunting precisa de confiança explicável, não de número opaco |
| **`motivo` auditável por achado** | `asm_join.py:3-7` | base de proveniência de evidência |
| **Orçamento de LLM por rodada + alarme de degradação** | `ai_relevance.py:144-147,196` | controle de custo do loop iterativo de hunt |
| **Cadeia de fallback multi-família** | `ai_models.py:74-79` | resiliência do harness |
| **Minimização de dados enviados ao LLM** | `ai_relevance.py:18-19` | telemetria é mais sensível que metadado de CVE |
| **Dedup por hash semântico** | `schema.sql:49-51` | supressão de duplicados em hunting contínuo |
| **Três tempos separados** | `schema.sql:56-61` | pré-requisito de correlação temporal |
| **Marcar benigno sem apagar** | `schema.sql:102-104` | tratamento de FP sem perda de evidência |
| **`LIMITES.md` como artefato de primeira classe** | `docs/LIMITES.md` | declarar o que o número NÃO significa é o antídoto do hunt decorativo |
| **Declarar gaps dentro da skill** | `SKILL.md:121-125` | evita substituição silenciosa de fonte |
| **Relatório com seção "Lacunas" obrigatória** | `SKILL.md:114-120` | confiança do veredito depende do que não foi consultado |

---

## 8. Maturidade honesta

| Dimensão | Nível | Nota |
|---|---|---|
| Pipeline determinística de CTI | **Alto** | design maduro; não exercitado ponta-a-ponta |
| Modelo de dados / ontologia | **Alto** | arestas do grafo ausentes |
| Disciplina de uso de LLM | **Alto** | no escopo estreito em que é usado |
| Cobertura de ferramentas externas (MCP) | **Alto** | ~130 tools, 8 servidores — **nenhuma de telemetria** |
| Arquitetura agentic | **Inicial** | playbook procedural, não sistema |
| **Threat Hunting** | **Inexistente** | 0/30 implementadas; fora de escopo por decisão |
| **Detection Engineering** | **Inexistente** | idem |
| Avaliação e regressão | **Inicial** | 11 testes unitários, zero eval |
| Grafo de conhecimento | **Inicial** | nós sem arestas |
| Segurança de IA | **Inicial** | boas políticas em prosa, zero controle técnico |
| Operação | **Pré-produção** | nunca rodou contra banco |

**Resposta direta à pergunta A da missão:** a maturidade do projeto *para threat hunting* é
**nível 0 — não existe**. A maturidade *de engenharia* que ele traria para um projeto de
hunting é **alta**. São duas afirmações compatíveis e ambas precisam constar do relatório
executivo.

---

## 9. Checkpoint

- [x] Arquitetura mapeada com evidência de código (arquivo:linha)
- [x] Camada agentic auditada separadamente da pipeline
- [x] Declarado × implementado diferenciado (6 fases PLANNED; 2 config-sem-código)
- [x] 30 capacidades de hunting classificadas com evidência
- [x] Varredura de 20 termos de hunting executada e tabulada (0 hits reais)
- [x] Fronteira arquitetural declarada (`LIMITES.md` §8) identificada como decisão, não lacuna
- [x] RE-VERIFICADO: grafo STIX-lite tem nós, **não tem arestas** (14 tabelas escritas, 3 nunca)
- [x] RE-VERIFICADO: view do PIR-6 retorna vazio por construção
- [x] Achado de segurança: credenciais em claro em `settings.local.json` (gitignored; MEDIUM)
- [x] Ativos reusáveis extraídos (15 padrões)
- [x] Nenhum código do projeto alterado

**Baseline congelado em 2026-10-13.**
