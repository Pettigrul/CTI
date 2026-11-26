# 00 — Arquitetura atual (BASELINE CONGELADO)

> **Data da auditoria:** 2026-10-13
> **Método:** inspeção estática de código, schema, config, workflows e testes.
> **Regra aplicada:** documentação NÃO é prova de implementação. Toda classificação
> aponta arquivo e, quando possível, linha.
> **Status:** congelado. Correcoes pos-revisao Fase 3 aplicadas (ver marcas [corr-F3]). Não reinterpretar retroativamente para favorecer soluções externas.

---

## 1. Visão geral

O workspace `~/projetos/CTI` contém **quatro coisas distintas** que não devem ser confundidas:

| Diretório | Natureza | Volume | É "o projeto"? |
|---|---|---|---|
| `CTI-pipeline/` | Pipeline de CTI próprio | 198 arquivos · **4.956 linhas** de código | **Sim — este é o projeto** |
| `ASM/` | Projeto separado de Attack Surface Management | 8.253 arquivos · 2,9 GB | Não (irmão, fonte do inventário) |
| `refs/` | 5 clones de referência (IntelMQ, IntelOwl, OpenCTI, Tenzir, Yeti) | 21.001 arquivos · 3,4 GB | Não (material de estudo) |
| `vendor/` | MCP servers vendorizados (shodan, misp, cti-extra, misp-docker) | 3.306 arquivos | Não (dependência do harness) |
| `.claude/` | Harness do Claude Code: 1 skill + settings | 2 arquivos | **Sim — esta é a camada agentic** |

**Achado estrutural central:** o projeto tem **duas camadas que não se conhecem**.

1. **Pipeline determinística** (`CTI-pipeline/`): Python, batch, orientada a PIR. Não é agentic
   e não usa MCP. A IA entra como um único passo de scoring aditivo.
2. **Camada agentic** (`.claude/`): existe inteiramente dentro do harness do Claude Code —
   uma skill de 125 linhas orquestrando 8 MCP servers, em sessão interativa.

Não há integração entre as duas. A pipeline não invoca MCP; a skill não lê o banco `cti.*`.
Essa separação é a característica arquitetural mais importante do estado atual e condiciona
todo o gap analysis.

---

## 2. Arquitetura da pipeline (`CTI-pipeline/`)

### 2.1. Stack

| Camada | Tecnologia | Evidência |
|---|---|---|
| Linguagem | Python 3 puro — **stdlib apenas** no core (`urllib`, `json`, `concurrent.futures`) | `src/collect/sources.py:44` (`_req` sobre `urllib`) |
| Dependências externas | `pyyaml`, `psycopg2`/`pg8000` (opcionais e degradáveis) | `src/orchestrator/manifest.py:60-64` |
| Persistência | PostgreSQL, schema `cti` — 20 tabelas + 7 views | `src/ingester/schema.sql` (405 linhas) |
| Orquestração | GitHub Actions por cadência + CLI | `.github/workflows/intel-collect.yml` (131 linhas) |
| Infra | OpenTofu/Terraform → AWS (RDS, Lambda, S3) | `infra/main.tf` (283 linhas) |
| Visualização | Grafana, dashboard gerado por código | `Grafana/gen_intel.py` (205 linhas) |
| LLM | Gateway OpenAI-compatível (`opencode.ai/zen/go`) | `src/enrich/ai_relevance.py:36` |

Notável: **ausência deliberada de framework**. Não há LangChain, LangGraph, LlamaIndex,
Celery, FastAPI ou ORM. O core roda com stdlib e degrada para DEFAULTS sem o YAML
(`manifest.py:77`).

### 2.2. Módulos e responsabilidades

```
src/
├── orchestrator/
│   ├── run_intel.py      297 ln  — driver de fases, resumo, tolerância a falha
│   └── manifest.py       138 ln  — loader de config com DEFAULTS embutidos
├── collect/
│   ├── sources.py        774 ln  — 19 coletores
│   ├── asm_inventory.py  210 ln  — importa inventário do ASM-recon
│   └── selftest_sources.py 91 ln — self-test de fontes
├── normalize/
│   └── harmonize.py      215 ln  — ontologia IntelMQ + dedup hash
├── correlate/
│   └── asm_join.py       303 ln  — 7 regras SQL determinísticas
├── enrich/
│   ├── ai_relevance.py   205 ln  — scoring LLM aditivo
│   └── ai_models.py      242 ln  — descoberta de modelos + cadeia de fallback
└── ingester/
    ├── ingester.py       334 ln  — JSONL → Postgres
    ├── db.py              78 ln
    ├── lambda_entry.py    74 ln
    └── schema.sql        405 ln
```

### 2.3. Fluxo de execução

```mermaid
flowchart TD
    A["GitHub Actions<br/>(cadência 6h/24h/7d)"] --> B["run_intel.py"]
    B --> C{"manifest.M<br/>config/feeds.yaml<br/>+ DEFAULTS"}
    C --> D["FASE: ioc_reputation"]
    C --> E["FASE: vuln_intel"]
    C --> F["FASE: brand"]
    C --> G["FASE: adversary"]
    D & E & F & G --> H["harmonize.harmonize_many<br/>ontologia IntelMQ + dedup_hash"]
    H --> I["desscoring<br/>GreyNoise sobre IPs da rodada"]
    I --> J["&lt;fase&gt;.jsonl em disco"]
    J --> K["asm_inventory<br/>inventário do ASM-recon"]
    K --> L["S3 (buffer, opcional)"]
    J --> M["ingester.py → Postgres cti.*"]
    M --> N["asm_join.correlacionar<br/>7 regras SQL → cti.correlations"]
    N --> O["ai_relevance.anotar<br/>LLM → cti.relevance (ADITIVO)"]
    O --> P["views v_pir_* → Grafana"]
    B --> Q["resumo.json + resumo em tela<br/>erros/avisos/fontes vazias"]

    style N fill:#2d5016,color:#fff
    style O fill:#5c3a00,color:#fff
    style Q fill:#1a3a5c,color:#fff
```

**Invariantes de projeto** (documentadas no código e verificáveis):

- Cada etapa é **aditiva e isolada**: fonte que quebra não derruba a fase; fase que quebra
  não derruba a rodada; IA que quebra não impede o banco de receber — `run_intel.py:16-19`.
- **Nunca falhar em silêncio**: todo erro vira linha no resumo e em `cti.sources.ultimo_erro`
  — `run_intel.py:70`, view `v_saude_fontes` (`schema.sql:399`).
- **Zero resultados ≠ sucesso**: fonte vazia é registrada separadamente — `run_intel.py:82-84`.
- **A IA só ACRESCENTA**: anotação vive em tabela separada (`cti.relevance`) e as views usam
  `LEFT JOIN` de propósito — linha ausente significa "IA não rodou", nunca "não é relevante"
  — `ai_relevance.py:8-11`.
- **Erro de fonte não falha o workflow; erro de banco sim** — `run_intel.py:292`.

### 2.4. Arquitetura de dados

Três camadas no schema (`schema.sql:5-8`):

| Camada | Tabelas | Função |
|---|---|---|
| **Evento** | `events`, `observables`, `sources`, `runs` | linha canônica append-only (ontologia IntelMQ) |
| **Grafo STIX-lite** | `entities`, `relationships`, `observable_entity`, `attack_techniques`, `entity_techniques`, `reports` | modelo do OpenCTI em forma relacional, sem Elastic |
| **Inventário** | `assets`, `asset_tech`, `asset_cve_lead`, `asset_exposure` | espelho do ASM-recon — torna a correlação um JOIN local |
| **Produto** | `correlations`, `relevance`, `vulns`, `brand_alerts`, `ransomware_victims` | o que o analista consome |

Decisões de modelagem relevantes:

- `dedup_hash` é hash do **conteúdo semântico**, não do JSON cru — mesma ameaça de feeds
  diferentes sobe `last_seen` em vez de duplicar (`schema.sql:49-51`, testado em
  `tests/test_harmonize.py:33`).
- Três tempos separados: `time_source` / `time_observed` / `first_seen` — "mentir sobre
  quando invalida a análise" (`schema.sql:56-61`).
- `confiabilidade` da fonte entra no score mas **nunca é portão** (`schema.sql:21-23`).
- `benigno` (desscoring por GreyNoise) **marca, não apaga** (`schema.sql:102-104`).
- `pg_trgm` + índice GIN para similaridade de nome de ator e typosquat (`schema.sql:12,130`).

### 2.5. Correlação — o produto final

7 regras, **SQL determinístico sem LLM**, cada linha com `motivo` em português auditável
(`src/correlate/asm_join.py:1-20`):

| Regra | O que casa | PIR | Estado operacional |
|---|---|---|---|
| R1 `cve_x_tech` | CVE (KEV/EPSS) × tecnologia+versão exposta | PIR-1 | código pronto; **bloqueada** por `ASM_RECON_TOKEN` |
| R2 `cve_x_lead` | CVE × lead do próprio ASM | PIR-1 | idem |
| R3 `ioc_x_meu_ip` | IOC apontando para IP/domínio próprio (= incidente) | PIR-5 | destravada |
| R4 `typosquat_x_marca` | domínio parecido, vivo, com MX/cert | PIR-2 | destravada |
| R5 `leak_x_dominio` | credencial/stealer no domínio próprio | PIR-3 | destravada |
| R6 `ransomware_x_setor` | grupo ativo no setor/país | PIR-4 | destravada |
| R7 `ator_x_setor` | ator cujo alvo histórico é o setor | PIR-6 | destravada |

Score é **soma de sinais explicáveis, não modelo** — pesos centralizados em `SCORES`
(`asm_join.py:~30`): `kev`=40, `epss_alto`=20, `cvss_critico`=15, `versao_exata`=25,
`produto_apenas`=8, `host_vivo`=10, `origem_confirmada`=10. Justificativa explícita:
"score espalhado pelo SQL vira folclore".

### 2.6. Camada de IA

Um único ponto de uso de LLM em toda a pipeline: `ai_relevance.anotar()`.

- **Entrada:** correlações já confirmadas, só metadado (CVE, produto, host, motivo). Nunca
  corpo de página, credencial ou conteúdo de paste — `ai_relevance.py:18-19`.
- **Saída:** `{score, justificativa, acao}` JSON estrito — `ai_relevance.py:49-52`.
- **Cadeia de fallback** sobre 4 famílias de provedores distintos, porque "família cai junta"
  — `ai_models.py:74-79`.
- **Descoberta dinâmica de modelos** via `/v1/models`, com interseção contra lista de
  preferência baseada em bench real (2 passadas, 21 e 8 modelos) — `ai_models.py:15-18,46-61`.
- **Orçamento por rodada** (`budget`, default 400), gastando nos de maior score determinístico
  primeiro; o que sobra é tentado na rodada seguinte — `ai_relevance.py:144-147`.
- **Alarme de degradação**: se >30% das respostas vierem do fallback, grita —
  `ai_relevance.py:196`.
- Viés do modelo primário **medido e documentado** (15 achados, 3 repetições): é conservador
  e erra para baixo — `ai_models.py:63-73`.

Qualidade notável: a análise de variância do bench é explícita ("com 5 casos, a variância
engole a diferença de qualidade"), e a ordenação final usa latência, não placar.

---

## 3. Camada agentic (`.claude/`)

### 3.1. O que existe

| Componente | Estado | Evidência |
|---|---|---|
| Skills | **1 skill**, 125 linhas | `.claude/skills/cti-investigation/SKILL.md` |
| MCP servers | **8 configurados**, 8/8 conectando | `.mcp.json` |
| Subagents | nenhum definido | sem `.claude/agents/` |
| Hooks | nenhum | `settings.local.json` sem chave `hooks` |
| Harness próprio | nenhum — é o harness do Claude Code | — |

### 3.2. MCP servers

| Servidor | Transporte | Ferramentas | Observação |
|---|---|---|---|
| `virustotal` | npx `@burtthecoder/mcp-virustotal` | 10 | — |
| `gti` | uvx `gti_mcp` | 37 | Google Threat Intelligence |
| `shodan` | node, **vendorizado** | — | `vendor/shodan-mcp-server` |
| `misp` | uv, **vendorizado** | — | `vendor/misp-mcp`, MISP local em Docker |
| `dnstwist` | `mcp-dnstwist` | 1 | typosquatting |
| `mitreattack` | uvx `mitre-mcp` | 9 | ATT&CK estruturado |
| `cti-extra` | uv, **próprio** | 7 | Censys, urlscan, WhoisXMLAPI |
| `darknet` | npx `darknet-mcp-server` | ~60 | ThreatFox, OTX, GreyNoise, HIBP, ransomware.live, Tor… |

A skill é um **playbook procedural de tool routing**: 7 fluxos por tipo de alvo (domínio, IP,
hash, URL, e-mail, brand/typosquat, ator), com ordem explícita de custo ("grátis/rápido
primeiro, pago/lento por último") e critério de parada ("pare cedo se já houver evidência
suficiente").

Pontos fortes reais da skill:
- Política de escopo e autorização no topo (`SKILL.md:12`).
- Regra de não submeter amostra interna a sandbox público sem confirmar (`SKILL.md:13`).
- "Consulte o MISP primeiro" como economia de cota (`SKILL.md:14`).
- Instrução anti-alucinação: ferramenta sem key → sinalizar lacuna, **não inventar dado**
  (`SKILL.md:15`).
- Exigência de **confirmar a gravação** no MISP depois de escrever, por bug já observado
  (`SKILL.md:109`).
- Seção "Gaps conhecidos" declarando o que NÃO existe (`SKILL.md:121-125`).

### 3.3. O que a camada agentic NÃO tem

- Nenhum subagent — toda investigação roda no contexto principal.
- Nenhum contrato de entrada/saída formal da skill (sem schema, sem exemplo validável).
- Nenhuma memória entre investigações — cada sessão começa do zero.
- Nenhum estado persistente de investigação (sem checkpoint, sem retomada).
- Nenhum eval, nenhuma regressão.
- Nenhuma defesa explícita contra prompt injection vindo de conteúdo de fonte externa
  (relatório de vendor, página escaneada, README de IOC).
- Nenhuma contabilidade de custo/token por investigação.
- Nenhum gate de aprovação humana para ações de escrita (criar evento MISP, submeter
  amostra) além da instrução em linguagem natural.

---

## 4. Matriz de capacidades (com evidência)

Legenda: **IMPLEMENTED** · **PARTIAL** · **PLANNED** (documentado, sem código) ·
**ABSENT** · **UNKNOWN** (evidência insuficiente)

### 4.1. Coleta e normalização

| Capacidade | Estado | Evidência |
|---|---|---|
| Coleta multi-fonte (19 coletores) | IMPLEMENTED | `src/collect/sources.py` — 19 funções públicas |
| Catálogo de fontes por missão/cadência | IMPLEMENTED | `config/feeds.yaml:128` + `manifest.py:102-130` |
| Degradação sem config / sem pyyaml | IMPLEMENTED | `manifest.py:60-72,77` |
| Função de fonte inexistente é pulada com aviso | IMPLEMENTED | `manifest.py:117-119` (motivado por 2 incidentes) |
| Ontologia canônica (IntelMQ/RSIT) | IMPLEMENTED | `src/normalize/harmonize.py` + `schema.sql:43-46` |
| Dedup por hash semântico | IMPLEMENTED | `schema.sql:49-51`; teste `tests/test_harmonize.py:33,42` |
| Separação dos 3 tempos | IMPLEMENTED | `schema.sql:56-61` |
| Desscoring (GreyNoise) | IMPLEMENTED | `run_intel.py:94-128`; verificado ao vivo |
| Decay de score por tipo de observável | **PLANNED** | `decay_days` definido (`manifest.py:21`) e repassado às fontes (`manifest.py:126`), mas **nenhum código o aplica**; o comentário `schema.sql:101` ("reputação agregada COM decay") superestima o estado |
| Importação do inventário ASM | IMPLEMENTED | `src/collect/asm_inventory.py`; testes em `tests/test_asm_inventory.py` |
| Self-test de fontes | IMPLEMENTED | `src/collect/selftest_sources.py` |
| Sync ATT&CK resiliente a reestruturação do upstream | IMPLEMENTED | `sources.py:648` deriva `tatica` de `kill_chain_phases[].phase_name` do bundle STIX, **sem cravar nome de tática**; `sources.py:644` descarta `revoked`/`x_mitre_deprecated`. Verificado relevante: o ATT&CK atual **não tem mais `defense-evasion`** — foi dividido em `Defense Impairment` e `Stealth` (confirmado via MCP `mitreattack.get_tactics`, 15 táticas Enterprise). Projetos que cravam o nome quebram em silêncio; este não |

### 4.2. Persistência, correlação e produto

| Capacidade | Estado | Evidência |
|---|---|---|
| Schema relacional 20 tabelas + 7 views | IMPLEMENTED | `src/ingester/schema.sql` (405 ln) |
| Ingestão JSONL → Postgres idempotente | IMPLEMENTED | `src/ingester/ingester.py`; `schema.sql:3` |
| Grafo STIX-lite — **nós** (`entities`, `attack_techniques`) | IMPLEMENTED | `src/ingester/ingester.py:137,146` (upsert com merge de aliases) |
| Grafo STIX-lite — **arestas** (`relationships`, `observable_entity`, `entity_techniques`) | **ABSENT na persistência / coletado na origem** | `sources.py:659-661` produz `_stix_rel` (`uses`); `ingester.py` despacha 7 payloads e **não inclui `_stix_rel`**; `_stix_id` não é persistido (`ingester.py:146`) → arestas coletadas e descartadas |
| 7 regras de correlação determinísticas | IMPLEMENTED | `src/correlate/asm_join.py:137` |
| Score explicável com pesos centralizados | IMPLEMENTED | `asm_join.py` `SCORES` |
| `motivo` auditável por correlação | IMPLEMENTED | `asm_join.py:3-7` |
| PIRs ligados a views e alertas | IMPLEMENTED | `config/pirs.yaml` (6 PIRs) + `schema.sql:338-397` |
| Dashboard gerado por código | IMPLEMENTED | `Grafana/gen_intel.py` → `dashboards/Cockpit-Intel.json` |
| View de saúde de fontes | IMPLEMENTED | `schema.sql:399` |
| **Execução ponta-a-ponta contra banco** | **PLANNED** | `docs/ESTADO.md` — AWS vazia, `apply` não executado, teste local é "próximo passo" |

### 4.3. IA e camada agentic

| Capacidade | Estado | Evidência |
|---|---|---|
| Scoring LLM aditivo | IMPLEMENTED | `src/enrich/ai_relevance.py:134` |
| Cadeia de fallback multi-provedor | IMPLEMENTED | `src/enrich/ai_models.py:74-79` |
| Descoberta dinâmica de modelos | IMPLEMENTED | `ai_models.py:82` |
| Orçamento de LLM por rodada | IMPLEMENTED | `ai_relevance.py:144-147` |
| Alarme de degradação do primário | IMPLEMENTED | `ai_relevance.py:196` |
| Bench de modelos com análise de variância | IMPLEMENTED | `ai_models.py:46-73` |
| Minimização de dados enviados ao LLM | IMPLEMENTED | `ai_relevance.py:18-19` |
| Extração por IA de relatórios (`ai_extract`) | **PLANNED** | só em `manifest.py:32`; nenhum arquivo em `src/` |
| Digest periódico por IA (`ai_digest`) | **PLANNED** | só em `manifest.py:34` |
| Export STIX bundle | **PLANNED** | só em `manifest.py:35` |
| Push para MISP | **PLANNED** | só em `manifest.py:36` |
| Export blocklist | **PLANNED** | só em `manifest.py:35` |
| Notificação Discord | **PLANNED** | só em `manifest.py:37` |
| Skill de investigação via MCP | IMPLEMENTED | `.claude/skills/cti-investigation/SKILL.md` |
| 8 MCP servers integrados | IMPLEMENTED | `.mcp.json`; 8/8 conectando (verificado) |
| Subagents especializados | **ABSENT** | sem `.claude/agents/` |
| Orquestração agentic (grafo/state machine) | **ABSENT** | — |
| Contrato I/O formal de skill | **ABSENT** | SKILL.md é prosa procedural |
| RAG / Vector DB | **ABSENT** | nenhuma dependência nem código |
| Memória episódica de investigações | **ABSENT** | — |
| Checkpoint / retomada de investigação | **ABSENT** | `run_id` existe, estado retomável não |
| Human-in-the-loop com gate | **ABSENT** | só instrução em linguagem natural |
| Pipeline ↔ MCP integrados | **ABSENT** | duas camadas isoladas |

### 4.4. Qualidade, segurança e governança

| Capacidade | Estado | Evidência |
|---|---|---|
| Testes unitários | PARTIAL | 9 funções de teste em 2 de 8 módulos (`tests/`) |
| Validador de config | IMPLEMENTED | `tests/check_config.py` |
| CI | IMPLEMENTED | `.github/workflows/ci.yml` |
| Armadilhas documentadas como regressão | PARTIAL | `docs/ESTADO.md` lista 9 armadilhas; só algumas têm teste |
| Evals de agente / skill | **ABSENT** | — |
| Detecção de alucinação / groundedness | **ABSENT** | — |
| Verificação de citação/evidência | PARTIAL | `motivo` determinístico cobre correlação; saída do LLM não é verificada |
| Defesa contra prompt injection | **ABSENT** | conteúdo externo chega ao LLM sem sanitização declarada |
| Segredos fora do git | IMPLEMENTED | `.gitignore` cobre `.env*` e `settings.local.json` |
| Observabilidade de execução | PARTIAL | `resumo.json` + `v_saude_fontes` + Grafana |
| Observabilidade de custo/token de LLM | **ABSENT** | `budget` limita chamadas, não contabiliza gasto |
| Auditoria de decisão de agente | **ABSENT** | pipeline registra `modelo` e `via_fallback`; sessão agentic não registra nada |
| TLP e governança de export | PARTIAL | campo `tlp` existe (`schema.sql:24,74`); export que o consumiria é PLANNED |

---

## 5. Limitações e dívidas técnicas observadas

1. **A pipeline nunca rodou ponta-a-ponta.** Coleta validada ao vivo (14.139 eventos
   harmonizados em 2026-09-19, sem nenhuma API key). Ingestão, correlação e IA têm código
   escrito e **não exercitado contra banco real** — `docs/ESTADO.md`.
2. **6 capacidades declaradas em config não têm implementação**: `ai_extract`, `ai_digest`,
   `stix_bundle`, `misp_push`, `blocklist`, `discord`. Risco concreto: `manifest.py` trata
   fase ausente como **ligada** (`manifest.py:83`), então config pode prometer o que não existe.
3. **R1/R2 bloqueadas** por `ASM_RECON_TOKEN` ausente — o PIR-1 ("CVE explorado em tecnologia
   exposta nossa"), que é o de severidade crítica, é justamente o que não roda.
4. **Duas camadas isoladas.** A investigação agentic (MCP) não alimenta o banco, e o banco não
   alimenta a investigação. Um IOC investigado na skill não vira evento em `cti.events`; uma
   correlação do banco não dispara investigação.
5. **Cobertura de teste desigual** [corr-F3: 11 testes = 3 asm_inventory + 8 harmonize]: 2 de 8 módulos testados. `asm_join.py` (303 ln, o produto
   final), `ingester.py` (334 ln) e `sources.py` (774 ln) sem teste.
6. **Grafo STIX-lite sem arestas — e as arestas JÁ SÃO COLETADAS E DESCARTADAS.**
   Refinado em 2026-10-13 após segunda verificação. O `mitre_attack_sync` emite registros
   `_stix_rel` com relações `uses` (ator→técnica) — `src/collect/sources.py:659-661` — e carrega
   `_stix_id` em cada `_entity` (`sources.py:657`). O `ingester.py` despacha **7** tipos de
   payload (`_vuln`, `_brand`, `_ransom`, `_report`, `_attack_technique`, `_entity`,
   `_desscoring`) e **não despacha `_stix_rel`**. O `INSERT` de `cti.entities` (`ingester.py:146`)
   também não persiste o `_stix_id`, que é a chave necessária para resolver
   `_stix_rel.src`/`.dst` em IDs locais.

   Consequência precisa: o dado do grafo existe na coleta e **morre na ingestão**. O PIR-6
   ("que TTPs os atores do meu setor passaram a usar") não falha por falta de fonte — falha por
   falta de um ramo de despacho e da resolução STIX-ID → ID local. É uma lacuna **limitada e
   local**, não um subsistema ausente. Isto reclassifica o esforço de "construir grafo" para
   "ligar o que já chega".
7. **Nenhuma proteção contra conteúdo adversário** [corr-F3, revisão de segurança SEC-06].
   CORREÇÃO FACTUAL: `vendor_reports_rss`/`ct_brand_watch` **NÃO chegam ao LLM hoje** — a SQL de
   `ai_relevance` (`ai_relevance.py:113-117`) faz join só em `cti.vulns`; o que vai ao modelo é
   metadado de correlação + `descricao` de CVE. A superfície de injeção por conteúdo de terceiro é
   **FUTURA**, nasce com `ai_extract`/`ai_digest` (PLANNED) e deve nascer já com envelope de
   proveniência + validação de IOC. Hoje: exposição baixa, não ausente.
8. **Dependência de gateway LLM de terceiro** (`opencode.ai/zen/go`) com oferta de modelos
   instável — já documentado como causa de incidentes (`ai_models.py:3-9`).
9. **Skill única e monolítica** (125 ln) cobrindo 7 fluxos heterogêneos; sem decomposição,
   sem contrato, sem teste.
10. **Decisão de infra em aberto** (RDS ~US$ 15/mês × Postgres no homelab) — bloqueia o
    teste ponta-a-ponta.

---

## 6. Síntese do baseline

O que existe é um **pipeline de CTI determinística de qualidade de engenharia alta**:
ontologia emprestada do IntelMQ, grafo inspirado no OpenCTI, PIRs guiando o que vira painel,
score explicável, invariante clara de que LLM nunca filtra. O raciocínio está no código, não
só na documentação — comentários citam números de incidente, resultados de bench e vieses
medidos.

O que **não** existe é arquitetura agentic. A camada "agentic" é uma skill procedural num
harness de terceiro. Não há agentes, estado, memória, eval, nem integração com a pipeline.

**Maturidade honesta:**

| Dimensão | Nível |
|---|---|
| Pipeline determinística de CTI | **Alto** (design maduro, não exercitado ponta-a-ponta) |
| Modelo de dados / ontologia | **Alto** |
| Uso disciplinado de LLM | **Alto** no escopo estreito em que é usado |
| Cobertura de ferramentas (MCP) | **Alto** — 8 servidores, ~130 ferramentas |
| Arquitetura agentic | **Inicial** — playbook, não sistema |
| Avaliação e regressão | **Inicial** — 11 testes unitários, zero eval |
| Grafo de conhecimento | **Inicial** — nós sem arestas |
| Segurança de IA | **Inicial** — boas políticas em prosa, sem controle técnico |
| Operação | **Pré-produção** — nunca rodou contra banco |

---

## 7. Checkpoint

- [x] Arquitetura mapeada com evidência de código
- [x] Camada agentic auditada separadamente da pipeline
- [x] Declarado × implementado diferenciado (6 fases PLANNED identificadas)
- [x] Matriz de capacidades com arquivo/linha
- [x] Dívidas técnicas listadas
- [x] Verificado: grafo STIX-lite tem nós, **não tem arestas** (3 tabelas de ligação nunca escritas)
- [x] Verificado: decay de score é **config sem implementação**

**Baseline congelado em 2026-10-13. Próxima fase: investigação externa (22 projetos).**
