# 07 — Cobertura da pesquisa (registro de tarefas)

> Checkpoint vivo. Atualizado conforme os relatórios chegam.
> Regra: todo link tem relatório OU registro explícito de indisponibilidade.

## Fases

| Fase | Entrega | Estado |
|---|---|---|
| 1 — Reconhecimento do projeto atual | `00-current-architecture.md` | **CONCLUÍDA** (386 ln, baseline congelado 2026-10-13) |
| 2 — Investigação externa (22 projetos) | `projects/*.md` | **COMPLETA: 22 de 22** |
| 3 — Consolidação e revisão crítica | `01-capability-catalog.md` + `reviews/*` | **EM ANDAMENTO** — catálogo consolidado (53 CAPs + 8 anti-padrões); 5 revisores enxutos despachados (opção 1: catálogo + alçada, não 22 brutos) |
| 4 — Gap analysis e arquitetura-alvo | `02`…`06` | pendente |

## Registro de tarefas — 22 investigações

| ID | Projeto | Categoria | Lote | Estado |
|---|---|---|---|---|
| A01 | Apify OSINT Threat Intel | AI Skill | 1 | **CONCLUÍDO** · Apache-2.0 · lock-in Apify total · gap de prompt injection |
| A02 | Threat Actor Profile from OSINT | AI Skill | 1 | **CONCLUÍDO** · repo NÃO é da Anthropic · ACH/Diamond não operacionalizados |
| A03 | Collecting IOCs | AI Skill | 1 | **CONCLUÍDO** · normalização/dedup/temporalidade = Ausente · solução existe em skill IRMÃ |
| A04 | SOC Analyst bundle (UnitOneAI) | Skill bundle | 1 | **CONCLUÍDO** · composição real como dados, inoperante como mecanismo |
| A05 | Analyst AI Pack | Biblioteca de skills | 1 | **CONCLUÍDO** · Apache-2.0 · 118 skills · 3 alegações do README refutadas |
| A06 | Cybersecurity Agent Skills (SherifEldeeb) | Taxonomia de skills | 1 | **CONCLUÍDO** · taxonomia multi-eixo é o ativo · 48% do corpus importa módulo inexistente |
| B01 | **CTI Agent Project** | Harness agentic | 2 | **CONCLUÍDO** (1501 ln) · grafo real, checkpointer ausente, `mode` mock nunca lido · **identidade verificada por mim** |
| B02 | TI Mindmap HUB Research | Estruturação de intel | 2 | **CONCLUÍDO** · código privado · **métricas alegadas × medidas divergem ~10x** |
| B03 | TI Mindmap HUB (plataforma) | Produto SaaS | 2 | **CONCLUÍDO** · repo é a DOC do produto, não o produto · CC BY-NC bloqueia uso comercial |
| B04 | Research Agent Harness | Harness genérico | 2 | **CONCLUÍDO** · **URL 404 (conta removida)** · mecanismo reconstruído de fontes primárias · fronteira determinístico/probabilístico imposta em código |
| B05 | SPECTRE | Plataforma OSINT | 2 | **CONCLUÍDO** · código denso e **não ligado** (3 incompatibilidades de construtor, 8 meses) |
| B06 | Cyber-Agent | Multiagente + benchmark | 2 | **CONCLUÍDO** · CTI-Bench real, métricas **recomputadas e confirmadas** · multiagente não demonstrado |
| C01 | VirusTotal MCP (oficial) | MCP server | 3 | **CONCLUÍDO** · não é wrapper da API v3 (backend VTAI) · complemento, não substituto |
| C02 | MISP MCP (oficial) | MCP server | 3 | **CONCLUÍDO** · 14 tools **todas read-only** · não instala limpo (SDK `mcp` 2.x) |
| C03 | OpenCTI MCP (oficial, docs) | MCP server | 3 | **CONCLUÍDO** · **não existe servidor MCP no OpenCTI** — é endpoint do XTM One (código fechado) |
| C04 | MCP OpenCTI Advanced (jhuntinfosec) | MCP server | 3 | **CONCLUÍDO** · 26 tools read-only (camada de conhecimento STIX) · bug de contrato `stix_id`/`labels` mascarado por teste mockado |
| C05 | Unified Threat Intel MCP (aplaceforallmystuff) | MCP server | 3 | **CONCLUÍDO** · falha parcial **silenciosa** quando fonte não configurada |
| C06 | Threat Intel MCP (pete-builds) | MCP server | 3 | **CONCLUÍDO** · NÃO é fork de C05 (projetos distintos) · poller+cache SQLite/FTS · corrige os 2 bugs do C05 · única fonte nova = LeakCheck |
| C07 | MISP MCP em Rust (gbrigandi) | MCP server | 3 | **CONCLUÍDO** · 9 tools **todas read-only** · Rust = ganho operacional (binário único), não de latência · TLS inseguro por default |
| C08 | MISP MCP com anti-prompt-injection (ppcvote) | MCP server | 3 | **CONCLUÍDO** · a "defesa" tem **ZERO regras de prompt injection** na versão instalável |
| D01 | CTI-REALM (inspect_evals) | Eval framework | 4 | **CONCLUÍDO** · eval AGÊNTICO (trajetória ReAct→Sigma/KQL) · dataset HF MIT · scorer LLM-judge CALIBRADO (C4-Sigma r=0.87) |
| D02 | Microsoft ACESEvals (SABER) | Eval framework | 4 | **CONCLUÍDO** · suíte de capacidade de agente de segurança · **pontua TRAJETÓRIA** (ToolStep) · lock-in alto (fork de inspect_ai + Azure) |

## Revisores da Fase 3 (a disparar após os 22 relatórios)

| Revisor | Entrega | Regra |
|---|---|---|
| Architecture Reviewer | `reviews/architecture-review.md` | **despachado** · alçada CAP-01..27 + B01/B04/B05/B06/C06 |
| CTI Domain Reviewer | `reviews/cti-domain-review.md` | **despachado** · aterrado no caso SmartRecruta |
| AI Security Reviewer | `reviews/security-review.md` | **despachado** · P0 MISP + injection + supply chain |
| Evaluation Reviewer | `reviews/evaluation-review.md` | **despachado** · zero-evals → mínimo viável |
| Evidence Reviewer | `reviews/evidence-review.md` | **despachado** · integridade: B02/C08/B01/CV-16/contaminação |

Findings classificados em Critical / High / Medium / Low / Informational.
Critical e High são revisitados antes da consolidação final.
Divergência irresolvível: registrar interpretações concorrentes + evidência faltante.
Proibido forçar consenso artificial.

## Limitações já conhecidas desta pesquisa

1. **B03 é plataforma web** — investigação limitada a superfície pública sem autenticação.
   A maior parte do achado será `[DOC]`, não `[FATO]`.
2. **C03 é documentação**, não repositório de código — a avaliação será de capacidade
   documentada, com incerteza declarada.
3. Nenhum projeto externo será executado. Inspeção estática apenas — por decisão de
   segurança, não por limitação. Capacidades que só se comprovam em execução ficam
   `Unverified`.
4. O baseline da Fase 1 tem duas verificações resolvidas após o congelamento inicial
   (grafo sem arestas; decay não implementado) — ambas incorporadas ao documento.

## Convergências entre relatórios (acumulando durante a Fase 2)

> Padrão apontado de forma independente por 2+ pesquisadores = sinal mais forte que
> achado isolado. Registrado aqui para a Fase 3 não perder.

| # | Convergência | Relatórios | Relevância para o baseline |
|---|---|---|---|
| CV-1 | "Saída de ferramenta / conteúdo de fonte externa é DADO, não instrução" — ausência de contramedida de prompt injection em skill que ingere conteúdo de terceiros | A01 (lacuna crítica), A05 (P7, presente como diretriz) | Casa com a dívida nº 7 do baseline: `vendor_reports_rss` e `ct_brand_watch` trazem texto de terceiro e `ai_relevance.py:172` envia `descricao` ao LLM sem sanitização |
| CV-2 | Validação de skill por linter valida FORMA, não SENTIDO | A05 (52× T1027 aprovados pelo linter), A01 (falso positivo na issue #87) | Projeto não tem validação de skill; o caminho óbvio (adotar linter) herda esse limite |
| CV-3 | Revalidação periódica do inventário de dependências externas como padrão de 1ª classe | A01 (P6, com deriva de preço e Actor deprecado comprovados) | Projeto tem 19 coletores + 8 MCP servers sobre endpoints de terceiros; já sofreu o modo de falha (endpoint do Hybrid Analysis descontinuado, HTTP 410) |
| CV-5 | Script Python por skill gerado em LOTE, sem teste e sem execução no CI — anti-padrão em 2 repos independentes | A03 (`agent.py` em 809/818 skills, 0 arquivos de teste, CI só valida frontmatter), A05 (`analyst.py` em 118/118, fixtures em 7) | Projeto NÃO tem esse anti-padrão; serve como aviso contra "dar um script a cada skill" |
| CV-6 | Extração de IOC por regex sem refang/validação produz falso positivo grave — **mesma classe de defeito em 2 repos independentes** | A03 (`update.exe` como domínio; `10.0.0.15`/`127.0.0.1` extraídos; GUID vira MD5; `999.888.777.666` aceito), A05 (`RE_DOMAIN` extrai `payload.exe`, `config.json`) | **Alerta direto para a capacidade `ai_extract`, hoje PLANNED** (`manifest.py:32`): é exatamente isto que ela faria |
| CV-11 | **Campo de honestidade/confiança emitido e NUNCA lido — 3 ocorrências independentes** | B01: `mode` (mock/live) em todo payload, **nenhum dos 5 templates o lê** → veredito "MALICIOUS" sobre dado fabricado (score = SHA-256 do próprio IOC; hash da string vazia rotulado "Cobalt Strike beacon"). B04: `confidence: 0.0-1.0` emitido e **nunca lido por código**. A02: `confidence` hardcoded `'High'` com **default silencioso `'Medium'`**; campo `confidence` nativo do STIX nunca usado | **O baseline está À FRENTE neste eixo**: `via_fallback` existe E é lido — `ai_relevance.py:196` alarma acima de 30%. Lição: adotar o grafo do B01, não o hábito. Corolário de projeto: campo de metadado que nenhum consumidor lê é pior que campo ausente, porque simula tratamento |
| CV-12 | **Ausência de licença nos 3 harnesses do Grupo B** | B01 (`license: null`), B05 (badge MIT + `license="MIT"` no setup, **sem arquivo LICENSE**; API reporta `null`), B06 (sem licença) | **Reúso de CÓDIGO juridicamente vedado nos três.** Só padrões são aproveitáveis — e padrões não são licenciáveis. Reforça a decisão de exigir seção de reimplementação independente |
| CV-14 | **"O modelo mede; o código decide"** — a formulação mais limpa da fronteira determinístico/probabilístico encontrada na pesquisa | B04: o prompt pede `{"score": N, "passed": <true if score>=7>}` e **o código ignora `passed`, recomputando-o de `score` em Python**. Reforçado por: menu fechado de opções (`unknown_call`), validação tipada por campo, args alucinados descartados via `inspect.signature`, e `_AUTO_PARAMS` nunca expostos — **o LLM não escolhe em que modelo roda** | **Encaixe direto**: `ai_relevance.py:187` já faz o clamp (`max(0, min(100, int(r["score"])))`), e as views ordenam por score sem usá-lo como portão — o projeto já pratica o padrão. O que falta é formalizá-lo e aplicá-lo ao campo `acao`, hoje texto livre aceito como veio |
| CV-13 | **`except Exception` largo convertendo erro de programação em "degradação transitória"** | B05: 3 incompatibilidades de assinatura de construtor engolidas por `except Exception` → fallback silencioso para lista fixa de plugins **por 8 meses**, em módulo sem teste | **Atinge o baseline diretamente.** `run_intel.py` usa `except Exception` por desenho (isolamento de falha, linhas 68-72/139-142/164-166/181-184/198-201) e mitiga com "nunca falhar em silêncio". Mas **soma falha operacional e falha de programação no mesmo `resumo["erros"]`** — a lição do B05 é separar as duas em contadores distintos |
| CV-7 | **"Forma perfeita, substância ausente"** — padronização rigorosamente imposta sobre conteúdo não verificado. A convergência mais forte do Grupo A | A06 (28/28 frontmatters idênticos, 100% conforme ao spec, mas 13/13 skills de forensics importam módulos inexistentes, 41 links quebrados, STIX 2.1 inválido), A05 (linter aprova 100%, produz 52 coringas T1027), A04 (`SKILL_TEMPLATE` prescreve seção `Verification (falsifiable)` que nenhuma skill SOC possui) | **3 repos independentes com a mesma assinatura de defeito.** Consequência de projeto: validação de FORMA deve vir acompanhada de validação de INTEGRIDADE REFERENCIAL (o import existe? o link resolve? o ID é válido na fonte?) |
| CV-8 | Composição de skills é declarada e nunca construída | A04 (3 superfícies declaram a composição e **discordam**: 5 × 9 × 11 skills; zero instrução de carregamento; Claude Code não tem campo de composição), A06 (`## Related Skills` com 111 arestas — real como dado, não como mecanismo) | Se o projeto for decompor a skill monolítica, a composição precisa de mecanismo (caminho + carregamento + contrato Consome/Produz), não só de referência textual |
| CV-9 | **Roteamento NEGATIVO** (`Do not use when:`) como contrato de ativação — apontado por 4 dos 6 relatórios do Grupo A | A04 (P3, "melhor custo-benefício do repo"), A06 (`description` como contrato de roteamento), A01 (P1, roteamento com lista de proibições), A05 (P1, contrato com `Do not use`) | **Padrão mais acionável do Grupo A.** O projeto tem 1 skill monolítica de 125 ln cobrindo 7 fluxos heterogêneos, sem critério negativo de ativação |
| CV-10 | Publicar explicitamente o que **não** é medido | A04 (P6, `not measured` publicado), B03 (plataforma documenta meticulosamente *que* erra e nunca *quanto*) | O baseline não tem nenhuma métrica de qualidade; declarar a ausência é mais honesto que omiti-la |
| CV-4 | Tratar resultado vazio como inteligência / falha de 1ª classe, não como sucesso silencioso | A01 ("empty results are intelligence", P5) | Já IMPLEMENTED no baseline (`run_intel.py:82-84` + `v_saude_fontes`) — convergência CONFIRMA decisão existente |

## Referências externas para lacunas específicas do baseline

| Lacuna do baseline | Referência externa encontrada | Observação |
|---|---|---|
| `decay_days` é config sem implementação (`manifest.py:21`) | A03 §achado arquitetural: a skill irmã `performing-indicator-lifecycle-management` implementa half-life por tipo (ip 30 / domain 90 / hash 365 / url 60 dias), `should_retire()` condicionado a `hit_count==0`, e estado `UNDER_REVIEW` após >3 falsos positivos | Compare com os valores do projeto (ip 14 / url 30 / domain 90 / hash 3650). O padrão "decay calculado na LEITURA, não na escrita" e "retirement condicionado a hit" são os elementos aproveitáveis |
| Grafo STIX-lite sem arestas | **Refinado por verificação própria, não por projeto externo**: as arestas já são coletadas (`sources.py:659-661`) e descartadas na ingestão | Reclassifica o esforço de "construir grafo" para "ligar o que já chega". Aguardando B01/B02 para o padrão de *entity resolution* (STIX-ID → ID local) |
| Sem contramedida de prompt injection | A01 (nomeia a classe), A05 (P7 como diretriz) | aguardando C08, que é o alvo específico de anti-injection |
| Grafo precisa distinguir relação OBSERVADA de INFERIDA | **B02 (leu o schema) + B03 (viu no produto)**: 2 labels, 7 tipos, 3 arestas — `APPEARS_IN`, `OBSERVED_REL`, `INFERRED_REL`; default `include_inferred=false` e `min_confidence=0.7`; contadores separados na telemetria | **Alta aplicabilidade**: `cti.relationships` já tem `confidence` e `fonte` (`schema.sql:137,140`) — meio caminho do padrão. O que falta é o TIPO epistemológico da aresta e o default conservador na leitura |
| Grafo STIX-lite: como ligar histórico a estado canônico | B02: **grafo de dois níveis** — bundle STIX imutável por documento + grafo canônico cross-documento, ligados só por `APPEARS_IN` | **Encaixe quase exato**: o projeto já tem a mesma forma (`cti.events` append-only + `cti.observables` estado atual; `cti.reports` + `cti.entities`). O padrão indica como cablear as arestas que hoje são descartadas |
| Nenhum dataset de avaliação | B02: **20 CISA + 20 NCSC com bundles STIX oficiais** como ground truth, com avaliação dupla (match exato + similaridade de grafo) | Dataset público e gratuito, utilizável na Fase 12 (estratégia de evals). **Use o dataset e o protocolo; descarte as conclusões** (ver incidente abaixo) |
| Correlação determinística e LLM não se corroboram | B02: **confiança por concordância de métodos independentes** — regex ∧ LLM = High, só LLM = Medium, só regex = Low, com exposição diferenciada | **Encaixe forte com a arquitetura existente**: o projeto tem correlação SQL determinística (`asm_join.py`) + julgamento LLM (`ai_relevance.py`) como camadas separadas. Hoje não há regra de concordância entre elas. Também mitiga CV-6 (regex sozinho é frágil) |
| Sem governança de custo por investigação | B02: **caps de custo no próprio schema da ferramenta** (`depth<=3`, máx. 150 nós) | O projeto tem `budget` de chamadas LLM (`ai_relevance.py:146`) mas nada que limite profundidade/escopo de uma investigação agentic |
| Nenhum mecanismo de detecção de contradição entre fontes | B03: schema que OBRIGA `agreements` / `contradictions` / `gaps`, cada um com citação | Endereça a hipótese §9 da missão ("detecção de contradições entre fornecedores"). Observe que é `[DOC]`, não verificado |
| Export STIX é PLANNED (`manifest.py:35`) | A03: export STIX 2.1 via lib oficial `stix2`, com quoting correto de `file:hashes.'SHA-256'` — **mas sem `object_marking_refs`**, sem Identity | Padrão P7 do A03: marking TLP como parâmetro OBRIGATÓRIO validado no serializador. O projeto já tem campo `tlp` em `events` e `sources` |

## INCIDENTE DE INTEGRIDADE — SISTÊMICO (3 ocorrências independentes)

**O endpoint `api.github.com/repos/<X>/git/trees/HEAD?recursive=1` devolveu, com HTTP 200 e sem
redirect, a árvore de OUTRO repositório deste mesmo benchmark.** Causa provável: cache/proxy
compartilhado no mesmo IP de saída, ciclando entre os alvos consultados em paralelo.

| Pesquisador | Pediu | Recebeu | Detectou? |
|---|---|---|---|
| A06 | `SherifEldeeb/agentskills` (6 stars) | `mukul975/Anthropic-Cybersecurity-Skills` (34k stars) | **sim** — refez com cache-busting, pinou SHA `7f9db00a` |
| B05 | `NenXMaster-AB/spectre` | árvore do **B01** (`agents/`, `mcp_servers/`, `databases/{neo4j,milvus}`, `cti-agent-final.gif`) | **sim** — ground truth por tarball do codeload + soma de bytes `.py` = 648.906 conferida contra `/languages` |
| B06 | `minhan6559/Cyber-Agent` (899 blobs) | árvore do **B02** (88 blobs, `docs/`/`reports/`/`talks/`) | **sim** — refez, confirmou sha `f4de23e4…` |

**Os três detectaram sozinhos e nenhum deixou conteúdo alheio entrar no relatório.** Isso é
evidência de qualidade de método, não de falha — mas o endpoint está queimado.

### Controle instituído (executado pelo agente principal, não delegado)

Verificar identidade de cada repositório por caminho **independente** do endpoint contaminado:
probe de caminho exclusivo via `raw.githubusercontent.com` (200 no que deve existir, 404 no que
não deve) + tarball do `codeload` para contagem.

**Verificação já executada — B01** (alvo de maior peso da pesquisa):

| Probe | Resultado | Conclusão |
|---|---|---|
| `agents/graph.py` em CTI-Agent-Project | **200** | caminho exclusivo do B01 existe |
| `spectre/plugins/base.py` em CTI-Agent-Project | **404** | não há contaminação de B05 dentro de B01 |
| tarball `main` | `CTI-Agent-Project-main/`, 85 arquivos, 44 `.py`, dirs `agents`/`api`/`databases`/`frontend`/`ingestion`/`mcp_servers`/`scripts` | compatível com os "107 entradas de árvore" do relatório (arquivos + diretórios) |

**Veredito: B01 está íntegro.** A direção da contaminação foi B01 → B05, e o B01 usou clone
raso (ground truth), não o endpoint.

Pendente: aplicar o mesmo probe aos relatórios de C e D ao chegarem. **Item obrigatório da
revisão de evidências da Fase 3:** todo relatório deve declarar sua fonte de ground truth.

## Incidente anterior (agora subsumido pelo sistêmico)

**A API do GitHub devolveu dados do repositório ERRADO, com HTTP 200 e sem redirect.**

O pesquisador de A06 pediu `SherifEldeeb/agentskills` e recebeu, na primeira chamada, dados de
`mukul975/Anthropic-Cybersecurity-Skills` (34k stars, "817 skills") — que por coincidência é o
repo real dos alvos A02 e A03. Ele detectou a inconsistência, refez com cache-busting, e fixou
o relatório final no snapshot `7f9db00a` do alvo correto (id 1132783787, **6 stars, 0 forks** —
ordem de magnitude distinta, o que torna a troca evidente em retrospecto).

Ações tomadas:
- A06 está pinado por SHA; conclusões vêm só do snapshot correto.
- Revisão de contaminação cruzada nos demais relatórios do Grupo A: A01 (apify/awesome-skills,
  skill de 281 ln), A05 (meltedinhex, 118 skills × 4 arquivos, Apache-2.0) e A02/A03 (mukul975,
  818 skills) são internamente consistentes e mutuamente distintos — **sem sinal de contaminação**.
- Instrução para os lotes seguintes: usar `gh api` autenticado e confirmar identidade do repo
  (id numérico + contagem de stars) antes de concluir.

Este incidente vai para a revisão de evidências da Fase 3 como item de método, não de conteúdo.

## Riscos operacionais da própria pesquisa

| Risco | Evidência | Mitigação aplicada |
|---|---|---|
| Rate limit da API do GitHub | A01 e A03 relataram esgotamento do limite anônimo | A01 passou a usar `gh` autenticado; A03 reaproveitou tarball já baixado após confirmar identidade do repo. **Relatórios do lote 3 podem ter cobertura reduzida por este motivo** |
| Colisão de scratchpad entre subagentes | A03 relatou que A01/A02/B01 sobrescreveram `tree.json` compartilhado | A03 isolou-se em subdiretório próprio. Sem impacto de conteúdo detectado |

## Alertas de confiança em fontes externas

| Alerta | Evidência | Impacto na pesquisa |
|---|---|---|
| **`mukul975/Anthropic-Cybersecurity-Skills` NÃO é da Anthropic** | A02: disclaimer apenas em `README:35`, ausente de todos os 818 `SKILL.md`; 34k stars; autor pessoal "Mahipal"; bus factor 1 (771/818 skills de um autor); `main` parado há ~6 semanas; 39 PRs abertos (mais antigo de abril); zero testes para 1.091 scripts Python | **Dois dos 22 alvos (A02 e A03) vêm deste repo.** O nome induz a erro quanto à procedência. Qualquer adoção precisa tratá-lo como repo pessoal não auditado, não como material oficial |
| Claim de "6 frameworks" é enganoso no mesmo repo | A02: ATT&CK/CSF ~98%, D3FEND 139/818, F3 94/818 | Reforça CV-2: cobertura declarada ≠ cobertura real |

## Correção de rumo registrada

Duvidei do achado do A02 de que `defense-evasion` não existe mais no ATT&CK e verifiquei via
MCP `mitreattack.get_tactics`. **O subagente estava certo**: as 15 táticas Enterprise atuais
não incluem `defense-evasion`; existem `Defense Impairment` e `Stealth` em seu lugar.
Registrado porque (a) valida o método do subagente e (b) rendeu a verificação de resiliência
do `mitre_attack_sync` do projeto, que passou.

## Incidente de evidência: métricas alegadas × métricas medidas (B02)

**Discrepância material de ~10x, não reconciliada.**

O repo de B02 alega precisão de SDO ~85%, recall ~78% e relação ~72%. Os CSVs versionados no
repositório acadêmico vinculado (`GiulioTriggiani/STIX-2.1-Generator`, MIT) mostram **micro-F1
de 0,09–0,15** nas 10 configurações de modelo, com precisão de relacionamento **P=0,008**.
A tese que reconciliaria os dois números está em **link 404 nos dois repositórios**.

Decisão de pesquisa: **aproveitar o dataset e o protocolo de avaliação; descartar as
conclusões de desempenho.** Registrado para a revisão de evidências da Fase 3.

Nota: isto reforça CV-10 por um ângulo pior — não é só ausência de métrica publicada, é
métrica publicada que a evidência versionada contradiz.

## Bloqueios de licença / uso identificados

| Alvo | Restrição | Consequência |
|---|---|---|
| B02 + B03 — ecossistema TI Mindmap | Licença **CC BY-NC 4.0** em ambos; **código do pipeline e do MCP server é privado por decisão declarada** (B02) | Não há o que adotar como componente — só padrões. Confirma REJECT para adoção de software |
| B03 — TI Mindmap HUB | Licença **CC BY-NC** + ToS "research and educational purposes"; plataforma em **Beta, sem SLA, sem rate limit publicado** | **Inviabiliza uso comercial.** O `profile.yaml` do projeto declara `org: Banco BV · Financial Services` — entidade comercial. Classificar como REJECT para uso operacional; os *padrões* de design seguem aproveitáveis |
| A01 — Apify | Actors pay-per-event, 3 de terceiros sem SLA, deriva de preço comprovada | Custo variável não previsível; lock-in de plataforma |
| A02 / A03 — repo mukul975 | Apache-2.0 (permissivo), mas repo pessoal não auditado com nome enganoso | Reuso de TEXTO é viável; reuso de código não é recomendável sem auditoria |

## Observação sobre as sessões dos subagentes

O subagente de B03 relatou que os MCPs `misp` e `shodan` falharam ao conectar na sessão dele.
Isso é **esperado e já diagnosticado**: a correção de `.mcp.json` e `settings.local.json` foi
aplicada nesta sessão, mas processos já em execução carregaram a config antiga. Não afeta
nenhum relatório (nenhuma investigação externa depende desses dois MCPs).

## Dataset de avaliação CONFIRMADO (B06)

| Item | Evidência |
|---|---|
| **CTI-Bench / CTI-ATE** (NeurIPS 2024, arXiv:2406.07599) | B06 verificou integridade do dataset upstream: **60 registros, idêntico ao de `xashru/cti-bench`**; filtrado para 47 amostras Enterprise |
| Métricas reproduzíveis | B06 **recomputou as métricas de 3 execuções a partir dos CSVs com implementação própria e casam até a 4ª decimal** — é a verificação mais forte de toda a pesquisa até agora |
| Resultados de referência | gpt-oss-120b (medium) macro-F1 **0,7283** / micro 0,7130 / exact-match 0,1915; gpt-4.1 0,6839; gemini-2.0-flash 0,6161; llama-3.1-8b 0,2379 macro mas **0,0521 micro** (degeneração por over-prediction: 2132 técnicas distintas) |
| Achado metodológico | desempenho dominado pelo **modelo** (0,24→0,73, fator 3×) e por **reasoning effort** (low→medium: +22%) — não pela arquitetura multiagente |
| **Contra-exemplo a evitar** | a avaliação "Mordor" do mesmo repo é falha: `precision` é **literalmente atribuída igual a `recall`** no código; ground truth = nome de diretório; sistema que emitisse sempre as 7 táticas pontuaria "EXCELLENT" |

**Aplicação ao baseline:** o par macro/micro-F1 com detecção de over-prediction é diretamente
transferível para avaliar a saída de `ai_relevance` e, futuramente, o mapeamento ATT&CK. O
dataset é público e já validado por terceiro.

## B04 — padrão de harness: critérios de parada DETERMINÍSTICOS (referência completa)

A missão pede critérios de encerramento. O B04 é a referência mais completa encontrada, e todos
os mecanismos são determinísticos (nenhum depende de julgamento do LLM):

| Mecanismo | Comportamento |
|---|---|
| `max_rounds=4` | cap duro; estouro → `passed: False`, **nunca sucesso silencioso** |
| `score >= pass_threshold=7` | recomputado em Python, não lido do LLM |
| parse falho | → score 0 (**fail-closed**), continua até o cap |
| `callback(...) is False` | parada externa |
| `max_iterations=20` | cap do tool-loop |
| `timeout_s` | wall-clock **incluindo sleeps de retry**, com default global de processo |
| `CancelledError` herda de `BaseException` | **para não ser engolido por `except Exception`** — refinamento direto de CV-13 |
| exaustão da lista de estágios | fim natural |

**Ausências verificadas no B04** (úteis como aviso): nenhuma saturação de evidência, nenhuma
parada por confiança, e **nenhum orçamento de tokens/custo em nenhuma camada**.

### Outros padrões do B04 aplicáveis ao baseline

| Padrão | Aplicação |
|---|---|
| **P1 plano como constante do programa** | o plano não é gerado pelo LLM; é uma lista `STAGES` percorrida por um `for`. O projeto já faz isso (`FASES_COLETA` em `run_intel.py:41`) — convergência que **confirma** decisão existente |
| **P2 guarda antes de gastar token** | cada estágio checa pré-condições **sem consumir token**. O projeto gasta LLM por correlação pendente sem pré-condição além do `budget` |
| **P3 menu fechado + descarte de arg alucinado** | registro fechado de opções + `inspect.signature`; parâmetros de infraestrutura nunca expostos ao modelo |
| **P5 fatia de contexto declarativa** | `render_range={"callers":N,"subcalls":M}`; `{"callers":0}` (isolado) em praticamente todo julgamento; comprimento por profundidade, não acumulação |
| **P6 artefato em disco como estado** | estado = diretório com artefatos de nome fixo. O projeto já escreve `<fase>.jsonl` + `resumo.json`; falta a escrita atômica que o pesquisador apontou como melhoria |
| **Validação adversária cross-model** | autor e revisor são `Runtime` distintos por injeção — **anti-auto-avaliação estrutural**, não por instrução |

### Ressalvas do B04

- **URL do alvo está 404** (conta `Fzkuji` removida; sucessoras `fzkuji-neo`, `fzkuji2026`). Sem
  snapshot no Wayback, sem fork sobrevivente (30 homônimos checados). O repo **existiu** — é
  linkado pelo README vivo de `fzkuji-neo/OpenProgram` e tem doc oficial dedicada.
- Mecanismo reconstruído de **fontes primárias reais**: sdist PyPI `openprogram-0.5.0` com o
  ancestral in-tree (`functions/agentics/research/`) e o núcleo que impõe a fronteira
  (`agentic_programming/{decision,function,runtime}.py`, 139 KB), lidos integralmente, + 11 docs
  vivos + paper arXiv:2606.15874 (KDD 2026).
- **A capacidade de maior valor é Documented Only**: verificação de citações contra
  Crossref/OpenAlex/Semantic Scholar/arXiv, com `integrity_gate` e rastreio a `run_record.json`.
  No código verificável, a integridade é **só prompt** ("Do NOT fabricate papers") e o survey
  consulta memória paramétrica do modelo, **sem retrieval**. → nova instância de CV-7.
- **Licença AGPL-3.0** + mantenedor único + repos-satélite já desaparecidos → adotar o runtime é
  desaconselhável. Diferente de B01/B05/B06 (sem licença): aqui o problema é copyleft forte.
- Zero teste do pipeline de pesquisa, zero eval do harness.

---

# ACHADO DE SEGURANÇA NO PRÓPRIO PROJETO (P0)

Origem: o relatório C08 afirmou de passagem que "o MCP vendorizado no projeto motivador
(27 tools, com `delete_user`)" não tomou a decisão read-only. **Verifiquei no código local e
confirmei — com um agravante.**

Evidência: `vendor/misp-mcp/server/server.py`, declarações `types.Tool(name=...)` — **27 tools**.

| Classe | Ferramentas | Risco |
|---|---|---|
| Leitura (14) | `search_from_date`, `search_from_range`, `search_by_tags`, `search_by_creator`, `get_event_by_id`, `get_event_by_uuid`, `list_organisations`, `search_by_galaxy`, `search_by_taxonomy`, `search_by_attribute`, `search_by_object`, `search_logs`, `search_attribute`, `complex_query`, `search_updated_events` | baixo |
| Escrita (4) | `create_event`, `add_attribute`, `create_object`, `publish_event` | médio — `publish_event` dispara distribuição externa |
| **Destrutivas (4)** | `delete_event`, `delete_object`, `delete_attribute`, `delete_tag` | **alto — perda de dados de caso** |
| **Gestão de usuários (4)** | `add_user`, `edit_user`, `delete_user`, `list_users` | **crítico — `delete_user` é administração de plataforma exposta ao LLM** |

**Por que é P0.** A matriz de capacidades do baseline já classificava "Human-in-the-loop com gate"
como **ABSENT** — a única proteção é instrução em linguagem natural no `SKILL.md`. Combinado com
a ausência de contramedida de prompt injection (CV-1) e com o fato de que CTI ingere conteúdo
controlado pelo adversário por natureza (`Attribute.value`, `Event.info`, `Tag.name`), existe um
caminho teórico de conteúdo adversário → instrução → `delete_user`/`delete_event`.

**Contraste com o oficial (C02):** 14 tools, **todas read-only**. Sem superfície de escrita, a
classe de bug "sucesso sem persistência" é **estruturalmente impossível** — e a de destruição
acidental também.

**Crédito onde é devido:** o código vendorizado contém correções próprias do usuário, documentadas
inline como `# fix local`, para exatamente a classe de bug de persistência — cinco tools
(`add_event`, `add_attribute`, `create_object`, `publish_event`, `delete_attribute`) mutavam
objeto local e nunca chamavam a API, "confirmado com round-trip real". Isso é disciplina de
verificação acima da média e dá procedência real ao aviso do `SKILL.md:109`.

**O gap não é de competência, é de superfície:** as tools destrutivas e de gestão de usuário não
precisam existir no servidor para a investigação funcionar.

---

# Grupo C — sínteses (5 de 8)

| ID | Veredito curto |
|---|---|
| **C01** VirusTotal oficial | **Não é wrapper da API v3**: fala com o serviço intermediário **VTAI** via *Agent Token* (≠ VT API key). Superfície de intel radicalmente menor (sem relações, sem `search_vt`, sem collections, sem behaviour, sem nome de engine) e superfície de **escrita maior** (5 tools de submissão) — mas governada a sério: `destructiveHint: true`, consentimento idempotente por `request_id` UUIDv4, **denylist de nomes de arquivo de credencial** (`.env*`, `id_rsa*`, `*.pem`, `kubeconfig`). 34 arquivos de teste em repo de 5 semanas. **Complemento do MCP de terceiro em uso, não substituto** (4 nomes de tool colidem) |
| **C02** MISP oficial | 14 tools **todas read-only**; privilégio mínimo confirmado contra a ACL do MISP core (`['*']` em todas). **Não instala limpo**: `mcp[cli]>=1.0.0` sem teto contra SDK 2.x que removeu `mcp.server.fastmcp`; `pip install misp-mcp` dá 404; `search_galaxy_clusters` morta no uso documentado; **zero `try/except`**. 4 PRs abertos corrigem quase tudo, sem review. "Arquitetura para estudar, implementação para forkar, upstream para não depender" |
| **C03** OpenCTI oficial | **Não existe servidor MCP versionado no OpenCTI.** É endpoint do **XTM One**, produto separado da Filigran, **código fechado**. Duas tentativas de MCP nativo foram **fechadas sem merge** (PR #15143 com 24 tools, PR #16967) e o repo `FiligranHQ/xtm-mcp` foi **arquivado** — tudo em 2026-07-05. Escrita é **direta no grafo vivo, com delete, e o workflow de draft-review NÃO se aplica a clientes MCP**. Adoção exige operar um produto inteiro (~6 vCPU / 12 GiB) |
| **C05** agregador | **Falha parcial silenciosa**: fonte com erro HTTP aparece como `{"error":...}` (correto), mas **fonte sem chave é omitida do JSON sem marcador** — o LLM não distingue "consultou e não conhece" de "nunca consultou". Além disso, as 4 tools unificadas **nunca enviam o header `Auth-Key` do abuse.ch** (falham com 401 permanente mesmo com chave correta), e `lookup_ip` anuncia Feodo na própria `description` e nunca a consulta |
| **C08** anti-injection | **A defesa não existe na categoria alegada.** A versão travada no lockfile (`prompt-defense-audit@1.3.0`) tem 22 regras e **ZERO de prompt injection** — são regras de XSS/SQLi/shell/credencial, i.e. OWASP **LLM05**, não LLM01. Na versão nova, as 4 regras adjacentes só disparam em chaves JSON de listas fechadas que **não incluem** `value`, `comment`, `info` nem `Tag.name` — exatamente os campos adversariais do MISP. **Pior: o caminho de bloqueio devolve ao modelo `JSON.stringify(scan.threats)` com até ~120 caracteres de conteúdo adversário por casamento** — o bloqueio vira canal de entrega |

## Lição central do Grupo C (CV-15)

**C08 + C02 + C03 convergem numa mesma conclusão de projeto:** num pipeline de CTI, detector
heurístico de prompt injection só serve como *tripwire de log*. A defesa real é **redução de
superfície** (read-only por construção, gate humano para escrita) somada a **marcação de
proveniência** do conteúdo não confiável.

C08 é a prova por absurdo (controle da categoria errada, nos campos errados, falhando de forma
insegura — e que *instrui o agente a confiar no dado como já filtrado*, deixando-o menos
desconfiado do que estaria sem defesa alguma). C02 é a prova por construção (sem superfície de
escrita, a classe de bug é inalcançável). C03 é o contra-exemplo (escrita direta no grafo vivo,
com delete, sem o gate que o próprio produto aplica ao seu chatbot).

## Lição de teste do Grupo C (CV-16)

**"Mock prova invocação; só asserção contra estado prova efeito."** [corr-F3] Rebaixado: **2 instâncias [FATO]** (C02, C04) + o `add_attribute` do baseline como mesma LIÇÃO (não mesmo fenômeno — foi "sucesso sem persistência" corrigido por round-trip, não falso-verde mascarando bug). C04: o código lê `stix_id`/`labels` mas o pycti retorna `standard_id`/`objectLabel` → ID primário VAZIO em runtime; a suíte 100% mockada **alimenta as mesmas chaves que o código lê, mascarando o bug**. C02: 41 testes verdes, todos
sobre `MagicMock`, e uma ferramenta **100% morta em produção** — o teste afirmava o valor errado
contra um dublê que aceita qualquer coisa, *travando* o bug em vez de detectá-lo. Mesma família do
`add_attribute` que reportava sucesso sem persistir. Mitigações citadas: `create_autospec` em vez
de `MagicMock`, um contract test por wrapper, e **read-after-write** nas tools de escrita.

## C07 — nota para a comparação de MISP MCP (3 implementações agora mapeadas)

| Implementação | Tools | Escrita? | Instala/opera | Nota |
|---|---|---|---|---|
| **C02** MISP oficial (Python) | 14 | **não** (read-only) | **não instala limpo** (SDK mcp 2.x) | arquitetura p/ estudar, impl p/ forkar |
| **C07** gbrigandi (Rust) | 9 | **não** (read-only) | **binário único estático** (deploy trivial) | read-only em 2 camadas; **TLS inseguro por default** (`MISP_VERIFY_SSL` ausente → `danger_accept_invalid_certs`) |
| **vendorizado** "MISPerer" (Python) | **27** | **sim + destrutivas** (`delete_event`/`delete_user`/`publish`) | em uso no projeto | **P0 de superfície** (já registrado) |

Ganho do Rust (veredito honesto do pesquisador): o workload é **I/O-bound** — vender "rápido" é
marketing. O ganho real é **operacional** (binário único musl/macOS assinado resolve exatamente a
dor do C02 que "não instala limpo") + **tipagem forte de contrato**. Mas: read-only é garantido
pela **ausência de superfície de escrita**, não pela tipagem — o Rust só daria base melhor SE a
escrita fosse adicionada. Achado de segurança próprio: **default TLS inseguro**, contrariando o
próprio README. Maturidade baixa: 2 commits, 1 star, ~10 meses parado, não está em crates.io.

**Implicação para a decisão de MISP MCP do projeto:** tanto C02 quanto C07 demonstram, por
construção, a correção do P0 — **MISP MCP de investigação deve ser read-only**. A escrita
(criar/publicar evento), quando necessária, é um caminho separado e explícito, com gate — não 27
tools soltas no mesmo servidor. O caso SmartRecruta validou isto na prática: a criação do evento
foi um ato deliberado e confirmado, não algo que o modelo deveria poder fazer a qualquer momento.

## Fase 2 — FECHAMENTO (22/22)

Todos os 22 alvos investigados individualmente, cada um com relatório de 16 seções + evidência
+ marcação [FATO]/[DOC]/[INFERÊNCIA]. Zero alvos sem relatório. Incidente de contaminação da API
do GitHub detectado e mitigado (3 ocorrências, todas pegas pelos pesquisadores; lote final com
verificação de identidade obrigatória — nenhuma recorrência).

**Convergências consolidadas (CV-1 a CV-16):** registradas acima. As de maior peso para a Fase 4:
CV-7 (forma perfeita, substância ausente — 3 repos), CV-9 (roteamento negativo — 4 relatórios),
CV-11 (flag de honestidade não lida — 3 repos; baseline à frente), CV-13 (`except` largo esconde
erro de programação), CV-14 ("o modelo mede, o código decide"), CV-16 (mock prova invocação, não
efeito — 3 instâncias + validação viva no caso SmartRecruta).

**Datasets/frameworks de avaliação (Grupo D) — síntese:**
- **CTI-Bench/CTI-ATE** (via B06): dataset público, métricas recomputadas e confirmadas → **fonte de dados** da estratégia de evals.
- **CTI-REALM** (D01): eval AGÊNTICO (trajetória ReAct); dataset domínio Sigma/KQL (baixa transferência), mas **Inspect AI + scorer LLM-judge calibrado** (alta transferência de método).
- **ACESEvals/SABER** (D02): **pontua trajetória de agente** (ToolStep) — é a categoria certa para avaliar a skill que roteia ~130 tools. Lock-in alto (fork de inspect_ai, Azure). Entregável = padrões, não o framework.
- Os três convergem no método: **determinístico primeiro, LLM-judge só onde preciso, com grounding anti-alucinação** (verificar que o reportado veio de output real de tool).

---

# FASE 3 — Consolidação das revisões (5/5 concluídas)

Correções de integridade aplicadas aos docs de consolidação (marcadas `[corr-F3]`):
contagem de testes 9→11; qualificador "Implemented-source/Unverified-runtime" para projetos
externos (nada foi executado); CV-16 rebaixado a 2 [FATO]+1 lição; SmartRecruta read-after-write
reclassificado [DOC]; correção factual da dívida #7/CV-1 (texto de terceiro NÃO chega ao LLM hoje —
superfície é futura, via `ai_extract`).

## Findings Critical/High adjudicados (dirigem a Fase 4)

| ID | Sev | Finding | Revisor | Adjudicação do Research Director |
|---|---|---|---|---|
| **SEC-01** | **Critical** | MCP MISP vendorizado expõe `delete_event`/`delete_user`/`publish_event` ao LLM sem gate | Segurança | ACEITO. É o P0. Trocar pelo oficial read-only (C02/CAP-13) OU remover tools destrutivas |
| **SEC-02** | **Critical** | Injeção indireta EXPLORÁVEL: conteúdo MISP adversário → `str(events)` cru → LLM com tools destrutivas | Segurança | ACEITO. Fecha o loop com SEC-01. Resposta: redução de superfície + envelope de proveniência |
| **CTI-C1** | **Critical** | Os 6 PIRs não cobrem a ameaça dominante de banco de varejo (fraude contra o CLIENTE); SmartRecruta não encaixa em nenhum | Domínio CTI | ACEITO — o finding de produto mais valioso. Novos PIRs: golpe de marca não-typosquat, spyware mobile vs OTP-SMS, abuso automatizado de API |
| **EVAL-F1** | **Critical** | 0 de 9 armadilhas documentadas têm teste; o produto (`asm_join`, `sources`) sem teste | Avaliação | ACEITO. Determinístico-first: fechar antes de qualquer eval de LLM. Maior risco×menor custo |
| **ARCH-F1** | High | Grafo sem arestas: LIGAR (resolver na coleta → `entity_techniques`), **REJECT Neo4j** | Arquitetura | ACEITO. Precisão nova: aresta `uses` vai p/ `cti.entity_techniques`, não `relationships` — é o PIR-6 |
| **ARCH-F2** | High | Duas camadas = separação saudável; seam único = MCP **read-only** sobre `cti.*` | Arquitetura | ACEITO. Write-back é seam 2, separado, com gate |
| **ARCH-F3** | High | NÃO trocar pipeline linear por StateGraph; grafo só na investigação sob demanda | Arquitetura | ACEITO. Resolve a divergência: CAP-01 rebaixada a "só investigação ramificada", não lacuna da coleta |
| **ARCH-F4** | High | Multiagente não se justifica por qualidade; default = loop único; subagente só por isolamento | Arquitetura | ACEITO. Alinha com B06 (ganho é do modelo, não da decomposição) |
| **SEC-03** | High | Gate de escrita MISP deve ser estrutural (`request_id` idempotente aprovado pelo host), não prosa | Segurança | ACEITO. Read-after-write confirma persistência, não autorização |
| **SEC-04** | High | Defesa de injection real = redução de superfície + envelope de proveniência (NFKC+nonce) nos campos adversariais; regex só tripwire | Segurança | ACEITO |
| **SEC-05** | High | Supply chain: MCPs vendorizados, bus factor 1, sem pin; job de revalidação (CAP-17) | Segurança | ACEITO |
| **CTI-H1** | High | Decay: constantes do baseline MAIS certas que A03; adotar a ESTRUTURA (calcular na leitura, retire se hit==0), manter valores | Domínio CTI | ACEITO. Reforça: baseline à frente nos valores |
| **CTI-H2** | High | PIR-6 duplamente quebrado (`entity_techniques` nunca escrita) | Domínio CTI | ACEITO = ARCH-F1 por outro ângulo |
| **CTI-H3** | High | `confidence` de entidade/relação lido por NENHUMA view PIR (AP-5 dentro do baseline) | Domínio CTI | ACEITO. Fix = CAP-21 + views lerem o campo |
| **EVID-F-H1** | High | "Implemented" externo é por leitura estática, sem execução — qualificar | Evidência | ACEITO e aplicado (qualificador transversal no catálogo) |

## Divergências registradas (sem consenso forçado)

- **CAP-01 (StateGraph) é "lacuna real" da coleta?** Catálogo dizia que sim; Architecture Reviewer
  (F3/divergência) diz NÃO — pipeline linear é superior para batch, grafo só se justifica se um PIR
  exigir ramificação na coleta, e nenhum dos 6 exige. **Resolução:** aceito a posição do revisor;
  a arquitetura-alvo põe grafo/loop ReAct SÓ na investigação sob demanda, não na coleta.
- **Eval de trajetória (CAP-30) agora:** Domínio CTI diz "teatro no estado atual"; Avaliação diz
  "teste de seleção-de-ferramenta simples entrega 80% sem Docker/inspect_ai". **Resolução:** P3, e
  na forma barata (sem framework), não a suíte completa.

## Convergência mais forte das 5 revisões

Três revisores independentes (Arquitetura F4, Avaliação F7, e implícito em Domínio) convergem em
**NÃO adotar frameworks/complexidade externa** (LangGraph sem licença, Neo4j, inspect_ai/Azure) —
o valor está nos PADRÕES reimplementados sobre o stack atual (Postgres + Python stdlib). Isto
disciplina toda a arquitetura-alvo contra over-engineering.

---

# QUALITY GATES (§13 da missão) — verificação final

- [x] Arquitetura atual investigada com evidência de código (`00`, arquivo:linha)
- [x] Os 22 links examinados individualmente (`projects/` = 22 arquivos)
- [x] Cada link com relatório OU registro de indisponibilidade (B04 = URL 404 documentado; C03 = doc, não código)
- [x] Implementado × planejado diferenciado (6 fases PLANNED no baseline; "Implemented-source" nos externos)
- [x] Relatórios passaram por revisão de completude (5 revisores)
- [x] Evidências insuficientes identificadas (seções "Sem evidência" em cada relatório; Unverified marcado)
- [x] Catálogo de capacidades consolidado (`01`, 53 CAPs)
- [x] Duplicidades tratadas (dedup semântico; variantes preservadas)
- [x] Gap analysis compara capacidades REAIS, não documentação (`02`, filtrado pelas revisões)
- [x] Oportunidades com justificativa técnica (`02`/`04`, cada uma com finding de origem)
- [x] Riscos de segurança considerados (revisão dedicada; P0 adjudicado Critical)
- [x] Recomendações compatíveis com a arquitetura existente (`03` evolutiva; REJECT a over-engineering)
- [x] Roadmap com critérios de aceite (`04`, cada item)
- [x] Estratégia de evals contempla regressão (`05`, Nível 1 determinístico primeiro)
- [x] Nenhum código do projeto modificado (só `research/` e `incidents/` criados)
- [x] Nenhuma funcionalidade fictícia (marcação [FATO]/[DOC]/[INFER]; correções de integridade aplicadas)

## Limitações assumidas explicitamente

1. Nada executado nos projetos externos (decisão de segurança) → "Implemented" externo é estático.
2. C03/B03 avaliados por doc/superfície (código fechado/404) → incerteza declarada.
3. Incidente de contaminação da API do GitHub (3×, mitigado) → ground truth declarado no lote final.
4. Rate limit de sessão interrompeu a Fase 2 uma vez (17/22); retomada completou 22/22.
5. Validação "viva" do SmartRecruta rebaixada a [DOC] (artefato não commitado em `research/`).

**STATUS: as 4 fases concluídas. 22/22 relatórios, 5/5 revisões, 8 documentos de síntese.**
