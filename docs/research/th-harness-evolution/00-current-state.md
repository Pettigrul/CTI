# 00 — Current State Assessment

Data: 2026-11-27. Commit de referência: `55c7e11` na branch `reorganiza-harness`, com `CLAUDE.md` modificado e `docs/agents/` fora do git. Método: leitura integral dos arquivos citados. Nada foi executado, exceto listagens e contagens de linhas.

Rótulos: `[FATO]` foi observado no arquivo citado; `[INFERÊNCIA]` é leitura minha; `[OPORTUNIDADE]` é possibilidade, sem decisão.

Este documento substitui, como baseline, `threat-hunting-benchmark/00-current-architecture.md` (2026-10-13). Aquele baseline descrevia uma pipeline Python (19 coletores, Postgres, 7 correlações SQL) que **saiu do repositório** e hoje vive em `../CTI-pipeline` (`docs/ROADMAP.md`, decisão de 2026-11-27) `[FATO]`. As conclusões sobre a pipeline (grafo sem arestas, `entity_techniques` nunca escrita etc.) não descrevem mais este repositório.

---

## 1. Em uma página

O harness é uma **camada de instrução e governança sobre ferramentas de terceiros**. Não é um runtime de investigação. Ele tem quatro peças:

1. **Instruções:** `AGENTS.md` (fluxo de caso e regras de engajamento) e 5 skills em `.agents/skills/`. Somam ~320 linhas de SKILL.md e mais 3 references do google-dorking.
2. **Ferramentas:** 9 MCP servers de enriquecimento externo (`.mcp.json`), um CLI determinístico próprio (`dorkctl.py`, 656 linhas, com 331 linhas de teste) e um MCP próprio (`vendor/cti-extra-mcp/server.py`, 250 linhas, 9 tools).
3. **Estado:** o caso em `cases/<id>/`, um diretório de arquivos Markdown, CSV e JSON validado por `scripts/cases.py` (214 linhas).
4. **Governança:** uma política única (`scripts/policy.json`) aplicada por `scripts/guard.py` e gerada para 4 agentes (Claude Code, Codex, pi e agy) por `scripts/sync-agents.py`, com verificação em `scripts/doctor.sh`.

**O que ele faz de fato:** CTI externa. Enriquece IOCs, faz brand protection e typosquatting, hunting por Google dorks (exposição e abuso de marca), OSINT e registro no MISP.

**O que ele não faz:** threat hunting sobre telemetria interna. Não há conector de SIEM, query language, análise de logs, catálogo de telemetria, hipótese estruturada, laço investigativo com estado, subagente nem avaliação de investigação `[FATO]`: nenhum arquivo do repositório fora de `docs/research/` e `cases/` menciona UDM, YARA-L, Datadog, Sigma, KQL ou SPL.

**Mudança de premissa em relação à pesquisa anterior:** o gap analysis de 2026-10-13 (`threat-hunting-benchmark/02-gap-analysis.md` §1) condicionou tudo a uma pergunta: *existe telemetria acessível?* A missão atual responde que a organização usa **Google SecOps e Datadog** e que o operador também fornecerá logs exportados. Isso move o projeto do cenário S1 (sem telemetria) para S2/S3, e torna construível o "miolo" do ciclo de hunting que lá foi classificado como AUSENTE (hipótese → telemetria → plano → query → laço). `[INFERÊNCIA]` Ainda **não se sabe** que tipo de acesso existe: API, papel read-only, cotas, retenção, quais fontes são ingeridas. Isso é a primeira questão aberta (`05-open-questions.md`).

---

## 2. Arquitetura existente

```mermaid
flowchart LR
  subgraph Agentes
    CC[Claude Code] & CX[Codex] & PI[pi] & AG[agy]
  end
  AGENTS[AGENTS.md] --> Agentes
  SK[.agents/skills/*] --> Agentes
  Agentes -->|tool call| GATE{guard.py / permissions}
  GATE -->|pass/ask/deny| MCP[9 MCP servers]
  MCP --> EXT[(VT, GTI, Shodan, Censys, urlscan, WhoisXML, darknet feeds, MISP, ATT&CK)]
  Agentes -->|Bash| DORK[dorkctl.py]
  DORK --> SERP[(Serper/SerpAPI)]
  Agentes -->|escreve| CASE[(cases/<id>/)]
  CASES[cases.py check/status/index] --> CASE
  POL[policy.json + .mcp.json] --> SYNC[sync-agents.py] --> CFG[settings.json, .pi, .codex, plugin agy]
  DOC[doctor.sh] --> CASES & SYNC & DORK
```

### 2.1 Componentes e responsabilidades

| Componente | Arquivo | Responsabilidade | Natureza |
|---|---|---|---|
| Instrução raiz | `AGENTS.md` (5,6 KB) | Fluxo do caso em 5 passos, regras de engajamento, mapa do repositório | Prosa `[FATO]` |
| Skill de CTI | `.agents/skills/cti-investigation/SKILL.md` (132 ln) | Runbook por tipo de IOC (domínio, IP, hash, URL, e-mail, marca, ator) com ordem de tools e registro no MISP | Prosa, procedural `[FATO]` |
| Skills de dork | `dork-exposure-audit` (46), `dork-threat-hunt` (52), `google-dorking` (34 + 3 refs) | Hipótese de abuso de marca ou exposição → plano → execução → triagem → relatório | Prosa sobre motor determinístico `[FATO]` |
| Motor de dork | `google-dorking/scripts/dorkctl.py` | `plan` (escopo e lint), `run` (Serper/SerpAPI com retentativa em zero), `ingest`, `triage` (score determinístico), `calibrate`, `search`, `packs` | Código + 331 ln de teste `[FATO]` |
| Catálogo de dork | `google-dorking/data/catalog.jsonl` (19.838 linhas), `packs.json` | Corpus compilado de `knowledge/dorks-corpus/` por `build_catalog.py` | Dado consultável por tool `[FATO]` |
| Skill de OSINT | `osint-investigation/SKILL.md` (57) | Roteia para a base vendorizada `vendor/osint-agent-skills/knowledge/` por tipo de sujeito, com ACH e rótulos de confiança | Progressive disclosure sobre base de terceiros `[FATO]` |
| MCP próprio | `vendor/cti-extra-mcp/server.py` | Censys (host, webproperty, cert), urlscan (search, result, submit), WhoisXML | Código `[FATO]` |
| Ciclo do caso | `scripts/cases.py` | `new` (template), `status` (SessionStart), `check` (frontmatter, seções, formato do evidence-log e do iocs.csv, vazamento de chave), `index` | Código, stdlib `[FATO]` |
| Gate de tools | `scripts/guard.py` + `scripts/policy.json` | deny/ask/require_args por servidor e tool MCP; formatos claude, agy e pi | Código `[FATO]` |
| Gerador de config | `scripts/sync-agents.py` | Gera permissões e configs MCP dos 4 agentes a partir das fontes únicas | Código `[FATO]` |
| Verificação | `scripts/doctor.sh` | Dependências, segredos rastreados, symlink de skills, `cases.py check`, testes do dorkctl e da extensão do pi, configs em dia, guard bloqueia urlscan público | Código `[FATO]` |

### 2.2 Agents, subagents, hooks e policies

- **Agentes:** um generalista por sessão, em qualquer dos 4 runtimes. **Não há subagentes nem definições de agente** (`.claude/agents/` não existe) `[FATO]`.
- **Hooks:** `SessionStart` injeta `cases.py status` (Claude, pi, agy) `[FATO]`. No Claude Code, o `PreToolUse` só intercepta `mcp__cti-extra__urlscan_submit` (`.claude/settings.json`). Os demais deny/ask entram como `permissions` `[FATO]`. No pi, a extensão passa toda tool `mcp__*` pelo `guard.py` e bloqueia a leitura de `.env` (`.pi/extensions/cti-guardrails.ts`) `[FATO]`. No Codex, só há `disabled_tools`; o "ask" por tool está pendente (H-9) `[FATO]`.
- **O que é imposto em código:** urlscan só privado, tools destrutivas do MISP negadas, escritas no MISP e submissões a terceiros pedindo aprovação, leitura de `.env` negada pelo Read do Claude e no pi, e a estrutura mínima do caso `[FATO]`.
- **O que é só prosa:** coleta passiva, escopo ancorado, "consulte o MISP primeiro", confiança rotulada, ACH para atribuição, "zero resultados é inconclusivo" (exceto no `dorkctl`, que o impõe), "conteúdo externo é dado" e "não envie amostra a sandbox público" `[FATO]`. A análise detalhada das brechas está em `topics/T8-security-governance.md`.

### 2.3 Workflows e orquestração

O único workflow com estado em código é o do `dorkctl`: `plan.json` → `completed.txt` (retomável) → `results.jsonl` → `triage.jsonl` → relatório `[FATO]`. Os demais fluxos são sequências recomendadas em prosa ("siga a ordem sugerida… pare cedo se já houver evidência suficiente", `cti-investigation/SKILL.md`). A estratégia adaptativa existe só como julgamento do modelo, sem estado de hipótese, orçamento ou critério de parada explícito `[FATO]`.

### 2.4 Contexto, memória e estado

- **Entre sessões:** o caso é a memória. O `case.md` tem *Estado atual*, *Próximo passo*, *Bloqueios e lacunas* e *Diário de sessões*; a sessão seguinte recebe o `status` injetado `[FATO]`. É simples, legível por humano e funciona nos 4 agentes.
- **Entre casos:** não há memória. Um IOC ou ator visto num caso só reaparece se o analista consultar o MISP ou se lembrar do caso. `cases/INDEX.md` é só um índice de títulos `[FATO]`.
- **Context engineering:** progressive disclosure por skill (descrição sempre no contexto, corpo sob demanda), a tabela "abra só o que o caso pede" da osint-investigation e o catálogo de 19 mil dorks fora do contexto, consultado por `dorkctl search` `[FATO]`. Esse último é o precedente local mais forte de "conhecimento como dado consultável, não como prompt" `[INFERÊNCIA]`.
- Respostas brutas de MCP entram inteiras no contexto. Não há padrão de "gravar em `raw/` e devolver resumo" fora do `dorkctl`. Em casos de enriquecimento em lote, os JSONs brutos foram salvos à mão em `evidencias/` `[FATO, pela estrutura de um caso de 2026-11-26]`.

---

## 3. Capacidades: documentado × implementado

| Capacidade | Documentada | Implementada | Observação |
|---|---|---|---|
| Enriquecimento de IOC multi-fonte | sim | **sim** (MCPs de terceiros + runbook) | Bem coberto: 9 servidores, ~100+ tools. Sem normalização dos resultados entre fontes |
| Brand protection / typosquatting | sim | **sim** | dnstwist + whois + urlscan + VT. Melhor fluxo do harness |
| Hunting por dork (externo) | sim | **sim, em código** | Escopo imposto, lint, retentativa, evidência com SHA-256, triagem por score, testes |
| Auditoria de exposição | sim | **sim** | Mesmo motor |
| OSINT de pessoa, empresa, cripto | sim | **parcial** | Metodologia vendorizada. Várias tools do MCP `osint` quebradas (RDAP 302, crt.sh 502, bgpview) `[FATO, osint-investigation §3]` |
| Registro no MISP | sim | **sim, com gate** | Ask + confirmação por `get_event_by_id` em prosa |
| Atribuição com ACH | sim | **só prosa** | Aponta para `structured-analytic-techniques.md`. Nenhum artefato de ACH exigido ou validado |
| Confiança rotulada | sim | **parcial** | Vocabulário em 3 lugares, com escalas diferentes (ver §5) |
| Ciclo de caso com estado | sim | **sim** | `cases.py` impõe o mínimo |
| Evidência com integridade | sim | **parcial** | SHA-256 e artefato só no que o `dorkctl` grava; o resto depende do agente preencher a linha à mão |
| Threat hunting em telemetria | não | **não** | `tipo: hunt` existe em `cases.py`, mas hoje significa hunting externo por dork |
| Hipótese estruturada | parcial (dork-threat-hunt §1: "frase verificável, o que confirma e o que descarta") | **não** | Campo livre em `case.md` |
| Análise de logs | não | **não** | Um caso de 2026-10 tem "consultas de caça (pseudo — adapte ao seu SIEM)": o harness hoje **produz** hipóteses e pseudo-queries para outro executar, mas não executa `[FATO]` |
| Mapeamento ATT&CK | sim | **parcial** | MCP `mitreattack` (técnicas, grupos, mitigações); sem data sources/components nem analytics |
| Detection engineering | não | **não** | |
| Avaliação de investigação | ROADMAP H-5 | **não** | Só testes unitários do `dorkctl` e da extensão do pi |
| Timeline, grafo, visualização | osint (mermaid) | **não** | Template de grafo vendorizado, sem uso imposto |

---

## 4. Pontos fortes a preservar

1. **O caso como unidade de estado e memória**, independente de agente, legível por humano, versionado e validado. Qualquer evolução (hipóteses, ledger de queries, timeline) cabe como mais arquivos no mesmo diretório `[INFERÊNCIA]`.
2. **Fonte única + geração + verificação** (`.mcp.json`, `policy.json` → `sync-agents.py` → `doctor.sh`). Uma regra entra num lugar só, e o doctor acusa drift. É um padrão de engenharia de harness mais maduro do que o da maioria dos projetos externos analisados na pesquisa anterior (`threat-hunting-benchmark/reviews/harness-architecture-review.md`) `[INFERÊNCIA]`.
3. **Gates estruturais para as regras de maior risco**, em vez de prosa (urlscan privado, MISP), aplicados igualmente aos 4 agentes `[FATO]`.
4. **O `dorkctl` como modelo de ferramenta investigativa:** escopo validado antes de executar, plano persistido e retomável, evidência com hash por consulta, a semântica "zero = inconclusivo" imposta em código (`zero_results_inconclusive`, `ZERO_RETRIES`), triagem determinística e o LLM só no julgamento final. É exatamente a divisão "o LLM propõe, o código dispõe, conta e registra" que a pesquisa anterior apontou como a única tese que sobrevive à leitura de código (`threat-hunting-benchmark/08-hunting-lifecycle-assessment.md` §5) `[INFERÊNCIA]`.
5. **Lacuna explícita como regra:** fonte sem chave, falha ou cota vira linha de lacuna, sem substituição silenciosa (`AGENTS.md`, `cti-investigation`, `handling.md`). É a semente da *telemetry awareness* `[INFERÊNCIA]`.
6. **Disciplina de discrição e coleta passiva**, adequada a um banco: sandbox só com aprovação, urlscan privado e validação do menor para o maior grau de interação (`handling.md`) `[FATO]`.
7. **Conhecimento grande fora do prompt** (catálogo de dorks, base OSINT por roteamento) `[FATO]`.

---

## 5. Limitações e lacunas

### 5.1 Lacunas de capacidade (comprovadas)

- **L1. Sem acesso a telemetria.** Não há conector de Google SecOps ou Datadog, nem análise local de logs exportados `[FATO]`.
- **L2. Sem conhecimento de telemetria.** Não há catálogo de fontes, schemas, campos, retenção ou cobertura; o agente não tem como saber o que é observável antes de concluir `[FATO]`.
- **L3. Sem objeto "hipótese".** A pergunta é um parágrafo em `case.md`. Não há critérios de confirmação e refutação estruturados, hipóteses secundárias, estado por hipótese nem veredito por hipótese `[FATO]`.
- **L4. Sem registro de query.** O `evidence-log.md` tem `Consulta` como texto livre. Faltam campos para plataforma, janela temporal, parâmetros, contagem, custo e status de execução, e não há como reexecutar `[FATO]`.
- **L5. Sem modelo de resultado.** Fora do `dorkctl`, nada distingue "zero", "falha", "fonte ausente" e "refutado" `[FATO]`.
- **L6. Sem memória entre casos.** Não há base de entidades, de hipóteses já testadas, de baselines ou de "o que já sabemos sobre este ator" que não dependa do MISP (que só guarda IOC validado) `[FATO]`.
- **L7. Sem avaliação.** Não há caso-ouro, replay nem métrica (H-5) `[FATO]`.
- **L8. Sem saída de engenharia de detecção** (Sigma, YARA-L, regra Datadog) `[FATO]`.

### 5.2 Limitações estruturais e metodológicas

- **L9. Escalas de confiança divergentes.** `AGENTS.md` usa Confirmado/Provável/Não verificado; `handling.md` usa confirmado/provável/não verificado/descartado/pendente; a osint-investigation usa Confirmed/Probable/Unverified/Inferred/Speculative; o `iocs.csv` tem uma coluna `confianca` sem vocabulário definido `[FATO]`. Um validador determinístico não tem como checar rótulos sem vocabulário único.
- **L10. Um template de relatório para tudo.** `templates/case/relatorio.md` é orientado a IOC (seção 2 é uma tabela de IOCs). Os casos reais já divergem: há `relatorio-cti.md`, `threat-hunting.md`, `verificacao-dominios.md` e diretórios `evidencias/` e `fontes/`. O `check` aceita `relatorio*.md` como fallback `[FATO]`. O formato não acompanha a diversidade de modalidades.
- **L11. Evidência sem ligação com afirmação.** O relatório "cita E-0001" por convenção; nada verifica que cada afirmação aponta para uma evidência existente `[FATO]`.
- **L12. O modo `hunt` é ambíguo.** Em `cases.py`, `tipo: hunt` cobre hoje hunting externo por dork; hunting em telemetria precisaria de outro contrato (fontes, janela, hipóteses) `[INFERÊNCIA]`.
- **L13. Respostas brutas no contexto.** As saídas grandes de MCP (VT, Shodan, darknet) entram no contexto do LLM sem resumo nem envelope de proveniência (H-6) `[FATO]`. Com logs, isso viraria o gargalo principal `[INFERÊNCIA]`.
- **L14. A cobertura de gates no Claude é por permissão, não por hook**, e não cobre Bash, WebFetch nem CLIs. Uma política de egress ou de orçamento de query não teria onde morar hoje `[FATO; detalhado em T8]`.
- **L15. A base OSINT é de terceiros e está parcialmente quebrada** (tools do MCP `osint` falham) `[FATO]`.

### 5.3 Já registrado no ROADMAP

H-1 (rotação de chaves expostas), H-2 (casos legado), H-3 (smoke test de MCP), H-4 (MISP read-only por construção), H-5 (casos-ouro), H-6 (envelope de proveniência), H-7 (passive DNS, Timesketch, TheHive, OpenCTI), H-8 (hook do agy) e H-9 (ask no Codex) `[FATO, docs/ROADMAP.md]`. As oportunidades em `03-opportunity-catalog.md` remetem a esses IDs quando coincidem.

---

## 6. Interoperabilidade CTI ↔ TH hoje

- **CTI → hunting externo:** existe. Ator ou família → `dork-threat-hunt` (pacotes `actor-reporting`, `adversary-opendir`) → candidatos → `cti-investigation` `[FATO]`.
- **CTI → hunting em telemetria:** existe só como **artefato de handoff**. Num caso de 2026-10 o harness produziu hipóteses, sinais e pseudo-queries "adapte ao seu SIEM" para outro time executar `[FATO]`. Não há caminho de volta: o resultado da execução não reentra no caso.
- **Hunting → CTI:** o registro no MISP é o único caminho formal, e só para IOC validado `[FATO]`. TTPs observados, baselines, hipóteses refutadas e lacunas de telemetria não têm destino.
- **Requisitos de inteligência (PIR/SIR):** inexistentes neste repositório. Existiam na pipeline (`pirs.yaml`, segundo a pesquisa anterior), que saiu `[FATO + INFERÊNCIA]`.

---

## 7. Testes, avaliações e benchmarks existentes

| Item | O que testa | O que não testa |
|---|---|---|
| `google-dorking/scripts/test_dorkctl.py` (331 ln) | lint, escopo, plano, run com backend simulado, triagem | qualidade da investigação |
| `scripts/test_pi_extension.mjs` (48 ln) | cenários de bloqueio da extensão do pi | os outros agentes, exceto o guard via doctor |
| `scripts/doctor.sh` | integridade do harness (configs, segredos, symlinks, casos) | se os MCP sobem (H-3), qualidade de saída |
| `cases.py check` | estrutura e estado mínimo do caso | grounding, consistência entre relatório e evidência |

Não há nenhuma avaliação de **comportamento do agente** `[FATO]`.

---

## 8. Arquivos analisados

`AGENTS.md`, `CLAUDE.md`, `README.md`, `.mcp.json`, `.claude/settings.json`, `.claude/hooks/session-start.sh`, `.pi/extensions/cti-guardrails.ts`, `.agents/plugins/cti/hooks.json`, `.codex/config.example.toml` (trechos), `scripts/policy.json`, `scripts/guard.py`, `scripts/cases.py`, `scripts/doctor.sh` (trechos), `templates/case/*`, `.agents/skills/*/SKILL.md` (todos), `.agents/skills/google-dorking/references/handling.md`, `.agents/skills/google-dorking/scripts/dorkctl.py` (funções `run_plan`, `evidence_row`, `triage_case` e assinaturas), `vendor/cti-extra-mcp/server.py` (assinaturas), `docs/AMBIENTE.md` §1, `docs/ROADMAP.md` e a estrutura (sem conteúdo sensível) dos 6 diretórios em `cases/`.

Não lidos: `.env*`, `.claude/settings.local.json` e `.codex/config.toml` (segredos), o conteúdo dos casos além de cabeçalhos e formatos, e o código dos MCPs de terceiros (já coberto em `cti-benchmark/projects/C01`–`C08`).
