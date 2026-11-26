# 02 — Gap Analysis (capacidades externas × baseline)

> Comparação fundamentada no CÓDIGO do baseline (`00-current-architecture.md`), filtrada pelas 5
> revisões da Fase 3. Estados: IMPLEMENTED / PARTIAL / PLANNED / ABSENT / UNKNOWN (Fase 1).
> Regra: biblioteca instalada ≠ funcionalidade usada. "Implemented" externo = source/unverified-runtime.

## Matriz comparativa (capacidades que movem a agulha)

| Capacidade | Referência | Estado atual (baseline) | Evidência interna | Lacuna | Classe |
|---|---|---|---|---|---|
| Grafo com arestas (ator→técnica) | CAP-22, B01/B02 | **ABSENT na persistência** / coletado na origem | `sources.py:659-661` emite `_stix_rel`; `ingester.py` não despacha; `entity_techniques` nunca escrita (`schema.sql:162`) | arestas coletadas e descartadas → PIR-6 retorna silêncio | **IMPROVE** |
| Decay de IOC | CAP-23, A03-irmã | **PLANNED** | `manifest.py:21` config; nenhum código aplica; `schema.sql:101` superestima | sem retirement/meia-vida | **BUILD** (estrutura) |
| PIRs p/ fraude ao cliente | CAP n/a, SmartRecruta | **ABSENT** | `pirs.yaml` 6 PIRs, todos perímetro | golpe de marca não-typosquat, spyware vs OTP, abuso de API | **BUILD** |
| MISP MCP seguro (read-only) | CAP-13, C02/C04/C07 | **ABSENT (perigoso)** | `vendor/misp-mcp/server/server.py` 27 tools c/ `delete_user` | superfície destrutiva exposta ao LLM | **REPLACE** |
| Gate de escrita estrutural | CAP-14, C01 | **ABSENT** | só prosa `SKILL.md:104-109` | escrita sem consentimento idempotente | **ADAPT** |
| Envelope de proveniência (anti-injection) | CAP-38/51, C08 | **ABSENT** | — | conteúdo não confiável não marcado (futuro `ai_extract`) | **BUILD** |
| Confiança lida por consumidor (grafo) | CAP-21/50, B02 | **PARTIAL** | `via_fallback` lido (`ai_relevance.py:195`); mas `entities.confidence` lido por nenhuma view | inferido=observado na atribuição | **IMPROVE** |
| Regressão dos bugs conhecidos | CAP-37, D-reviewer | **ABSENT** | 0/9 armadilhas de `ESTADO.md` testadas; `asm_join`/`sources` sem teste | produto sem rede de segurança | **BUILD** |
| Eval da saída do LLM | CAP-31/33, D01/D02 | **ABSENT** | zero eval; `acao` texto livre (`ai_relevance.py:183`) | sem grounding da saída | **BUILD** |
| MCP read-only sobre `cti.*` | CAP-11, ARCH-F2 | **ABSENT** | pipeline e skill isolados | agente não lê o que a pipeline já sabe | **BUILD** |
| Revalidação de dependências externas | CAP-17, A01 | **ABSENT** | sofreu Hybrid Analysis 410 nesta sessão | nenhum detector de endpoint morto/caro | **BUILD** |
| Roteamento negativo na skill | CAP-12, A04/A06 | **ABSENT** | `SKILL.md` 125 ln, 7 fluxos, sem `Do not use when` | ativação ambígua | **IMPROVE** |
| Pipeline rodou ponta-a-ponta | — | **PLANNED** | `docs/ESTADO.md` — AWS vazia, nunca ingeriu/correlacionou | correção/IA não exercitadas | **BUILD** (operar) |
| "modelo mede, código decide" formalizado | CAP-03, B04 | **PARTIAL** | clamp de score (`ai_relevance.py:187`); `acao` livre | contrato não imposto no `acao` | **IMPROVE** |

## Onde o baseline está IGUAL ou À FRENTE (não mexer — missão proíbe reabrir o que funciona)

| Capacidade | Evidência | Veredito |
|---|---|---|
| ATT&CK resiliente a reestruturação | `sources.py:640-648` deriva tática de `kill_chain_phases` | **À FRENTE** (A02/A04/A06 cravam e quebram; `defense-evasion` sumiu) |
| LLM aditivo que nunca filtra | `ai_relevance.py:8-11` (LEFT JOIN de propósito) | **À FRENTE** (B01 dá veredito sobre mock) |
| Confiança de modelo lida + alarme | `ai_relevance.py:195-197` (>30% fallback grita) | **À FRENTE** (B01/B04/A02 emitem e ignoram) |
| "Resultado vazio é inteligência" | `run_intel.py:82-84` + `v_saude_fontes` | igual ao melhor externo (A01) |
| Dedup por hash semântico | `schema.sql:49-51` + testes | igual ao padrão (A03 P5) |
| Decay — VALORES | ip14/url30/domain90/hash3650 | **À FRENTE** do A03 (hash não rotaciona; só falta a estrutura) |
| Score explicável determinístico | `asm_join.py` SCORES | igual/à frente (B05 tem pesos sem eval) |
| STIX-lite relacional (não Neo4j) | `schema.sql:110-173` | **decisão correta** — Architecture Reviewer REJECT Neo4j |
| Threat hunting procedural | `incidents/.../threat-hunting.md` | **À FRENTE** do bundle SOC A04 ("hunt" 18× sem procedimento) |

## O que NÃO adotar (REJECT, com justificativa)

- **Neo4j / grafo nativo** (B01/B02/B03): o KG do B01 faz só 1-hop, schema nunca aplicado, injeção
  Cypher; o relacional + `pg_trgm` resolve os 6 PIRs em 1-2 saltos. Regressivo. (ARCH-F1)
- **LangGraph na coleta** (B01): sem licença (CV-12), recompile-per-request, fail-open; `FASES_COLETA`
  já é o padrão. Grafo só na investigação sob demanda. (ARCH-F3)
- **Multiagente por qualidade** (B06): ganho é do modelo, não da decomposição; zero ablação.
  Subagente só por ISOLAMENTO de conteúdo não confiável. (ARCH-F4)
- **inspect_ai/ACESEvals/Docker** como framework (D01/D02): lock-in (Azure, fork obrigatório);
  reimplementar os padrões de scorer em Python. (EVAL-F7)
- **Scripts por skill gerados em lote** (A03/A05): anti-padrão AP-1, sem teste.
- **Detector regex de prompt injection** (C08): teatro; regressão de segurança (induz confiança).
- **MCPs de terceiro que só duplicam cobertura** (C05/C06 como fonte; A01 Apify): pouca fonte nova
  (só LeakCheck em C06), lock-in (Apify). Adotar PADRÃO (poller+cache, falha explícita), não o código.

## Classificação-resumo das oportunidades

**ADOPT** (componente externo): nenhum software externo inteiro — todos têm lock-in, bus factor 1,
ou licença bloqueante. **Dataset** CTI-Bench (B06) é o único artefato externo adotável direto.
**ADAPT** (padrão): CAP-14 governança de escrita, CAP-21 edge_kind, CAP-31/33 scorer calibrado+grounding.
**BUILD**: novos PIRs, decay, envelope de proveniência, regressões, MCP read-only sobre cti.*, revalidação.
**IMPROVE**: ligar arestas do grafo, roteamento negativo, formalizar "código decide", views lerem confidence.
**REPLACE**: MCP MISP vendorizado → read-only.
**DEFER**: eval de trajetória completo, engine de contradição, hybrid RAG.
**REJECT**: ver acima.
