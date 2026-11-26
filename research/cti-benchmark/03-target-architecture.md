# 03 — Arquitetura-alvo recomendada

> Princípio reitor (convergência das 5 revisões): **evoluir o que existe, não substituir.** Preservar
> o stack atual (Postgres + Python stdlib), rejeitar frameworks com lock-in, reimplementar padrões.
> A camada agêntica e a pipeline permanecem SEPARADAS, ligadas por UM seam read-only.

## Atual × proposta (resumo)

| Dimensão | Atual | Proposta |
|---|---|---|
| Coleta | pipeline linear de fases (bom) | **preservar**; só ligar arestas do grafo e aplicar decay |
| Grafo | nós sem arestas | **arestas resolvidas na coleta** → `entity_techniques`/`relationships` |
| Investigação agêntica | skill de 125 ln, sem estado | loop ReAct com parada determinística + MCP read-only sobre `cti.*` |
| MISP MCP | 27 tools c/ destrutivas | **read-only** + caminho de escrita separado com gate |
| Conteúdo não confiável | vai cru ao LLM (futuro) | **envelope de proveniência** marcado no consumo |
| Avaliação | 11 testes, zero eval | regressões determinísticas + grounding da saída LLM |
| Segurança | prosa | superfície reduzida + gate estrutural |

## Componentes a PRESERVAR (não tocar)

`run_intel.py` (orquestração aditiva), `harmonize.py` (ontologia IntelMQ + dedup), `asm_join.py`
(7 regras SQL + score explicável), `ai_relevance.py` (LLM aditivo + fallback + alarme), o schema
STIX-lite relacional, o padrão "vazio é inteligência", a resiliência ATT&CK.

## Componentes a MODIFICAR

1. **`ingester.py`** — adicionar despacho de arestas já resolvidas (`_entity_technique`), persistir
   `stix_id` (nova coluna em `entities`).
2. **`sources.py` / `mitre_attack_sync`** — resolver `_stix_rel` (STIX-id→entidade em escopo) na
   coleta e emitir aresta resolvida (ARCH-F1: a coleta tem todos os ids em escopo).
3. **`ai_relevance.py`** — fechar `acao` num enum (CAP-03), aplicar decay na leitura do score.
4. **views `v_pir_*`** — PIR-6 passa a ler `entity_techniques` populada; views de atribuição leem
   `confidence` e `edge_kind`.
5. **`.mcp.json`** — `misp` aponta para servidor read-only.

## Componentes NOVOS (mínimos, sobre o stack atual)

- **3 novos PIRs** (fraude ao cliente): golpe de marca não-typosquat, spyware mobile vs OTP-SMS,
  abuso automatizado de canal/API — cada um com view + alerta (padrão atual de PIR).
- **Módulo de decay** (`enrich/decay.py`): meia-vida por tipo (valores do baseline), `should_retire`
  se `hit_count==0`, estado `UNDER_REVIEW`. Calculado na leitura.
- **Envelope de proveniência** (`normalize/untrusted.py`): marca campos adversariais
  (`Attribute.value/comment`, `Event.info`, `Tag.name`, corpos de urlscan/RSS/darknet) com
  NFKC+nonce, consumido pela skill e pelo futuro `ai_extract`.
- **MCP read-only sobre `cti.*`** (`mcp/cti_readonly`): expõe as views `v_pir_*`, `correlations`,
  `entities`, `observables` — o seam que aterra o agente no que a pipeline já sabe (ARCH-F2).
- **Caminho de escrita MISP com gate** (`mcp/misp_write`, separado): `request_id` idempotente
  aprovado pelo host, estado durável antes do POST, read-after-write (CAP-14/SEC-03).
- **Job de revalidação de dependências** (`collect/selftest_sources.py` estendido): endpoint vivo?
  deprecado? — roda semanal, advisory (CAP-17).
- **Harness de regressão** (`tests/`): 9 armadilhas + módulos do produto.

## Organização de agents / skills (disciplinada)

- **Default: loop único.** Subagente SÓ por isolamento (conteúdo não confiável; partição de tools
  por risco). Nenhuma decomposição por "qualidade" sem ablação (ARCH-F4).
- **Skill decomposta por roteamento negativo** (CAP-12): cada fluxo (domínio/IP/hash/URL/e-mail/
  brand/ator) com `Do not use when:` explícito. Sem gerar script por skill (AP-1).
- **Grafo/ReAct só na investigação sob demanda**, com os critérios de parada determinísticos do B04
  (cap de rounds, fail-closed, `CancelledError` fora do `except`).

## Diagramas

### Arquitetura de componentes (alvo)
```mermaid
flowchart TB
  subgraph Coleta["PIPELINE (batch, determinística — preservada)"]
    SRC["sources.py (19 coletores)"] --> HARM["harmonize.py"]
    HARM --> ING["ingester.py (+arestas resolvidas)"]
    ING --> DB[("Postgres cti.*<br/>eventos+grafo+inventário")]
    DB --> COR["asm_join.py (7 regras SQL)"]
    COR --> REL["ai_relevance.py (LLM aditivo)"]
    REL --> VIEWS["views v_pir_* (6+3 PIRs)"]
    DECAY["decay.py (meia-vida na leitura)"] -.-> DB
  end
  subgraph Agentic["INVESTIGAÇÃO (sob demanda — agêntica)"]
    SKILL["skill (roteamento negativo)"] --> LOOP["loop ReAct<br/>parada determinística"]
    LOOP --> MCPEXT["MCPs externos (VT/Shodan/...)"]
    LOOP --> MCPRO["MCP read-only cti.* (seam 1)"]
    LOOP --> ENV["envelope de proveniência<br/>(conteúdo não confiável)"]
  end
  MCPRO -.read-only.-> VIEWS
  LOOP -.seam 2: write-back com GATE.-> MISPW["MCP misp_write (request_id, read-after-write)"]
  MISPW --> MISP[("MISP read-only p/ leitura")]
  style Coleta fill:#14241a,color:#fff
  style Agentic fill:#1a2436,color:#fff
  style MISPW fill:#5c3a00,color:#fff
```

### Fluxo de validação de evidências
```mermaid
flowchart LR
  A["IOC/achado"] --> B{"origem?"}
  B -->|fonte confiável| C["evento cti.events"]
  B -->|conteúdo de terceiro| D["envelope NFKC+nonce"]
  D --> E["LLM/ai_extract vê dado MARCADO"]
  C --> F["correlação SQL (motivo auditável)"]
  F --> G["score determinístico"]
  G --> H["LLM anota (aditivo, nunca gate)"]
  H --> I{"grounding: veio de output real?"}
  I -->|sim| J["cti.relevance"]
  I -->|não| K["descartado, não some do banco"]
```

## O que a arquitetura-alvo DELIBERADAMENTE não tem

Neo4j, LangGraph, inspect_ai/Docker, multiagente por qualidade, RAG híbrido (sem corpus),
checkpointer durável na coleta, engine formal de contradição. Cada ausência tem justificativa
na Fase 3 — a disciplina contra over-engineering é parte do design, não omissão.
