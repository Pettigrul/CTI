# 04 — Roadmap técnico

> Priorização por **impacto × esforço × risco × confiança na evidência**. Sem estimativas de prazo
> com falsa precisão. Esforço em T-shirt (S/M/L). Cada item rastreia os findings da Fase 3.

## Matriz de priorização (P0/P1 principais)

| Item | Impacto | Esforço | Risco | Confiança evid. |
|---|---|---|---|---|
| P0-1 MISP MCP read-only | Alto (segurança) | S | Baixo | Alta (SEC-01 [FATO]) |
| P0-2 Regressão das 9 armadilhas + produto | Alto | M | Baixo | Alta (EVAL-F1 [FATO]) |
| P0-3 Rodar pipeline ponta-a-ponta | Alto (desbloqueia tudo) | M | Médio | Alta (ESTADO.md) |
| P1-1 Ligar arestas do grafo (PIR-6) | Alto | M | Baixo | Alta (ARCH-F1/CTI-H2 [FATO]) |
| P1-2 Novos PIRs fraude ao cliente | Alto (produto) | M | Médio | Alta (CTI-C1) |
| P1-3 Decay (estrutura) | Médio | S | Baixo | Alta (CTI-H1) |
| P1-4 MCP read-only sobre cti.* | Alto (integração) | M | Baixo | Alta (ARCH-F2) |
| P2-x envelope, gate escrita, edge_kind, revalidação | Médio | M-L | Médio | Média-Alta |
| P3-x eval dataset, trajetória barata, contradição | Médio | L | Médio | Média |

---

## P0 — Correções e fundamentos (segurança + confiabilidade)

### P0-1 — Substituir o MCP MISP por read-only
- **Problema:** `vendor/misp-mcp/server/server.py` expõe `delete_event`/`delete_user`/`publish_event`
  ao LLM sem gate (SEC-01, Critical; caminho de injeção SEC-02).
- **Solução:** apontar `.mcp.json` para o oficial C02 (read-only por construção) OU remover as 8 tools
  de escrita/destrutivas/usuário do vendorizado. Escrita vai para um caminho separado (P2-2).
- **Componentes:** `.mcp.json`, `vendor/misp-mcp`. **Dependências:** nenhuma.
- **Aceite:** nenhuma tool destrutiva na `tools/list`; investigação continua funcionando read-only.
- **Teste:** listar tools e assertar ausência de `delete_*`/`*_user`. **Rollback:** reverter `.mcp.json`.

### P0-2 — Harness de regressão das 9 armadilhas + módulos do produto
- **Problema:** 0/9 armadilhas de `docs/ESTADO.md` testadas; `asm_join.py`/`sources.py`/`ingester.py`
  sem teste (EVAL-F1, Critical). Bugs determinísticos de consequência silenciosa.
- **Solução:** pytest + fixtures reproduzindo cada armadilha (Hudson Rock zero-falsy, GreyNoise 404,
  ransomware.live 404-rate-limit, crt.sh <4 chars, abuse.ch 401, CIDR de nuvem na R3, setor
  não-literal) e cobrindo `asm_join` e `harmonize` de ponta.
- **Aceite:** cada armadilha tem um teste que falharia na presença do bug. **Métrica:** cobertura do
  produto `asm_join` > 0 e subindo. **Rollback:** n/a (só adiciona testes).

### P0-3 — Operar a pipeline ponta-a-ponta (Postgres local)
- **Problema:** nunca rodou além da coleta; ingestão/correlação/IA não exercitadas (`docs/ESTADO.md`).
- **Solução:** Postgres local (já documentado em ESTADO.md), rodar ciclo completo, validar as views.
- **Aceite:** `v_saude_fontes` e `cti.correlations` populadas numa rodada real; resumo sem erro fatal.
- **Dependências:** nenhuma (não exige AWS). **Rollback:** descartar o container.

---

## P1 — Alto impacto

### P1-1 — Ligar as arestas do grafo (destrava PIR-6)
- **Problema:** `_stix_rel` coletado (`sources.py:659-661`) e descartado; `entity_techniques` nunca
  escrita; PIR-6 retorna silêncio (ARCH-F1/CTI-H2).
- **Solução:** resolver a aresta `uses` (intrusion-set→attack-pattern) na COLETA (todos os STIX ids
  em escopo) e emitir `_entity_technique` já resolvido; persistir `stix_id` em `entities`; ramo novo
  no `ingester`. **Sem Neo4j, sem mudar o modelo relacional.**
- **Aceite:** `v_pir_ttp_emergente` retorna linhas após uma sync ATT&CK; travessia ator→técnica em
  1 JOIN. **Teste:** fixture com bundle STIX mínimo → N arestas em `entity_techniques`. **Referência:** CAP-22.

### P1-2 — Novos PIRs para fraude ao cliente (o gap de produto mais importante)
- **Problema:** os 6 PIRs são perímetro; SmartRecruta não encaixa em nenhum (CTI-C1, Critical).
- **Solução:** 3 PIRs novos, cada um com view + alerta (padrão atual): (a) golpe de marca
  não-typosquat (painéis/apps com a marca fora do padrão de domínio parecido), (b) spyware mobile
  vs OTP-SMS, (c) abuso automatizado de canal/API (enumeração — o caso do `:8890`).
- **Aceite:** o caso SmartRecruta encaixa num PIR nomeado e dispara alerta. **Referência:** o próprio
  `incidents/2026-10-13-smartrecruta/`. **Risco:** definir sinais sem gerar ruído — calibrar com p99.

### P1-3 — Implementar o decay (estrutura; manter os valores do baseline)
- **Problema:** `decay_days` é config sem código (CTI-H1).
- **Solução:** `enrich/decay.py` — meia-vida por tipo (ip14/url30/domain90/hash3650, que a revisão
  confirmou corretos), aplicado na LEITURA; `should_retire` se `hit_count==0`; estado `UNDER_REVIEW`.
- **Aceite:** score de observável decai conforme o tipo; IOC sem hit há N meia-vidas é aposentado.
  **Teste:** determinístico (tempo mockado). **Referência:** CAP-23.

### P1-4 — MCP read-only sobre `cti.*` (o seam de integração)
- **Problema:** pipeline e skill isolados; o agente não lê o que a pipeline já sabe (ARCH-F2).
- **Solução:** MCP que expõe as views `v_pir_*`, `correlations`, `entities`, `observables` — só
  leitura. A investigação passa a aterrar no banco (ex.: "esse IOC já está em cti.events?").
- **Aceite:** a skill consulta o banco antes de gastar cota de API externa. **Referência:** CAP-11.

---

## P2 — Capacidades avançadas

- **P2-1 Envelope de proveniência** (`normalize/untrusted.py`): marca campos adversariais com
  NFKC+nonce; consumido pela skill e pelo futuro `ai_extract`. Nasce ANTES do `ai_extract` existir
  (SEC-04/CAP-38). Aceite: conteúdo de terceiro chega ao LLM demarcado como dado.
- **P2-2 Caminho de escrita MISP com gate estrutural** (CAP-14/SEC-03): `request_id` idempotente
  aprovado pelo host, estado durável, read-after-write. Aceite: criar evento exige aprovação fora do
  alcance do modelo. (O caso SmartRecruta fez isso manualmente — tornar estrutural.)
- **P2-3 edge_kind observed/inferred + views lerem `confidence`** (CAP-21/CTI-H3): relação inferida
  deixa de ser idêntica a observada; default `include_inferred=false`.
- **P2-4 Job de revalidação de dependências** (CAP-17/SEC-05): semanal, advisory, detecta endpoint
  morto/deprecado/caro. Aceite: o caso Hybrid Analysis 410 teria sido detectado automaticamente.
- **P2-5 Grounding da saída do LLM + `acao` como enum** (CAP-33/CAP-03): fechar o campo livre;
  validar que a anotação se refere a dado real.

## P3 — Pesquisa e experimentação

- **P3-1 Dataset sintético de correlações rotuladas** (empresa×ameaça→banda de relevância), gold por
  rotulagem humana independente (não derivado do prompt). Mínimo ~50 estratificados pelos PIRs.
- **P3-2 Eval barato de seleção-de-ferramenta** da skill (sem Docker/inspect_ai) — 80% do valor
  (EVAL-F5). Eval de trajetória completo só se P3-2 provar insuficiente.
- **P3-3 LLM-judge calibrado** contra o dataset de P3-1 (medir bias/MAE/Pearson como o D01 fez).
- **P3-4 Registro de contradição entre fornecedores** (forma barata: geo como ruído por construção +
  anotar divergência de ASN na pipeline), NÃO o engine formal do B03 (teatro no estado atual).

## Sequência recomendada

P0-1 e P0-2 em paralelo (independentes, baixo risco) → P0-3 (desbloqueia validação) → P1-1 e P1-3
(tocam o mesmo caminho de dados) → P1-2 (produto) → P1-4 (integração) → P2 conforme necessidade →
P3 como experimentos com hipótese explícita.
