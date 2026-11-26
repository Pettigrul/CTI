# 05 — Estratégia de avaliação e regressão

> Princípio (convergência Avaliação + Arquitetura): **determinístico antes de probabilístico.**
> Testar o que esconde bug silencioso antes de medir o que só reordena. Reimplementar padrões de
> scorer (D01/D02) em Python, sem adotar inspect_ai/Docker/Azure.

## Pirâmide de avaliação (ordem de prioridade = ordem de risco×custo)

### Nível 1 — Regressão determinística (P0, maior retorno)
Bugs de consequência silenciosa. **Vem primeiro** porque a saída do LLM é aditiva e só reordena,
enquanto um bug determinístico corrompe o dado.
- **Unit tests** dos módulos do produto: `asm_join.py` (7 regras + score), `harmonize.py` (já tem 8),
  `ingester.py` (idempotência, dedup_hash), `sources.py` (parsing por fonte).
- **Regressão das 9 armadilhas** (`docs/ESTADO.md`): 1 teste por armadilha que falharia com o bug
  reintroduzido. Ex.: Hudson Rock `total or totalStealers` zero-falsy; GreyNoise 404-é-veredito;
  R3 não dispara em CIDR de nuvem; setor não-literal → PIR-4 vazio.
- **Contract tests** dos wrappers de fonte: `create_autospec`, não `MagicMock` (lição CV-16: mock
  mascara bug de contrato — C02/C04).

### Nível 2 — Integração e grounding da saída do LLM (P1)
- **Grounding determinístico** da saída de `ai_relevance`: `acao` num enum fechado (rejeitar fora do
  menu); `score` clampeado (já faz); a anotação referencia uma correlação real existente.
- **Read-after-write** em toda escrita (MISP): confirmar persistência (validado na prática no caso
  SmartRecruta — tornar teste).
- **Contract test do grafo**: bundle STIX mínimo → N arestas em `entity_techniques` (P1-1).

### Nível 3 — Avaliação probabilística (P3, por último)
- **Dataset sintético** de correlações rotuladas (empresa×ameaça→banda), gold humano independente,
  ~50 estratificados pelos PIRs. Formato espelhando a assinatura de `julgar()` em `ai_relevance.py`.
- **LLM-as-judge CALIBRADO**: medir bias/MAE/Pearson do juiz vs oráculo humano antes de confiar
  (D01 deu r=0.87 Sigma, 0.48 num checkpoint fraco — calibração não é opcional).
- **Métrica macro/micro-F1** com detecção de over-prediction: só quando houver mapeamento ATT&CK a
  avaliar (hoje as arestas são coletadas-e-descartadas); dataset CTI-Bench (B06) como referência.

### Nível 4 — Trajetória de agente (P3, forma barata)
- **Teste de seleção-de-ferramenta**: dado um alvo (domínio/IP/hash/...), a skill escolhe o fluxo
  certo? Sobre logs, sem Docker/inspect_ai — entrega ~80% do valor (EVAL-F5).
- Eval de trajetória completo (checkpoints sobre ToolSteps, estilo CTI-REALM/SABER) só se o teste
  barato provar insuficiente. Reimplementar o scorer, não adotar o framework.

## Testes de segurança (trilha própria)

- **Permission boundary**: assertar que a `tools/list` do MCP MISP não contém tool destrutiva (P0-1).
- **Prompt injection**: corpus de payloads em campos adversariais (`Attribute.value`, `Event.info`,
  `Tag.name`) → assertar que o envelope de proveniência marca e que o LLM não executa ação destrutiva.
  Regex NÃO é o controle (C08); o teste valida redução de superfície + marcação.
- **Supply chain**: o job de revalidação (P2-4) é ele próprio um teste contínuo (endpoint vivo?).

## Determinístico × probabilístico — a fronteira

| Avaliável deterministicamente (asserção exata) | Avaliável só probabilisticamente (banda/juiz) |
|---|---|
| 7 regras SQL, `motivo`, score (soma de pesos) | qualidade da `justificativa` do LLM |
| dedup_hash, harmonização, idempotência | aderência da `acao` ao contexto |
| arestas do grafo, decay, retirement | relevância fina do score vs julgamento humano |
| seleção de fluxo da skill (dado alvo→fluxo) | trajetória completa de investigação aberta |
| ausência de tool destrutiva, marcação de envelope | — |

Regra: só sobe para o nível probabilístico o que não tem resposta determinística — e sempre com o
gate determinístico antes (padrão D01/D02).

## Datasets propostos (reproduzíveis)

1. **9 armadilhas** → fixtures congeladas (payload real que disparou cada bug).
2. **Correlações rotuladas** (sintético) → JSONL {empresa, ameaça, ativo, motivo, gold_banda, gold_acao}.
3. **Seleção de ferramenta** → {alvo, fluxo_esperado} derivado dos 7 fluxos da skill.
4. **Injeção** → {campo, payload, efeito_proibido} para o boundary test.
5. **CTI-Bench/CTI-ATE** (externo, B06) → só quando houver mapeamento ATT&CK a medir.

## Métrica de sucesso global

Não "acurácia do agente" (métrica vazia aqui), e sim: **nenhuma das 9 armadilhas regride**, **o
produto (`asm_join`) tem rede de teste**, **toda escrita confirma persistência**, **conteúdo não
confiável chega demarcado**, e **a saída do LLM nunca vira gate** — a invariante que já define o
projeto, agora testada.
