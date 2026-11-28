---
status: accepted
---

# Catálogo de técnicas como dado, com executor declarado e contrato de saída único

As técnicas analíticas do harness (stacking, baseline, beacon, sequência, junção por mecanismo, rastreamento com orçamento, ACH) não tinham lugar único, e cada implementação devolvia uma forma diferente. Agora há um catálogo versionado, `knowledge/curado/tecnicas.yaml`, com uma entrada por técnica: ID `<familia>.<slug>`, família, entrada, bloco devolvido, denominador, aprendizado, base máxima, executores, dependências e capacidades servidas. Toda execução, seja local, nativa ou de julgamento, grava por ferramenta o mesmo par no ledger (ADR 0008): um `resultado` nos eixos do ADR 0002 e um `artefato` com top-N, subescores, denominador e parâmetros. Decidido em [Catálogo de técnicas analíticas e de correlação](https://github.com/Pettigrul/CTI/issues/15).

## Opções consideradas

- **Prosa nas skills:** rejeitada, porque não gera índice e o `check` não a lê.
- **Entrada por plataforma:** rejeitada, porque nivela por baixo e esconde algoritmo opaco.
- **Receitas de domínio como técnicas:** rejeitada, porque mistura método com conhecimento.

## Consequências

- Sinal opaco é lead. O LLM só executa as técnicas de julgamento, e o código verifica o artefato.
- Ordem, correlação e causalidade são bases distintas, e o rastreamento só se propaga por mecanismo.
- Dependência e ordem avisam e marcam o resultado, sem bloquear (ADR 0006). As ferramentas declaram as técnicas que implementam, e o índice é gerado.

## Emendas (Etapa B, 2026-11-27)

- A marca `pre_requisito_ausente(<id>)` vai em `resultado.avisos[]`, e a disponibilidade lê `depende_de`. Ver [`contratos.md` §6.13](../specs/th-harness-evolution/contratos.md).
