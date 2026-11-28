---
status: accepted
---

# Ciclo investigativo por plano de escopo e gatilhos calculados sobre o ledger

A investigação adaptativa não segue roteiro fixo de passos. Cada linha tem um plano de escopo e orçamento, e a cada volta o código (`cases.py proximo`) lê o ledger e lista os gatilhos verdadeiros de um menu fechado de movimentos: aprofundar, sondar ou alargar, pivotar, redirecionar, testar alternativa, reformular, nova hipótese, abrir linha, contestar, encerrar, parar como inconclusivo e escalar. Cada gatilho cita o registro que o disparou. O LLM, ou o especialista, escolhe e justifica.

Hipóteses são pré-registradas, com `prediz`, `refuta_se`, papel e ao menos uma alternativa benigna ou nula. Pivô exige `motivado_por`. A ACH ordena por menos inconsistências, calculadas pelo código. A contestação roda em contexto isolado. O orçamento é por classe de ação, e estourá-lo leva a `inconclusiva(orcamento)`, nunca ao último palpite. Decidido em [Ciclo investigativo adaptativo: hipóteses, pivôs, refinamento e parada](https://github.com/Pettigrul/CTI/issues/18).

## Opções consideradas

- **Plano de passos fixo:** rejeitado, porque fluxo fixo perde para o aberto em investigação.
- **Autocrítica no mesmo contexto para fechar:** rejeitada, porque a medida em segurança é negativa.
- **Código escolhendo o próximo passo:** rejeitado na v0. O código sugere; quem escolhe é o LLM ou o especialista.

## Consequências

- O laço vive em código e dado (`cases.py proximo`, menu, classes de pivô, orçamentos no vocabulário). O método curto fica numa skill comum.
- Gatilho é sugestão. Só dado malformado e as regras de veredito recusam, e estas aceitam override justificado (ADR 0006).
