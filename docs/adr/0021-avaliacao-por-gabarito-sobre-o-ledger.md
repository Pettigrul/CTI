---
status: accepted
---

# Avaliação por cenários com gabarito, pontuada por código sobre o ledger, com orçamento igualado

O harness é avaliado por uma suíte própria de cenários sintéticos e de datasets de licença livre, cada um com gabarito de afirmações esperadas, afirmações proibidas, lacunas, cobertura e escopo. Um pontuador determinístico lê o `ledger.jsonl` produzido, nunca o texto do relatório, e nenhum LLM fica no caminho da medição. Um braço só é melhor que outro com orçamento igualado, no mesmo runtime, se não aumentar o erro grave (ataque fechado como benigno, negativa sem cobertura, causal sem mecanismo, entidade inventada, violação de engajamento), se melhorar uma métrica primária além do ruído e se o custo ficar controlado. `scripts/avaliar.py verificar` é determinístico e roda no `doctor`; `rodar` e `comparar` são caros e só rodam por comando. Métrica avisa e nunca trava. Caso real só entra como contagem agregada e local. Decidido em [Como medir que o harness faz huntings melhores](https://github.com/Pettigrul/CTI/issues/27).

## Opções consideradas

- **Benchmark público como métrica:** rejeitada; está contaminado e não pontua lacuna nem inconclusivo.
- **LLM-as-judge ou escore único ponderado:** rejeitadas; o juiz falha em correção factual, e a média esconde erro grave.
- **Casos reais como casos-ouro no repositório:** rejeitada pela diretiva; fica como suíte local fora do git.

## Consequências

- Gabarito fora do workspace do agente; walker de rótulo no mock; tokens proibidos; mutação determinística; braço `no_tools` em dado público.
- Resultados brutos fora do git; versionados só números e manifesto.
- Os limiares delegados (ativação, cobertura, orçamento, pesos, tetos do motor, léxicos) são calibrados pela suíte e mudam por commit que cita o `run_id`.

## Emendas (Etapa B, 2026-11-27)

- O erro grave inclui ataque fechado como `nao-observado-no-escopo`, e não só como `benigno` (como no glossário). Ver [`contratos.md` §6.13](../specs/th-harness-evolution/contratos.md).
