---
status: accepted
---

# Disponibilidade de capacidade calculada dos pré-requisitos e medida por teste de fumaça

A disponibilidade de uma capacidade, técnica ou skill é calculada por `cases.py disponivel` em duas camadas:
- **runtime e instalação**, medida pelo `doctor` e guardada fora do git com data;
- **caso**: fontes, dados ingeridos, conhecimento e autorização.

Os pré-requisitos vêm do dado que já existe: ficha de skill, técnica, motor e o `requer` do catálogo.

Os estados são `disponivel`, `fallback`, `degradada`, `indisponivel` e `nao-verificada`, sempre com motivo. As capacidades de runtime (hook, deny nativo, subagente restrito, revisão isolada, isolamento de env do MCP, web) começam `nao-verificada` e só mudam com teste de fumaça, porque a pesquisa de runtimes foi estática.

A regra de paridade do ADR 0005 passa a tornar `indisponivel` apenas o que continua bloqueado pelo ADR 0006. O resto fica `degradada` com aviso.

O agente fica sabendo por uma linha no `status`, pelo retrato gravado na `linha` e pelo `proximo`, que tira do menu o gatilho inviável. Nada bloqueia. Decidido em [Disponibilidade de capacidades por runtime e por caso](https://github.com/Pettigrul/CTI/issues/34).

## Opções consideradas

- **Matriz escrita à mão:** rejeitada; diverge da instalação, e a documentação dos runtimes já errou.
- **Bloquear linha sem capacidade:** rejeitada pelo ADR 0006.

## Consequências

- O `doctor --smoke <runtime>` passa a existir. O bug do caminho do guard no agy vira o teste `hook-pre-tool` dele.
- Disponível não é coberto: a sonda (ADR 0010) continua decidindo se o resultado sustenta negativa.

## Emendas (Etapa B, 2026-11-27)

- As capacidades de runtime são sete (inclui `executor-de-lote`). A forma é `<estado>(<classe>: <valor>)`. Ver [`contratos.md` §6.13](../specs/th-harness-evolution/contratos.md).
