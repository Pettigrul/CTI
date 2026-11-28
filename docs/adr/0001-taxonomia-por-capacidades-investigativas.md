---
status: accepted
---

# Taxonomia por capacidades investigativas, não por tipo de hunt

As "modalidades" de threat hunting que a literatura lista misturam eixos diferentes: gatilho, forma de raciocínio, escopo, técnica, modo temporal e nível de indicador (pesquisa T1 §3.1). Um caso real combina vários desses eixos. A unidade da taxonomia passa a ser a **capacidade investigativa**, um tipo de pergunta com desfecho e critério de suficiência próprios. A classificação mora em cada **linha de investigação** do caso, e não no caso. Fraude, ransomware e insider são **composições** de capacidades sustentadas por conhecimento especializado, e não classes. Decidido em [Modalidades de hunting e sua taxonomia](https://github.com/Pettigrul/CTI/issues/2).

## Opções consideradas

- **Novos valores de `tipo`** (`hunt-ttp`, `hunt-baseline`…): rejeitada porque força um valor único para eixos que não se excluem e pede um valor novo a cada combinação.
- **Facetas no frontmatter do caso** (rec. preliminar da Q-10): rejeitada como unidade porque só descreve a investigação depois de feita, e porque num caso misto a união das facetas perde o sentido. As facetas continuam valendo como descritores de cada linha.
- **Tags livres**: rejeitada porque não serve para medir, rotear ou verificar.

## Consequências

- `tipo` não ganha valores novos e deixa de carregar a taxonomia de hunting.
- O catálogo não conhece quem o serve. As skills declaram as capacidades que servem, as ferramentas declaram as técnicas e operações que implementam, e o índice é gerado. Acrescentar uma capacidade não exige mudança transversal em agentes, `check` ou relatório.
- A existência no catálogo não implica disponibilidade. Status de ciclo de vida (experimental, estável, aposentada) afeta métricas de maturidade, nunca as validações de segurança, autorização e evidência.
- "Hunting" em métricas é calculado pela capacidade, pela finalidade (proativa ou reativa) e pela fronteira de observação, e não pela plataforma onde a consulta rodou.

## Emendas (Etapa B, 2026-11-27)

- Os IDs `C1`–`C15` são estáveis, e o catálogo mora em `knowledge/curado/capacidades.yaml` (spec §2). O requisito do C4 sai `nao-verificada`, e não `desconhecida`. Ver [`contratos.md` §6.15](../specs/th-harness-evolution/contratos.md).
