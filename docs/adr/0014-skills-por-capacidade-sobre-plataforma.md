---
status: accepted
---

# Skills de capacidade e composição sobre skills de plataforma, com ficha declarativa e profundidade em dado

Skill não invocada não ajuda, a skill focada vence a exaustiva e o ganho cai com quatro ou mais skills por tarefa. Por isso as skills se organizam em duas dimensões que se compõem. De um lado, método (`ciclo-investigativo`), capacidade e composição, que declaram as capacidades que servem. Do outro, plataforma (Google, arquivo, SecOps, Datadog), que ensina o procedimento de um dialeto sem servir capacidade. Uma candidata só vira skill quando tem gatilho próprio, muda o procedimento e cabe nos limites. Fonte, domínio tecnológico e ameaça sem procedimento próprio viram cartão, receita ou reference. Cada skill tem uma ficha `skill.yaml`, e o índice é gerado no `AGENTS.md` e no `kbctl capacidade`. Decidido em [Mapa de skills especializadas e sua profundidade](https://github.com/Pettigrul/CTI/issues/20).

## Opções consideradas

- **Uma skill por capacidade:** rejeitada pelo orçamento de listagem e pela queda de ganho com quatro ou mais skills.
- **Uma skill de SIEM com references por plataforma:** rejeitada, porque a detecção e a reconstrução também precisam do dialeto.
- **Uma skill por fonte ou domínio:** rejeitada, porque duplica o cartão entre plataformas.
- **Vendorizar `google/skills`:** rejeitada pelas afirmações datadas, pelo bloco de atribuição e pelo validador sem teste; o conteúdo entra por adaptação citada.

## Consequências

- As 5 skills atuais ficam com o nome e ganham ficha, armadilhas no topo e gravação pelo ledger. Nenhuma capacidade sai.
- O SKILL.md ensina gatilho, armadilhas, chamadas iniciais, árvore, procedimento, interpretação com exemplo executável e suficiência. Campos, limiares e regras ficam no dado e no código.
- O `doctor` verifica limites, IDs e comandos citados e os exemplos. A eval de ativação roda por runtime.
- A entrega é por levas, e uma skill só entra quando os comandos que ela cita existem.
