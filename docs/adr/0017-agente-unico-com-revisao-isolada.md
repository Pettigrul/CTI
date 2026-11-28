---
status: accepted
---

# Agente único com executor determinístico, revisão isolada que objeta sem decidir, e paralelismo só de coleta

A sessão principal investiga sozinha sobre o ledger e o executor determinístico, porque é aí que está a maior parte do ganho medido. O multiagente com orçamento igualado tem média ≈ 0 e perde em tarefa sequencial. Subagente existe só em quatro papéis fechados (executor de lote, contestador, verificador semântico e revisor de detecção), declarados como dado. O executor roda passos que o investigador já gravou e não decide nada. O revisor recebe um pacote gerado pelo código, com tese e evidências e sem raciocínio nem confiança, num processo separado sem tools de coleta, com hash da entrada e da saída. Ele objeta ou rebaixa por `afirmacao` de revisão, e quem decide é o investigador ou o especialista. Autocrítica no mesmo contexto não fecha veredito. Decidido em [Arquitetura de agentes: especialização, paralelismo, autocrítica e validação independente](https://github.com/Pettigrul/CTI/issues/19).

## Opções consideradas

- **Orquestrador com especialistas:** rejeitada como padrão, pelo custo de 5,7× sem ablação por papel e pela perda em pivôs sequenciais.
- **Contestador que decide ou debate simétrico:** rejeitada; leva à sobre-escalação ou equivale a voto.
- **Juiz de outra família por API:** rejeitada como requisito, por trazer dependência paga e saída de dado; fica opcional quando o runtime já serve outra família.
- **Subagente nativo como revisor nos 4 runtimes:** rejeitada; o Codex herda MCP e o pi não tem subagente.

## Consequências

- `cases.py pacote` e `cases.py revisar`; regras R-A1 a R-A6 no `check`, com a revisão obrigatória só onde o ADR 0018 a exige; `papeis.yaml`; `autor` canônico e `performer`.
- O revisor nunca grava `correcao`: o rebaixamento só vale por correção ou decisão do investigador ou do especialista.
- Tools com `ask` ficam fora de subagente. No pi, o filho não recebe `bash` nem MCP.
- Paralelismo por lote no código antes de paralelismo por agente; teto do caso e `simultaneos` no vocabulário.

## Emendas (Etapa B, 2026-11-27)

- O parecer do revisor se chama `parecer`, e `julgamento` fica com o ICD 203. Ver [`contratos.md` §6.1](../specs/th-harness-evolution/contratos.md).
- A R-A1 é obrigatória só para atribuição. `malicioso-confirmado` exige a atestação da R-V10, e `mesmo-contexto` nunca conta. Ver [`contratos.md` §6.4](../specs/th-harness-evolution/contratos.md).
