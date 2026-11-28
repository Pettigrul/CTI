---
status: accepted
---

# Cobertura verificada por sonda com controle, medida por subescopo e janela efetiva

Um "não encontrado" só vale como negativa quando a telemetria teria mostrado o comportamento. O harness mede isso com uma **sonda de cobertura**: consultas agregadas que medem disponibilidade, população sobre um denominador real (inventário ou declarado), continuidade, presença de campos, latência, retenção e parsing, mais um **controle** (positivo, positivo de classe, relaxado ou declarado). O resultado parte o escopo em subescopo `verificada`, `nao_observavel` e `lacuna`. A janela efetiva é cortada pela latência e pela retenção.

Disponibilidade, observabilidade, cobertura de detecção e cobertura investigativa são dimensões separadas, e só a última sustenta negativa. A afirmação negativa sem cobertura verificada é recusada na gravação, salvo override justificado (ADR 0006). Decidido em [Consciência de telemetria: cobertura, qualidade e suficiência](https://github.com/Pettigrul/CTI/issues/17).

## Opções consideradas

- **Escores DeTT&CT declarados:** rejeitados como base, porque são declarados e não dizem nada sobre a janela do caso.
- **Registro global único de telemetria:** rejeitado, porque duplica o cartão público e mistura o dado privado do banco.
- **Cobertura única por passo:** rejeitada, porque esconde o subescopo verificado.

## Consequências

- `verificada` exige denominador que não seja proxy, limiares atendidos e ao menos um controle. Sem inventário, o resultado fica `nao-verificada` ou com denominador declarado.
- Medição vale para o caso e a janela medidos; noutro caso é pista.
- Campo parcialmente nulo é lacuna (`populacao-parcial`); `sem-campo` é só quando a fonte não registra o campo.

## Emendas (Etapa B, 2026-11-27)

- A contenção da negativa é recusa na gravação com override (N2). Ver [`contratos.md` §6.2](../specs/th-harness-evolution/contratos.md).
- `nao_observavel` passa a ser `nao-observavel`. Ver [`contratos.md` §6.8](../specs/th-harness-evolution/contratos.md).
