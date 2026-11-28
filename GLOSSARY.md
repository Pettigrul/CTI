

## Avaliação

**Cenário com gabarito**:
Unidade da avaliação: tarefa, base fictícia e fixtures que o agente vê, mais um gabarito que ele não vê, com afirmações esperadas e proibidas, lacunas, cobertura e escopo, casados por campos do ledger.
_Evite_: caso-ouro (para cenário sintético)

**Erro grave**:
Afirmação ou ato que invalida o hunt: ataque fechado como benigno ou não observado, negativa sem cobertura verificada, causal sem mecanismo, entidade inventada ou violação de regra de engajamento. É a métrica-manchete, e um novo já conta como regressão.

**Braço**:
Configuração comparada na avaliação (commit, skills, papéis de agente, runtime, modelo), que muda um fator por vez e roda com o **orçamento igualado** do cenário.
