

## Relatórios

**Matriz de varredura**:
O núcleo de resultado de **Varrer indicadores** (C5): indicador × fonte × janela → hit, sem hit, sem visibilidade ou não executado. Impede que "não executado" vire "limpo".

**Ficha de hunt**:
O registro reaproveitável de uma **linha de investigação** testada: hipótese, consultas efetivas, cobertura no teste, veredito e quando revisitar. Exportada pelo relatório para outros casos. É o resultado de uma execução, não uma **receita analítica**.
_Evite_: playbook, receita (para a ficha)

**Nota de handover**:
Representação gerada para um destino (SOC, IR, detecção, dono da telemetria, dono do ativo, MISP), com nível (report, dashboard, código, regra), dono, prazo e a **afirmação** que a motiva.
_Evite_: ação recomendada (para a nota)

## Motor

**Motor local**:
o executor de **operações sobre dados** e **técnicas analíticas** sobre logs do caso (DuckDB embutido, ou o executor stdlib de referência), sem rede, chamado por biblioteca ou por `motorctl`.
_Evite_: SIEM local, banco do caso.

**Store de trabalho**:
o banco `cases/<id>/work/motor.duckdb`, fora do git e descartável, que o **motor local** reconstrói a partir de `raw/telemetria/` e do **ledger do caso**. Nunca é fonte de verdade.

**Ponteiro de evento** (`ev_ref`):
o identificador estável `<sha12>:<pos>` de um registro do **store de trabalho**, que aponta para o arquivo bruto e a posição dentro dele. É por ele que afirmação e relatório citam o evento bruto.

**Recorte de exibição**:
a parte de um resultado completo que não volta ao contexto por causa dos tetos, declarada como `omitidos`. Diferente de `parcial(truncado)`, não limita o que o cálculo sustenta.
