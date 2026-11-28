---
status: accepted
---

# Motor local de logs em DuckDB embutido, com store descartável por caso e executor stdlib de referência

O harness processa logs fornecidos e a segunda fase das consultas ao SIEM fora do contexto do LLM. Para isso usa um **motor local**: DuckDB 2.0.1 embutido (MIT), servido pela biblioteca Python `motor` e pela CLI `motorctl`, que roda igual nos quatro runtimes, sem rede e com sandbox de arquivo. Cada caso tem um **store de trabalho** em `cases/<id>/work/motor.duckdb`, fora do git e reconstruível a partir de `raw/telemetria/` e do ledger. A ingestão preserva o registro nativo, aplica a camada fina de entidades por mapa de dados e conta rejeitados, duplicatas e fuso assumido, sem descartar nada em silêncio. O que volta ao contexto é contador, top-N e ID, dentro de tetos impostos pela biblioteca e com os valores de log escapados num envelope de dado não confiável. Um executor stdlib pequeno cobre a fundação e a primeira fatia, é declarado em cada artefato e serve de oráculo de paridade. Decidido em [Motor de processamento e análise de logs](https://github.com/Pettigrul/CTI/issues/16).

## Opções consideradas

- **Polars:** rejeitado; DataFrame é menos auditável que SQL, não tem sandbox de arquivo, e o dialeto `duckdb-sql` já estava fixado.
- **SQLite da stdlib:** rejeitado; sem `ASOF`, `approx_*` e leitores nativos, e como fallback seria um segundo dialeto sem valor de oráculo.
- **DuckDB obrigatório, sem fallback:** rejeitado; deixaria o harness sem análise antes do setup e sem teste diferencial.
- **Tenzir, Chainsaw, Hayabusa, Plaso como motor:** rejeitados por peso ou licença copyleft; viram ferramenta externa ou fonte de mapeamentos.

## Consequências

- Sem a dependência, o formato ou a técnica fica `indisponivel(<dep>)`, e o `doctor` mostra; DuckDB fora do lock, sandbox que não recusa ou paridade divergente fazem o `doctor` falhar.
- `parcial(truncado)` só quando o cálculo viu entrada cortada; mostrar o top-N de um cálculo completo é recorte de exibição.
- A forma nativa `duckdb-sql` aceita só um `SELECT`, e materializar é a operação registrada `op.subconjunto`.
- Não há MCP na primeira entrega. Se vier, é casca fina sobre a biblioteca.

## Emendas (Etapa B, 2026-11-27)

- `L-D` tem dois executores, `duckdb` e `stdlib`; `L-F` é classe de técnica. A forma é `indisponivel(dependencia: <dep>)`. Ver [`contratos.md` §6.10](../specs/th-harness-evolution/contratos.md).
