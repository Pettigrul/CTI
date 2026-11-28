---
status: accepted
---

# Estado do caso em `ledger.jsonl` append-only, com vistas geradas e observação gravada só por código

O estado estruturado de um caso (linhas, hipóteses, passos, resultados, evidências, afirmações, lacunas, transições, decisões, correções e artefatos) mora em `cases/<id>/ledger.jsonl`. Cada registro ocupa uma linha, nunca é editado e leva um ID curto alocado sob lock e o hash do registro anterior. `evidence-log.md`, `linhas.md`, `iocs.csv` e o grafo de intrusão passam a ser vistas geradas. `case.md` e `relatorio.md` continuam em prosa humana.

`resultado` e `evidencia` só são gravados por ferramenta (biblioteca de fonte, `dorkctl`, `detctl`, hook de autocaptura ou `cases.py evidencia --arquivo`), de modo que o LLM nunca digita hash nem contagem. Dado malformado é recusado. Já as regras epistêmicas (teto de confiança, causalidade sem mecanismo) aceitam `override` justificado, que fica registrado e exposto (ADR 0006). Decidido em [Representação do estado da investigação](https://github.com/Pettigrul/CTI/issues/13).

## Opções consideradas

- **Markdown com colunas:** rejeitada, porque não é verificável e não suporta derivação com vários pais.
- **SQLite ou DuckDB como estado:** rejeitada, porque o diff é ilegível e cria dependência. DuckDB fica como store de trabalho fora do git.
- **Plataforma externa (TheHive, IRIS, Timesketch):** rejeitada, porque exige servidor e perde a portabilidade entre os quatro runtimes.

## Consequências

- O `dorkctl` deixa de contar linhas para numerar `E-`, e todos os escritores usam a mesma biblioteca.
- Brutos de telemetria interna e `work/` ficam fora do git por padrão até a decisão do banco sobre dado de SIEM no repositório (Q-05). O hash fica no ledger.
- Caso sem ledger é legado. `cases.py importar-legado` converte o `evidence-log.md`.
- O campo `tipo` do caso continua como rótulo administrativo, sem taxonomia.

## Emendas (Etapa B, 2026-11-27)

- O override é `decisao{tipo: override, regras[]}`, e o registro gravado aponta para ela. Os campos obrigatórios de cada tipo estão em `contratos.md` §2. Ver [`contratos.md` §6.3](../specs/th-harness-evolution/contratos.md).
