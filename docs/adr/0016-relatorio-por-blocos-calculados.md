---
status: accepted
---

# Relatório como esqueleto único com blocos calculados do ledger

O relatório de um caso é um esqueleto comum, e o código escolhe os blocos pelo ledger: o núcleo de cada capacidade das linhas, o que cada afirmação exige (negativa, causal, atribuição, escopo) e as vistas cujo dado existe. O `tipo` do caso não escolhe nada. Os blocos gerados ficam entre marcadores com hash. O LLM escreve só resumo, achados por linha, conclusão, ações e narrativa, e o `check` verifica tudo, com R-G7 aplicado frase a frase na narrativa. Todo elemento gerado cita A-id ou E-id em todos os formatos. As representações técnica, de gestão (só projeção), de handover e MISP herdam o TLP. Decidido em [Relatórios e artefatos investigativos por modalidade](https://github.com/Pettigrul/CTI/issues/24).

## Opções consideradas

- **Template por `tipo` ou por modalidade:** rejeitada; caso misto não cabe, e a diferença mora no bloco de resultado (X-18).
- **Relatório inteiramente gerado** (ADR 0015) e **HTML/PDF ou Graphviz como padrão:** rejeitadas; Markdown e Mermaid rodam nos quatro runtimes sem dependência.

## Consequências

- `cases.py relatorio` compõe; `cases.py render` regenera; o hand-edit em bloco gerado pede confirmação antes de ser sobrescrito.
- Bloco obrigatório sem dado sai como `Não avaliado: <motivo>`; nunca vazio nem "N/A".
- Hunt negativo tem bloco gerado com frase negativa, controle, receita, `not_covered` e ficha de hunt reaproveitável.
- Exportações (Navigator, Attack Flow 2.0, STIX 2.1, MISP) têm perda documentada e nunca são publicadas sozinhas.

## Emendas (Etapa B, 2026-11-27)

- O esqueleto comum ganha `escrever:conclusao`. As unidades verificáveis do grounding são as dos blocos `escrever:`. Ver [`contratos.md` §6.9](../specs/th-harness-evolution/contratos.md).
