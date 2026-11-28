---
status: accepted
---

# Reuso entre casos por índice estruturado, citação com procedência e promoção explícita

Entidades, afirmações, baselines, hunts negativos e consultas de casos anteriores se reaproveitam por três mecanismos:

- um **índice de metadados estruturados**, sem texto livre, gerado fora do git e consultado sob demanda por `cases.py relacionados`;
- **citação** `<caso>/<id>`, que preserva a base original só para o caso de origem;
- **promoção** explícita para `knowledge/curado/` com `decisao`.

Afirmação sobre o caso atual derivada de outro caso tem teto `provavel` (R-X1). Hipótese vinda de outro caso entra como concorrente. Todos os casos entram no índice: os abertos como `provisoria`, o TLP:RED só como existência de correspondência, e o ativo próprio separado por papel. Decidido em [Conhecimento entre casos](https://github.com/Pettigrul/CTI/issues/23).

## Opções consideradas

- **Só casos concluídos:** rejeitado; perde campanha em curso.
- **Memória vetorial:** rejeitada; não é determinística e carrega texto livre e injeção.
- **Propagação automática:** rejeitada; um erro de um caso viraria regra.

## Consequências

- O protótipo sobre os seis casos reais achou 21 entidades em mais de um caso e mostrou que, sem o papel `ativo-proprio`, o domínio do próprio banco vira falso cruzamento.
- O `cases.py status` passa a marcar o texto livre do caso como dado.

## Emendas (Etapa B, 2026-11-27)

- O campo é `papel_entidade`. `ativo-proprio` vem do inventário e da base de autorização; os demais, da `avaliacao` das afirmações. Ver [`contratos.md` §6.13](../specs/th-harness-evolution/contratos.md).
