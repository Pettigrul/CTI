---
status: accepted (força padrão revista pelo ADR 0006)
---

# Regras de segurança na camada que falha fechado, não no hook

O `guard.py` era o gate comum dos quatro runtimes, mas o hook falha aberto no Codex e no agy, não vê resultado nem estado do caso, e não cobria Bash nem a web. Cada regra passa a morar na camada mais próxima do efeito que falha fechado em todos os runtimes: credencial do fornecedor, tool própria por construção, config nativa gerada de `policy.json` e `cases.py check`. O hook fica com a aprovação humana e a defesa em profundidade. As sessões se dividem nos perfis `externo` e `interno`, e um runtime sem a camada primária de uma regra declara a capacidade indisponível. Decidido em [Em que camada mora cada regra](https://github.com/Pettigrul/CTI/issues/29).

## Opções consideradas

- **Tudo no hook:** rejeitada como camada primária. Falha aberto em dois runtimes, e o shell por regex é contornável.
- **Gateway MCP de mercado:** adiada. Renomeia as tools, não faz `ask` e não conhece o caso.
- **Contêiner único com proxy:** exigido só para o pi no perfil `interno`, pelo custo operacional.

## Consequências

- `urlscan` privado, teto, orçamento, allowlist de query, hash e caso obrigatório são impostos dentro das tools.
- O agy ganha `disabledTools`, o Codex ganha `approval_mode = "prompt"`, o Claude ganha `onFailure: "block"` e sandbox, e o pi intercepta `bash`.
- Nenhum `deny` depende só do hook. Toda regra vale também para capacidades `experimental`.
- O pivô de interno para externo passa pelo estado do caso, e não pelo contexto.

## Emendas (Etapa B, 2026-11-27)

- `indisponivel(runtime)` vale só para `deny` e restrições permanentes; o resto é `degradada` (ADR 0022). As consequências sobre contêiner do pi, `urlscan` só `private` e `onFailure: "block"` foram revistas pelo ADR 0006. Ver [`contratos.md` §6.5](../specs/th-harness-evolution/contratos.md).
