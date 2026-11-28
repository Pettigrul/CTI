---
status: accepted
---

# Formalismo proporcional à afirmação, exigido só ao concluir

Não há modo leve por modalidade. O `check` deriva o que é exigido a partir do que o caso afirma ao concluir:

- **afirmação positiva observada:** só o mínimo comum (caso com base de autorização, ledger, autocaptura, rótulo, lacuna e G-1 a G-3);
- **negativa:** cobertura verificada;
- **relação causal:** mecanismo;
- **veredito de hipótese:** hipótese pré-registrada e alternativa testada;
- **`malicioso-confirmado`:** confirmação atestada por outro;
- **atribuição:** ACH, duas fontes e contestação independente;
- **escopo de comprometimento:** pendências do escopo fechado declaradas.

Em caso aberto, isso aparece como lista do que falta. Ao concluir, é erro, que o especialista supera com override justificado. O campo `formalismo: leve` no `case.md` só silencia os avisos de caso aberto. Decidido em [Modo leve e modo completo: quando o formalismo é obrigatório](https://github.com/Pettigrul/CTI/issues/28).

## Opções consideradas

- **Modo por modalidade:** rejeitado; a modalidade não prevê o risco da afirmação.
- **Tudo obrigatório sempre:** rejeitado; a fricção faria o especialista contornar o harness.
- **Modo declarado que relaxa a conclusão:** rejeitado; viraria o atalho padrão.

## Emendas (Etapa B, 2026-11-27)

- A "lista do que falta" é o nível N3. As recusas na gravação (N2) continuam valendo, com override. Ver [`contratos.md` §6.2](../specs/th-harness-evolution/contratos.md).
- A contestação é obrigatória só para atribuição. `malicioso-confirmado` exige atestação, que pode ser uma revisão isolada ou uma `decisao{tipo: atestacao}`. Ver [`contratos.md` §6.4](../specs/th-harness-evolution/contratos.md).
- `formalismo: leve` também reduz os gatilhos do `proximo` a parada, escalada e negativa sem cobertura. Ver [`contratos.md` §6.7](../specs/th-harness-evolution/contratos.md).
