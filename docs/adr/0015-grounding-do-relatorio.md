---
status: accepted
---

# Grounding do relatório por unidade verificável, regras determinísticas e amostra semântica

É verificável toda unidade do relatório (item de lista, linha de tabela ou parágrafo) que carrega rótulo de confiança ou está numa seção de afirmação. O `cases.py check` confere cada uma contra o ledger, com regras determinísticas:

- G-1, referência;
- G-2, existência e vigência do ID e hash;
- G-3, rótulo dentro da confiança, com `Confirmado` exigindo observação e `kb:` sem sustentar sozinho;
- G-4, verbo causal só sobre relação comprovada;
- G-5, negativa só com cobertura verificada;
- G-6, atribuição com ACH e duas fontes;
- G-7, contagens;
- G-8, override marcado;
- G-9, faixa ICD 203.

Em caso aberto, as violações são aviso. Ao concluir, são erro, e o especialista pode fechar com override justificado, que grava `decisao` e lista as unidades num apêndice gerado. O suporte semântico é amostral, por verificador em contexto isolado, e serve de métrica, nunca de gate. Decidido em [Grounding: o que é uma afirmação e como o check a verifica](https://github.com/Pettigrul/CTI/issues/25).

## Opções consideradas

- **Unidade = frase:** rejeitada; o protótipo mostrou falso positivo ao separar afirmação e referência.
- **Relatório inteiramente gerado:** rejeitado; o que o código conhece é gerado entre marcadores, e o resto é verificado.
- **Juiz LLM como gate:** rejeitado por custo e falibilidade.

## Consequências

- O template passa a pedir um achado por item e a coluna `Evidência` na tabela de IOCs.
- Caso legado só tem G-1 e G-2 contra o `evidence-log.md`.
