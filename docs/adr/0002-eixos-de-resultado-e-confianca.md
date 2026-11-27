---
status: accepted
---

# Execução, cobertura, observação, base epistêmica e confiança como eixos separados

O harness tinha três escalas de confiança divergentes (L9), e a base vendorizada trata resultado vazio como achado, contra a regra do `AGENTS.md` de que vazio é inconclusivo (T2 §3.3.4). Agora há um vocabulário único, com cinco eixos separados: execução do passo, cobertura, observação, base epistêmica da afirmação e confiança. O veredito de linha e de caso é **derivado** desses eixos por regras determinísticas, e não escolhido. Causalidade só se afirma por mecanismo nomeado, nunca por proximidade temporal. Decidido em [Vocabulário de confiança, veredito e resultado](https://github.com/Pettigrul/CTI/issues/3).

## Opções consideradas

- **Enum plano de veredito (ATHF, OCSF `verdict_id`):** rejeitada como modelo interno. Funde falha de execução com conclusão e não separa vazio com cobertura de vazio sem cobertura. Fica como projeção de saída, com a perda documentada.
- **Massa de crença (subjective logic, Dempster-Shafer):** rejeitada porque depende de números atribuídos pelo LLM, mal calibrados em pt-BR (R5-22).
- **Cinco rótulos do vendor como escala única:** rejeitada porque mistura a origem da afirmação com a confiança nela.

## Consequências

- Execução, cobertura e observação são preenchidas por código. O agente propõe a base epistêmica e a confiança, e o `check` limita a confiança pela base.
- A regra 8 do `anti-hallucination.md` vendorizado fica subordinada por override local na skill `osint-investigation`. O vendor não é editado.
- Julgamentos (C14, atribuição) levam probabilidade com palavra e faixa da ICD 203 e confiança analítica separada.
- Cada capacidade declara o próprio desfecho como subconjunto projetado nos eixos comuns. Nenhuma cria eixo novo.
