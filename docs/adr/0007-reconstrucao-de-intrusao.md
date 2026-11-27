---
status: accepted
---

# Reconstrução de intrusão como composição sobre um grafo de intrusão, e C15 Delimitar escopo de comprometimento

O operador pediu que o harness reconstruísse a cadeia de ataque e o rastro do adversário sem forçar sequência linear e sem preencher etapa ausente. Aplicado o teste do ADR 0001, "como o ataque aconteceu" não tem pergunta própria além de C7, C8, C12 e C14, e por isso vira a **composição Reconstrução de intrusão**. Já "até onde foi e até onde pode ir" tem desfecho (matriz de entidades comprometidas e blast radius potencial) e critério de suficiência (escopo fechado) que nenhuma capacidade tinha, e por isso entra no catálogo como **C15 Delimitar escopo de comprometimento**.

O artefato comum é o **grafo de intrusão**: nós e arestas são afirmações do caso com base epistêmica (ADR 0002), mecanismo, evidências e estado. Fases são tags versionadas, lacunas são nós próprios, e formatos públicos (Attack Flow, STIX, Navigator) são vistas exportadas. Decidido em [Reconstrução de cadeia de ataque: capacidade, composição e grafo de intrusão](https://github.com/Pettigrul/CTI/issues/37).

## Opções consideradas

- **Capacidade única "Reconstruir intrusão":** rejeitada, porque duplica C8 e C7 e cria capacidade pelo nome.
- **Escopo só como composição:** rejeitada, porque o critério de escopo fechado ficaria sem dono.
- **Attack Flow ou STIX como formato de trabalho:** rejeitada, porque reduzem a epistemologia a um número e perdem pista e lacuna.

## Consequências

- Aresta causal só com mecanismo tirado de um catálogo versionado de chaves de correlação, com escopo, validade e sentinelas. Correlação entre entidades e temporal geram só pistas, que não propagam o rastreamento.
- Lacunas `necessario-nao-observado` (requer/provê), `nao-observavel`, `lacuna-telemetria` e `telemetria-adulterada`. O motivo de cobertura `adulterada` entra no vocabulário.
- Rastreamento para trás é seguro por janela. Para frente, tem orçamento, poda e priorização por raridade no motor, e o LLM vê só o subgrafo podado.
- "Escopo fechado" quer dizer fechado dado o observável, com as pendências listadas. Alvo varrido sem cobertura verificada é `desconhecido`.
- A narrativa é gerada do grafo, com cada frase ligada a nó ou aresta e um verificador independente.
