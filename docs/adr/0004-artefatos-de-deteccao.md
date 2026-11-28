---
status: accepted
---

# Lógica de referência executável e maturidade calculada para artefatos de detecção

Não existe executor offline de YARA-L, e regra com lint verde que não dispara é o defeito documentado (D07). Todo artefato de detecção do caso passa a ter uma lógica de referência no plano do motor local, com os nomes de campo da plataforma-alvo, e formas nativas de entrega (YARA-L 2.0, regra ou consulta Datadog) sempre desabilitadas. O Sigma é opcional. A maturidade (`candidato`, `testado-offline`, `validado-operacionalmente`) é calculada pelo código a partir de gates offline e de hashes, e a validação operacional só é registrada por atestação humana. Decidido em [Artefatos de engenharia de detecção e validação offline](https://github.com/Pettigrul/CTI/issues/26).

## Opções consideradas

- **Sigma como intermediário ou referência:** rejeitada como forma primária por causa da taxonomia de campos alheia ao UDM e ao Datadog, dos backends imaturos e dos pipelines não confiáveis.
- **Só nativo:** rejeitada porque nada executa offline no SecOps.
- **Validação online com aprovação:** fora, porque exige escrita no SIEM e ambiente real.

## Consequências

- O motor de logs precisa executar sequência, janela e limiar sobre fixtures UDM e Datadog.
- A equivalência entre o YARA-L e a referência é só estrutural offline e fica declarada em `pendente_online`.
- O harness nunca publica nem chama API de escrita. O handover é um pacote que um humano leva.

## Emendas (Etapa B, 2026-11-27)

- O G6 (paridade da forma nativa) depende da plataforma e fica em `pendente_online`; `testado-offline` exige G1–G5. Ver [`contratos.md` §6.14](../specs/th-harness-evolution/contratos.md).

## Emendas (H-14, 2026-11-28)

- `detctl lint`, `estado`, `pacote` e `descartado`: o pacote de handover mora em `handover/<DET>-<logica8>/` e é registrado como `artefato handover`; o descarte é terminal e gravado por `transicao` do autor sobre o artefato da DET. Ver [`contratos.md` §6.17](../specs/th-harness-evolution/contratos.md).
