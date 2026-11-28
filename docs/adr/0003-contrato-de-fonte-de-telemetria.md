---
status: accepted
---

# Contrato de fonte de telemetria: biblioteca com CLI, manifesto em camadas e extensão nativa

O harness precisa falar com logs fornecidos, um SIEM simulado, o Google SecOps e o Datadog sem nivelar as plataformas por baixo e sem perder o dado original. O contrato é uma biblioteca Python com CLI e quatro operações só de leitura: `descrever`, `validar`, `executar` e `amostrar`. `descrever` devolve um **manifesto de capacidades em camadas** (catálogo, presença, schema, restrição, superfícies, extensões), cada camada com estado próprio, inclusive `sem-permissao`, e origem (API, manifesto estático, operador). O plano de consulta tem uma forma comum (filtro, janela, agregação) e uma forma nativa de primeira classe, com dialeto declarado. O resultado é tipado nos eixos do ADR 0002, e cada execução grava um envelope de evidência com o bruto original e o SHA-256. Decidido em [Contrato de fonte de telemetria com descoberta de capacidades](https://github.com/Pettigrul/CTI/issues/14).

## Opções consideradas

- **MCP como forma primária:** rejeitada porque a ativação e o gate variam entre os quatro runtimes e porque agregar servidores renomeia tools. Pode vir como camada fina sobre a biblioteca.
- **Só um plano comum portável:** rejeitada porque nivelaria por baixo (sem YARA-L multi-stage, DDSQL, percentis).
- **Schema canônico interno:** fora de escopo; perde dado e duplica a normalização das plataformas.

## Consequências

- Não existe método de escrita no contrato: só-leitura por construção.
- O adaptador nunca afirma cobertura `verificada`. Isso exige controle positivo, que é responsabilidade da consciência de telemetria.
- `parcial(truncado)` sustenta existência, mas não ausência nem contagem exata (refinamento da R-V1).
- O mock simula perfis de plataforma e de principal (sem permissão, cota, truncamento) e responde a plano nativo por cassete.
- Fronteira de observação e principal vêm da configuração da fonte, não do adaptador.

## Emendas (Etapa B, 2026-11-27)

- A cobertura `verificada` exige qualquer controle do ADR 0010 (`positivo`, `positivo-de-classe`, `relaxado`, `declarado`), não só o positivo. Ver [`contratos.md` §6.6](../specs/th-harness-evolution/contratos.md).
- `superficie` fica só para a superfície de API da fonte; a posição do universo investigado é a `fronteira`. Ver [`contratos.md` §6.12](../specs/th-harness-evolution/contratos.md).
