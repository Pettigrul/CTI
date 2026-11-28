---
status: accepted
---

# CTI ↔ TH por backlog de abstracts, derivação por tipo de objeto e handover tipado

A inteligência vira hunt por um backlog append-only de abstracts (TaHiTI). Cada abstract tem gatilho, hipótese ABLE, superfície obrigatória, prioridade com fatores e requisitos PIR/SIR. O backlog é revisto periodicamente e só vira caso quando é selecionado. A forma de derivação por tipo de objeto é dado (`cti-para-hunt.yaml`):

- **ator** vira pacote de hipóteses, um por TTP, e o filtro prioriza sem descartar;
- **IOC** vira varredura, não hipótese;
- **campanha** vira hipóteses com a janela dela.

O desfecho da linha é datado, com `revisar_quando` e `consumo_cti`, e volta por handover tipado (`ir`, `de`, `cti`, `coleta`, `vuln`, `backlog`). O harness propõe o handover e o especialista o entrega. O MISP recebe só achado validado que passa em G-1 a G-3, com o TLP mais restrito entre os registros citados. Hipótese, pista, atribuição sem ACH e hunt negativo não entram nele. Decidido em [Interoperabilidade CTI↔TH: da inteligência à hipótese e de volta](https://github.com/Pettigrul/CTI/issues/22).

## Opções consideradas

- **Backlog em issues do GitHub:** rejeitado, porque tira dado de inteligência do posto.
- **Hunt negativo como sighting de falso positivo no MISP:** rejeitado, porque muda o significado do registro oficial.
- **Handover automático:** rejeitado pelos limites da diretiva e pelo ADR 0004.

## Consequências

- PIR, SIR e EEI ficam na sobreposição de ambiente, fora do git. Sem eles, tudo funciona.
- Uma atribuição vinda do MISP não eleva a base de afirmação do caso.

## Emendas (Etapa B, 2026-11-27)

- O abstract usa `fronteira ∈ {interna, canal-cliente, externa}`, e não `superficie`. Ver [`contratos.md` §6.12](../specs/th-harness-evolution/contratos.md).
- No MISP não entra afirmação com override. `nivel ∈ {report, dashboard, codigo, regra}`. O estado do handover muda por `transicao`. Ver [`contratos.md` §6.11](../specs/th-harness-evolution/contratos.md).
