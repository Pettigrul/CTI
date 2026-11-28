---
name: hunt-campanha
description: "Hunt dirigido por inteligência: de ator, campanha, malware, IOC ou relatório de CTI a hipóteses por TTP, requisitos de telemetria, varredura de indicadores e backlog ou handover. Use para \"esse relatório nos afeta?\", \"caça as TTPs do grupo X\" e para transformar intel em hunt. Não use para perfilar o ator em fonte externa: use cti-investigation; para uma hipótese já pronta: hunt-telemetria."
---

# Hunt de campanha (CTI → TH)

Composição de C4 (derivar o que caçar), C1 (testar as hipóteses), C5 (varrer indicadores) e C14 (julgar), consumindo C9 (o perfil do ator ou da campanha, feito em `cti-investigation`). O contrato CTI → hunt é dado: `knowledge/curado/cti-para-hunt.yaml` diz, por tipo de objeto, a forma, a capacidade, a hipótese-molde, a janela e a armadilha. O backlog guarda os abstracts; o caso guarda as linhas.

## Armadilhas

- **O hunt caça os IOCs do relatório e para** → IOC de família envelhece em dias; o comportamento persiste → varra os IOCs (C5), mas derive e teste as TTPs (C1) como linha separada.
- **A derivação devolve dezenas de hipóteses e o caso abre com as primeiras** → o pacote sai na ordem do ATT&CK, não da relevância → priorize pelos gatilhos de prioridade do `cti-para-hunt` (detecção ausente, canal afetado, atividade recente) e escolha as hipóteses do caso; a prioridade ordena, não descarta: o resto fica no artefato de derivação.
- **"O relatório não nos afeta" porque nada apareceu** → janela fora da retenção ou fonte que não registra o observável → cada hipótese leva o requisito de telemetria `nao-verificada` até a sonda; fora da retenção é lacuna, não negativa.
- **A semelhança com o relatório vira atribuição** → TTP e ferramenta são compartilhadas → o hunt responde "ocorreu aqui?"; quem fez é da `ciclo-investigativo` com ACH, duas fontes e contestação.
- **Achado do hunt exportado antes de validado** → indicador ainda hipótese ou pista sai do caso → só o validado vai adiante, por handover (`--destino misp` gera o evento em arquivo, sem envio), como em `cti-investigation`.

## Comece por

```bash
python3 scripts/cases.py backlog listar                 # abstracts na ordem do escore e vencidos
scripts/kbctl ameaca <nome>                             # perfil curado e entrada ATT&CK (observáveis, cartões)
scripts/kbctl capacidade C4                             # suficiência da derivação
python3 scripts/cases.py relacionados <caso>            # o que outros casos já viram (sob demanda)
```

## Árvore de decisão

- **Ator, malware ou campanha** → abstract com `--tipo-objeto ator|malware|campanha` → pacote de hipóteses por TTP (C1, derivação C4).
- **Lista de IOCs** → `--tipo-objeto ioc` → varredura (C5) com matriz por fonte; os IOCs de rede e hash também vão a `cti-investigation` para avaliação (C6).
- **TTP isolada ou CVE** → `ttp` (hipótese) ou `vulnerabilidade` (retrohunt desde a divulgação).
- **Credencial vazada da organização** → `credencial-vazada` (hipótese de uso da credencial).
- **O pedido é "quem é esse ator"** → perfil primeiro em `cti-investigation` (C9); volte aqui com o perfil.

## Procedimento

1. **Grave o abstract.** `python3 scripts/cases.py backlog add --tipo-objeto <tipo> --ref <id> --ator <nome> --comportamento "<o que fazem>" --local "<terreno>" --fronteira interna --evidencia <url ou E-> --janela <de/ate> --fator "impacto=<1-5>:<justificativa>" … --revisar-em <data>`.
   Concluído quando o `AB-` tiver escore, janela e evidência da intel (a URL ou o `E-` do relatório).
2. **Derive.** `python3 scripts/cases.py backlog derivar AB-…` aplica o `cti-para-hunt`: forma, capacidade e uma hipótese por TTP do perfil (`kbctl ameaca`) ou do ATT&CK.
   Concluído quando o pacote tiver hipóteses com `prediz`, `refuta_se` e requisito de telemetria, e você tiver escolhido as prioritárias pelos gatilhos de prioridade.
3. **Abra o caso.** `python3 scripts/cases.py new <slug> --tipo hunt --tlp <tlp> --base "<abstract e intel>" --de-abstract AB-…` cria a linha com o motivador e as primeiras hipóteses; o resto fica no artefato `vistas/derivacao-AB-…-*.json`. Troque as hipóteses gravadas pelas prioritárias quando a ordem não for a sua (`correcao` ou hipótese nova com `deriva_de`) e pré-registre a alternativa benigna de cada uma (`ciclo-investigativo`).
   Concluído quando o `proximo` não acusar hipótese sem alternativa e cada hipótese prioritária estiver gravada.
4. **Verifique os requisitos.** Para cada hipótese, o observável e a fonte vêm do cartão ligado (`scripts/kbctl cartao <cartao>`); rode a sonda da fonte na janela do abstract (`hunt-telemetria`, passo de visibilidade).
   Concluído quando cada requisito estiver `verificada`, `nao-observavel` ou `lacuna`.
5. **Teste e varra.** As hipóteses seguem `hunt-telemetria` (C1); os IOCs, a matriz `hit / sem-hit / sem-visibilidade / nao-executado` (C5), com `correlacao.indicadores`.
   Concluído quando toda hipótese tiver status e toda célula da matriz estiver preenchida.
6. **Devolva.** Encerre a linha (`ciclo-investigativo`), com `consumo_cti` e `pir` na transição quando houver PIR; proponha handover para quem age: `python3 scripts/cases.py handover <caso> --destino <cti|de|ir|misp|backlog> --afirmacao A-… --nivel <nivel> --dono <time>`. Hipótese sem fonte vira requisito de coleta (`--destino coleta`). O abstract muda de estado por `backlog adiar|descartar` com motivo.
   Concluído quando o abstract estiver selecionado e o caso encerrado com handover proposto, ou adiado com `revisar_em`.

## Interpretação

- **Zero em todas as hipóteses:** ou a campanha não chegou aqui, ou a telemetria não a veria. Só a sonda separa os dois; sem ela, a resposta ao "nos afeta?" é "ausência de evidência na janela X, nas fontes Y".
- **Truncado:** fonte truncada sustenta só a existência de um hit; nunca "não afetou".
- **Contagem baixa:** um hit isolado de TTP genérica (por exemplo, uso de `msiexec`) é base para triagem (C3), não para "a campanha está aqui".
- **Ruído:** TTPs muito comuns (descoberta, execução de linha de comando) inflam o pacote; o cartão da família diz quais observáveis são discriminantes.

Exemplo trabalhado. Pergunta: "a campanha de Grandoreiro no setor nos afeta?" (intel sintética).

<!-- exemplo: grandoreiro -->
```bash
python3 scripts/cases.py backlog add --tipo-objeto malware --ref grandoreiro --ator Grandoreiro --comportamento "instalação por msiexec e persistência em Run key" --local "estações das agências" --fronteira interna --evidencia https://intel.example/grandoreiro-2026-11 --janela 2026-10-01/2026-11-20 --fator "impacto=4:trojan contra bancos BR" --fator "probabilidade=3:campanha ativa no setor" --fator "testabilidade=4:EDR nas estações" --fator "custo=2:consultas no motor" --revisar-em 2026-12-15
python3 scripts/cases.py backlog derivar AB-0001
python3 scripts/cases.py new grandoreiro-agencias --tipo hunt --tlp amber --base "abstract AB-0001 (intel Grandoreiro)" --date 2026-11-20 --de-abstract AB-0001
python3 scripts/cases.py proximo 2026-11-20-grandoreiro-agencias
```

```text
AB-0001 (escore 3.25)
AB-0001: forma pacote, capacidade C1, 32 hipótese(s)
  T1189: o comportamento Drive-by Compromise (T1189) da família Grandoreiro ocorreu em estações das agências na janela 2026-10-01/2026-11-20
  T1218.007: o comportamento Msiexec (T1218.007) da família Grandoreiro ocorreu em estações das agências na janela 2026-10-01/2026-11-20
  T1547.001: o comportamento Registry Run Keys / Startup Folder (T1547.001) da família Grandoreiro ocorreu em estações das agências na janela 2026-10-01/2026-11-20
L-0001 (C1, motivador AB-0001); 3 hipótese(s) (+29 em vistas/derivacao-AB-0001-*.json); AB-0001 selecionado
- nova-hipotese: linha sem alternativa benigna ou nula pré-registrada (exigida para veredito, R-V8) [H-0001, H-0002, H-0003]
```

Leitura: a derivação gerou uma hipótese por TTP do perfil, na ordem do ATT&CK, e o caso abriu com as primeiras (drive-by, spearphishing, link malicioso), que não são o comportamento que a intel destacou. As prioritárias aqui são `T1218.007` (msiexec) e `T1547.001` (Run key), com cartões `trojan-bancario-br` e `persistencia-servico-tarefa-runkey`; elas entram no lugar, cada uma com a alternativa benigna (instalador legítimo distribuído pela TI) que o `proximo` cobra. As demais continuam no artefato de derivação, não descartadas.

## Suficiência e parada

- **C4:** cada hipótese com observável, fonte e requisito de telemetria; requisito `nao-verificada` até a sonda.
- **C1 e C5:** como em `hunt-telemetria` (predições testadas, matriz completa).
- **C14:** resposta ao "nos afeta?" com escopo, janela e fontes com cobertura; atribuição fora deste fluxo.
- **Pare** quando as hipóteses prioritárias tiverem status, a matriz estiver completa e o handover estiver proposto; o restante do pacote fica no backlog com `revisar_em`.
- **Classes de pivô:** da intel para a TTP (derivação), da TTP para o cartão e a fonte, do hit para a entidade (vira `hunt-telemetria` ou `reconstrucao-intrusao`), do achado de volta para a CTI (handover).

## Ponteiros

- Formas, hipóteses-molde e armadilhas por tipo de objeto: `knowledge/curado/cti-para-hunt.yaml`, quando o tipo não for ator ou malware.
- Perfis curados de famílias brasileiras: `scripts/kbctl ameaca grandoreiro` (e `casbaneiro`, `mispadu-malteiro`, `astaroth`).
- Hit confirmado num host: a cadeia segue em `reconstrucao-intrusao`. Lado externo da campanha (domínios, kits): `dork-threat-hunt` e `cti-investigation`. Comportamento que deve virar regra: `engenharia-deteccao`.
