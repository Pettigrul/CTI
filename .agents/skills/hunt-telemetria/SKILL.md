---
name: hunt-telemetria
description: "Threat hunting na telemetria interna (EDR, Windows, identidade, rede, cloud). Use para behavioral hunt por hipótese ou TTP, retrohunt e IOC sweep, prevalência e stacking, baseline e outlier, e para saber se a fonte enxerga o que se caça. Não use para reconstruir um incidente: use reconstrucao-intrusao; para indicador externo: cti-investigation; para sintaxe de SecOps, Datadog ou arquivo: secops, datadog ou logs-fornecidos."
---

# Hunt na telemetria

A skill de **capacidade** do hunt interno: testar hipótese (C1), caracterizar normalidade (C2), triar desvios (C3), varrer indicadores (C5) e avaliar visibilidade (C12). O método do laço está em `ciclo-investigativo`; a sintaxe e os limites da fonte estão na skill de plataforma (`secops`, `datadog` ou `logs-fornecidos`). Aqui ficam a escolha do ramo, a técnica e a leitura do resultado.

## Armadilhas

- **"Raro" sobre o que o log viu** → o denominador saiu `proxy` (entidades vistas na janela), não o inventário → passe a população (`populacao_lista` ou `populacao_fonte` da técnica) ou grave a lacuna; com `proxy`, a técnica não sustenta raridade (R-T1).
- **A receita deu `nao-observado` e virou "não houve spray"** → os candidatos foram podados abaixo do mínimo da receita ou sem chave, e a cobertura está `nao-verificada` → leia `podados`, `cobertura` e `avisos` antes da contagem; conte com `motorctl consulta` e trie à mão o que ficou abaixo do corte.
- **IOC sweep sem hit fecha como limpo** → `sem-hit` foi lido como `sem-visibilidade` resolvida → cada indicador × fonte só sai `sem-hit` com a fonte presente na janela; sem sonda, a célula é `sem-visibilidade` ou `nao-executado`.
- **O baseline engole a intrusão** → o aprendizado cobre a janela suspeita → declare o aprendizado antes do início suspeito (`aprendizado` no artefato) e compare a janela suspeita contra ele, nunca contra si mesma.
- **A sequência casa todos os eventos** → passo sem `filtro` (`{"acao": …}` solto) casa qualquer evento → cada passo é `{"filtro": {…}}`; confira `denominador.por_passo`, que deve encolher a cada passo.
- **A mesma entidade conta como várias** → grafia diferente entre fontes (caixa, domínio, `CORP\ana` × `ana@corp`) → normalize a chave (`op.normalizar-chave`) e valide o campo com `kbctl campos <fonte> --validar <campo>` antes de agregar.

## Comece por

```bash
python3 scripts/cases.py proximo <caso>                  # o laço da linha
scripts/kbctl cartao <cartao>                            # pergunta, observáveis, técnicas, benignos, lacunas típicas
scripts/kbctl capacidade <Cn>                            # técnicas que servem à capacidade
scripts/fonte descrever <fonte> --caso <caso>            # o que a fonte declara ter (camadas e estados)
python3 scripts/cases.py disponivel <caso> --capacidade <Cn>
```

## Árvore de decisão

- **Hipótese de comportamento ou TTP** ("houve Kerberoasting?", "powershell codificado filho de Office?") → C1: cartão → observáveis → consulta que testa a predição e a que testa a alternativa. Técnicas típicas: `sequencia.ordenada`, `estatistica.stacking`, receitas do cartão.
- **Retrohunt ou IOC sweep** ("esses IOCs apareceram nos últimos 90 dias?") → C5: `correlacao.indicadores` por fonte, matriz `hit / sem-hit / sem-visibilidade / nao-executado`, sonda nas fontes sem hit.
- **Prevalência e stacking** ("que binários só rodam em poucos hosts?") → C2 e C3: `raridade.prevalencia`, `estatistica.stacking`, `raridade.first-seen`, com população declarada.
- **Outlier e baseline** ("essa conta mudou de comportamento?") → C2 e C3: `estatistica.baseline-robusto`, `comparacao.grupo-pares`, `temporal.perfil-horario`, `temporal.periodicidade`, com aprendizado declarado.
- **Visibilidade** ("a gente enxergaria isso?") → C12: `fonte sonda` com o requisito do cartão antes de qualquer consulta; o desfecho é a matriz de cobertura, não um achado.
- **Há semente de incidente** (alerta confirmado, host comprometido) → saia para `reconstrucao-intrusao`.

## Procedimento

1. **Enquadre a linha** com `ciclo-investigativo` (linha, hipóteses com alternativa benigna). Leia o cartão do comportamento (`scripts/kbctl cartao <cartao>`) e, para a TTP, `scripts/kbctl tecnica <Txxxx>`.
   Concluído quando a linha tiver capacidade, escopo e janela, e cada hipótese tiver um observável do cartão.
2. **Verifique a visibilidade.** Para o requisito do cartão, rode a sonda na fonte do caso:
   `scripts/fonte sonda --caso <caso> --passo <P-sonda> --fonte <fonte> --escopo '{"entidade": …, "janela": …, "requisito": {"filtro": …, "campos": […]}}'`.
   Concluído quando o subescopo tiver `verificada`, `nao-observavel` ou `lacuna` gravada; sem fonte, a lacuna é a resposta da linha.
3. **Escolha a técnica e os parâmetros** pelo ramo da árvore: `scripts/kbctl analitica <id>` (parâmetros, denominador, corte mínimo, armadilhas) e `scripts/kbctl exemplos <id>`. Prefira a receita do cartão quando houver (`--receita`). Grave o passo com `tecnica: <id>@<versao>`.
   Concluído quando o denominador e o aprendizado estiverem decididos e escritos no passo.
4. **Conte antes de listar.** `scripts/motorctl consulta --caso <caso> --filtro '<json>' --agregar contar` (motor local) ou `scripts/fonte executar <fonte> --caso <caso> --passo <P> --consulta '<q>' --janela <de/ate>` (SIEM, COUNT-FIRST por padrão).
   Concluído quando a contagem total for conhecida e o volume couber no teto do motor; se não couber, refine o filtro antes de seguir.
5. **Execute a técnica.** `scripts/motorctl tecnica <id> --caso <caso> --passo <P> --params '<json>' --executor stdlib` ou `--receita <receita>`. O motor grava `resultado` e `artefato`.
   Concluído quando o `resultado` existir no ledger e `avisos`, `podados` e `denominador` tiverem sido lidos.
6. **Trie os desvios (C3).** Para cada item, leia o bruto (`scripts/motorctl bruto --caso <caso> <ev_ref>`) e dê destino: benigno explicado (com a evidência benigna), derivado (abre pivô ou linha) ou sem explicação. Known-benign vem do cartão, nunca da memória.
   Concluído quando cada item tiver destino e `ev_ref` citado numa afirmação ou lacuna.
7. **Grave e mova.** Afirmações com `base` e `sustentada_por` (`python3 scripts/cases.py add <caso> afirmacao --json …`), lacunas com `dados_que_fechariam`, e volte ao `proximo`.
   Concluído quando o resultado tiver virado afirmação ou lacuna e o próximo movimento estiver escolhido.

## Interpretação

- **Zero:** separe execução (`completo`?), poda (`podados`) e cobertura. Zero completo com cobertura `verificada` é "não observado no escopo"; qualquer outra combinação é ausência de evidência.
- **Truncado:** `parcial(truncado)` dá existência e cota inferior; prevalência, first-seen, baseline e ausência ficam insustentadas (R-T2). Fatie a janela ou agregue na fonte.
- **Contagem baixa:** abaixo do `corte_minimo` da técnica não há estatística; o item vai para triagem individual.
- **Ruído:** muitos raros quase sempre são hubs ou ferramentas de TI. Rode `raridade.poda-hubs` e compare com o grupo de pares antes de triar um a um.

Exemplo trabalhado. Pergunta: "houve password spray no bastion?" (auth.log sintético já ingerido no caso).

<!-- exemplo: spray -->
```bash
scripts/motorctl tecnica --receita password-spray --caso 2026-11-20-spray-bastion --passo P-0001 --executor stdlib
scripts/motorctl consulta --caso 2026-11-20-spray-bastion --filtro '{"classe":"autenticacao","acao":"logon_falha"}' --agregar top --por src_ip --executor stdlib
```

```text
"n_entrada":3,"n_total":0,"observacao":"nao-observado","cobertura":"nao-verificada"
"podados":{"abaixo_minimo":1,"sem_chave":1}
"avisos":["pre_requisito_ausente(op.perfil)","insuficiente(sem-denominador)"]
"n_sem_valor":1,"n_valores":1,"n_eventos":3
{"valor":"203.0.113.5","n":2,"ev_refs":["linux-auth:a60e7f76:2","linux-auth:a60e7f76:3"]}
```

Leitura: `nao-observado` aqui não refuta o spray. A receita podou uma origem abaixo do mínimo e uma falha sem IP, a cobertura não foi verificada e o perfil não rodou. A contagem mostra a origem podada: 203.0.113.5 com duas falhas em contas distintas. Isso é contagem baixa: vai para triagem (C3), com o bruto dos dois `ev_ref`, e a afirmação possível é sobre essa origem, não sobre a ausência de spray. A negativa exigiria `motorctl perfil` e sonda da fonte na janela.

## Suficiência e parada

- **C1:** predição da principal e da alternativa testadas; a negativa só com sonda `verificada` no subescopo.
- **C2:** aprendizado e denominador declarados, known-benign do cartão aplicado, validade do baseline gravada.
- **C3:** cada desvio com destino e `ev_ref`.
- **C5:** toda célula indicador × fonte preenchida; `sem-visibilidade` vira lacuna.
- **C12:** matriz nas quatro dimensões (disponibilidade, observabilidade, cobertura de detecção, cobertura investigativa); só a investigativa sustenta negativa.
- **Classes de pivô do hunt:** mesma entidade em outra fonte, mesmo valor raro em outros hosts (prevalência), mesmo comportamento antes da janela (reaplicar ao passado), par do grupo. Os critérios genéricos estão em `scripts/kbctl capacidade <Cn>`.

## Ponteiros

- Hunt em Windows e endpoint (processo, serviço, credencial, PowerShell): leia `references/dominio-windows.md`.
- Hunt em identidade (AD, Entra, Okta, Kerberos, MFA): leia `references/dominio-identidade.md`.
- Hunt em rede (DNS, proxy, Zeek, beaconing, exfiltração): leia `references/dominio-rede.md`.
- Hunt em cloud (CloudTrail, papéis, chaves, consentimento): leia `references/dominio-cloud.md`.
- Hipóteses vindas de ator, campanha ou relatório: `hunt-campanha`. Achado que deve virar regra: `engenharia-deteccao`.
