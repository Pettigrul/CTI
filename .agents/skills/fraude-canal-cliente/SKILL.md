---
name: fraude-canal-cliente
description: "Fraude no canal do cliente de banco brasileiro: golpe do Pix, central falsa, mão fantasma (acesso remoto), conta mula, trojan bancário e app falso. Use para cruzar phishing e infraestrutura externa com a telemetria do app próprio (login, dispositivo, favorecido, Pix). Não use para intrusão na rede interna: use reconstrucao-intrusao; para só o lado externo: dork-threat-hunt ou cti-investigation."
---

# Fraude no canal do cliente

Composição para o golpe que termina numa transação do cliente: o lado externo (domínio, kit, app falso, número da central falsa) vem de `cti-investigation` e `dork-threat-hunt`; o lado interno é a telemetria do app e do internet banking (login, dispositivo, favorecido, transação), que entra no caso pelo motor (`logs-fornecidos`). Serve C1 e C3 (hipóteses e triagem), C7 e C8 (relação e sequência), C10 (infraestrutura do golpe) e C14 (julgamento). Dado de cliente é pessoal: TLP e minimização valem para tudo que entra no caso.

## Armadilhas

- **"Fraude" porque houve dispositivo novo e Pix alto** → troca de celular e compra grande são o benigno mais comum → toda hipótese de golpe pré-registra a alternativa (troca de aparelho, viagem, favorecido recorrente) e a predição que separa as duas (sequência curta, favorecido sem histórico, sessão com acesso remoto).
- **A sequência dispositivo → favorecido → Pix "prova" o golpe** → a ligação entre os passos é a mesma conta (`correlacao-entidade`), não mecanismo → diga "na mesma conta, nesta ordem"; o que liga o fraudador é a sessão, o dispositivo e o IP do passo, cada um com evidência.
- **IP do login vira "IP do fraudador"** → IP de operadora móvel e CGNAT é compartilhado → IP é pista; dispositivo e sessão pesam mais, e um IP só fecha com hora, porta e operadora.
- **Domínio de phishing e Pix do cliente ligados por narrativa** → falta o elo observável (referer, link clicado, número ligado, favorecido em denúncia) → o cruzamento só vale com evidência dos dois lados; sem o elo, são duas linhas com hipótese de relação.
- **Conta mula "confirmada" por um Pix recebido** → favorecido novo não é mula → mula pede padrão (muitos pagadores, repasse rápido, conta recente) e, fora da telemetria própria, a confirmação é do time de fraude por handover.
- **Filtro do motor recusado com `parametro-invalido`** → campo normalizado posto no topo do filtro → filtre por `{"entidade": "usuario:<id>"}` ou `{"campos": {"usuario": "<id>"}}`, e confira `n_eventos` contra o total.

## Comece por

```bash
python3 scripts/cases.py proximo <caso>
scripts/kbctl cartao golpe-pix-central-falsa             # Pix induzido: sequência, favorecido, benignos, MED
scripts/kbctl cartao mao-fantasma                        # acesso remoto e trojan com Acessibilidade (ATS)
scripts/kbctl cartao conta-mula                          # recebedora e passagem: fan-in, repasse, rede
scripts/kbctl cartao phishing-de-marca                   # lado externo do golpe
scripts/motorctl estado --caso <caso>                    # que export do app já está no caso
```

## Árvore de decisão

- **Reclamação de um cliente (Pix não reconhecido)** → sequência na conta do cliente (C8): login, dispositivo, favorecido, transação, com a janela da reclamação.
- **Central falsa ou engenharia social por telefone** → cartão `golpe-pix-central-falsa`: a sequência acima mais o canal de contato (número, horário da ligação informado); o número vai ao lado externo.
- **Mão fantasma (acesso remoto no celular)** → cartão `mao-fantasma`: sinais de sessão remota e de Acessibilidade no app, se a telemetria os tiver; sem o campo, é lacuna de visibilidade (C12), não negativa.
- **Trojan bancário na estação do cliente ou de agência** → cartão `trojan-bancario-br`; família pelo `kbctl ameaca`; estação própria vai a `hunt-telemetria`.
- **Conta mula** → cartão `conta-mula`: favorecido como entidade: quantos pagadores, em que janela, repasse; prevalência por favorecido (C3).
- **Campanha (muitos clientes, mesmo golpe)** → lado externo primeiro (`dork-threat-hunt`, `cti-investigation`), depois prevalência do padrão no app (C1).

## Procedimento

1. **Abra com a base e a pergunta.** Ticket de SAC, alerta antifraude ou campanha; TLP do caso; entidades como `usuario:<id do cliente>` pseudonimizado quando possível.
   Concluído quando o `case.md` tiver base, pergunta e a hipótese de golpe com a alternativa benigna pré-registrada.
2. **Ponha a telemetria do app no caso.** Export do app ou do antifraude por `logs-fornecidos`; sem mapa do catálogo, proponha um mapa do caso em `cases/<id>/mapas/<fonte>.yaml` e registre `decisao{tipo_decisao: mapa-do-caso}`.
   Concluído quando o `motorctl ingerir` devolver `n_rejeitados` explicado e as classes e ações esperadas (logon, dispositivo, favorecido, transação).
3. **Reconstrua a sequência na conta.** `scripts/motorctl tecnica sequencia.ordenada --caso <caso> --passo P-… --params '{"passos":[{"filtro":{…}}, …],"chave":"usuario","janela_s":<s>}'`; cada passo com `{"filtro": …}`. Depois, os dispositivos e IPs da conta na janela (`motorctl consulta --agregar distintos`).
   Concluído quando a sequência tiver resultado gravado (observada ou não) e cada passo apontar `ev_ref`.
4. **Cruze com o lado externo.** Domínio, kit, app falso, número de telefone, favorecido: `cti-investigation` e `dork-threat-hunt`, cada achado como `E-` no mesmo caso, dentro da base.
   Concluído quando cada elo entre o lado externo e a conta tiver evidência dos dois lados, ou estiver gravado como hipótese de relação sem elo.
5. **Meça a prevalência.** O mesmo dispositivo, IP de origem ou favorecido em outras contas (`motorctl consulta --agregar top`), ou o mesmo padrão de sequência na população: um cliente ou uma campanha.
   Concluído quando a pergunta "quantos clientes" tiver número com denominador, ou lacuna de população.
6. **Julgue e entregue.** ACH entre golpe e benigno (`ciclo-investigativo`); handover para o time de fraude e para o canal (bloqueio de favorecido, takedown) com `python3 scripts/cases.py handover <caso> --destino <destino> --afirmacao A-… --nivel <nivel> --dono <time>`.
   Concluído quando cada afirmação tiver rótulo de confiança e evidência, e o handover estiver proposto com dono.

## Interpretação

- **Zero sequências:** o golpe pode ter usado o dispositivo de sempre (mão fantasma, acesso remoto) ou o export pode não ter o evento de dispositivo; confira `por_classe` da ingestão antes de concluir.
- **Truncado:** export cortado por limite de linhas do antifraude não sustenta "só esta conta"; peça o export completo ou registre a lacuna.
- **Contagem baixa:** um favorecido com poucos pagadores na janela pode ser mula recente; a janela curta é a causa mais comum.
- **Ruído:** login de dispositivo novo é frequente; o que discrimina é a sequência curta até a transação e o favorecido sem histórico.

Exemplo trabalhado. Pergunta: "o Pix que o cliente cli-0042 não reconhece seguiu o padrão de golpe?" (dados sintéticos).

<!-- exemplo: pix -->
```bash
scripts/motorctl tecnica sequencia.ordenada --caso 2026-11-20-pix-cli-0042 --passo P-0001 --executor stdlib --params '{"passos":[{"filtro":{"acao":"dispositivo_cadastrado"}},{"filtro":{"acao":"favorecido_cadastrado"}},{"filtro":{"acao":"transacao"}}],"chave":"usuario","janela_s":1800}'
scripts/motorctl consulta --caso 2026-11-20-pix-cli-0042 --filtro '{"entidade":"usuario:cli-0042"}' --agregar distintos --por host --executor stdlib
```

```text
"n_entrada":10,"n_total":1,"observacao":"observado","cobertura":"nao-verificada","denominador":{"por_passo":[2,2,3]},"podados":{"incompleta":1}
"avisos":["pre_requisito_ausente(temporal.relogio)"]
"base":"correlacao-entidade"
"duracao_s":275.0
"grupo":["cli-0042"]
"n_eventos":5
{"valor":"dev-a1","n":1},{"valor":"dev-zz9","n":4}
```

Leitura: só cli-0042 fecha a sequência (dispositivo novo, favorecido novo e Pix em menos de cinco minutos); outro cliente começou e não completou (`incompleta`). A ligação entre os passos é a mesma conta, não mecanismo, e a cobertura não foi verificada. A conta usou dois aparelhos: o habitual (`dev-a1`, um evento) e o novo (`dev-zz9`, quatro), que fez login, cadastrou o favorecido e enviou o Pix. Isso é Provável para golpe com dispositivo novo, não Confirmado: falta descartar a troca de aparelho pelo cliente (contato do SAC) e cruzar `dev-zz9`, o IP de origem e o favorecido com outras contas (passo 5).

## Suficiência e parada

- **C8:** sequência com cada passo em `ev_ref`, ordem dentro de uma fonte só (a ordem entre fontes pede `temporal.relogio`).
- **C7:** cada elo externo ↔ conta com evidência dos dois lados ou registrado como hipótese.
- **C3 e C1:** prevalência do dispositivo, IP e favorecido com denominador; o padrão testado na população quando a pergunta for campanha.
- **C10:** a infraestrutura do golpe com veredito por candidato, pelas skills do lado externo.
- **C14:** golpe contra benigno julgado com ACH; confiança rotulada.
- **Pare** quando a pergunta do cliente ou da campanha tiver resposta com rótulo, e o handover estiver proposto; sem telemetria do app, o caso para com a lacuna nomeada e o lado externo entregue.
- **Classes de pivô:** conta → dispositivo, IP e favorecido (entidade); favorecido → outras contas pagadoras (prevalência); domínio ou número → campanha (lado externo); dispositivo → outras contas (mesmo fraudador).

## Ponteiros

- Cartões de fraude no canal (hipóteses, observáveis, benignos, lacunas, referências BCB e Febraban): `kb:cartoes:golpe-pix-central-falsa@1`, `kb:cartoes:mao-fantasma@1`, `kb:cartoes:conta-mula@1`; trojan na estação: `scripts/kbctl cartao trojan-bancario-br`.
- Famílias brasileiras com perfil curado: `scripts/kbctl ameaca grandoreiro`, `casbaneiro`, `mispadu-malteiro`, `astaroth`.
- Phishing, kit, app falso e fraude em português nas fontes abertas: `dork-threat-hunt`; domínio, IP, app e número: `cti-investigation`.
- Estação de agência ou de funcionário com sinal de trojan: `hunt-telemetria`; cadeia na rede interna: `reconstrucao-intrusao`.
- Ingestão e mapa do export do app: `logs-fornecidos`.
