---
id: conta-mula
titulo: "Conta mula ou laranja (recebedora e passagem de recursos de golpe)"
versao: "1"
capacidades: [C7, C3, C2, C1]
attack: [T1657, T1684]
analiticas: [grafo.ego, estatistica.stacking, raridade.prevalencia, sequencia.ordenada, estatistica.baseline-robusto, comparacao.grupo-pares, temporal.mudanca-regime]
fronteira: [canal-cliente]
receitas:
  - id: receita.passagem-rapida
    tecnica: sequencia.ordenada
    descricao: "na mesma conta: Pix recebido de pagador sem histórico → Pix enviado ou saque de valor próximo, em minutos (o saldo não fica)"
    parametros: {passos: [{filtro: {acao: pix_recebido}}, {filtro: {acao: pix_enviado}}], chave: usuario, janela_s: 3600}
    benignos: ["conta de passagem do próprio titular (recebe numa instituição e paga em outra)", "comerciante que repassa a fornecedor no mesmo dia", "conta conjunta ou de grupo (vaquinha, condomínio)"]
  - id: receita.muitos-pagadores
    tecnica: estatistica.stacking
    descricao: "pagadores distintos por favorecido (conta recebedora) na janela, dos mais concentrados para os menos"
    parametros: {chave: [usuario.alvo], contar_distintos: usuario, ordem: frequentes}
    benignos: ["comerciante PF ou MEI recebendo de clientes", "rifas, vaquinhas e eventos", "prestador de serviço com muitos clientes"]
verificacao: nao-verificado
ids_conferidos: "ATT&CK em kb:attack-enterprise@2026-11-04 (o ATT&CK não modela a conta recebedora; T1657 é o objetivo, T1684 o recrutamento)"
fontes:
  - {url: "https://www.bcb.gov.br/content/estabilidadefinanceira/pix/MED/MED_2-0_Circuito_Pix-Dia_1.pdf", lido_em: "2026-11-28"}
  - {url: "https://www.bcb.gov.br/content/estabilidadefinanceira/pix/Guia_MED.pdf", lido_em: "2026-11-28"}
  - {url: "https://www.bcb.gov.br/estabilidadefinanceira/exibenormativo?tipo=Resolução%20BCB&numero=493", lido_em: "2026-11-28"}
  - {url: "https://www.bcb.gov.br/estabilidadefinanceira/exibenormativo?tipo=Resolução%20BCB&numero=142", lido_em: "2026-11-28"}
  - {url: "https://www.bcb.gov.br/estabilidadefinanceira/exibenormativo?tipo=Resolução%20Conjunta&numero=6", lido_em: "2026-11-28"}
  - {url: "https://agenciabrasil.ebc.com.br/economia/noticia/2025-10/febraban-endurece-regras-contra-contas-laranja-e-bets-irregulares", lido_em: "2026-11-28"}
  - {url: "https://www.planalto.gov.br/ccivil_03/_ato2023-2026/2026/lei/l15397.htm", lido_em: "2026-11-28"}
  - {url: "https://www.gov.br/mj/pt-br/assuntos/sua-protecao/lavagem-de-dinheiro/enccla/acoes-enccla/arquivos-enccla-2025/e2025a01-acao-1-enccla-2025-produto-1.pdf", lido_em: "2026-11-28"}
  - {url: "https://www.threatfabric.com/blogs/double-trouble-in-latam", lido_em: "2026-11-28"}
  - {url: "https://www.biocatch.com/blog/new-legislation-raises-stakes-for-mules-in-brazil", lido_em: "2026-11-28"}
revisar_em: "2027-05-28"
---
# Conta mula ou laranja

## Pergunta de hunt
Alguma conta do nosso banco está recebendo e repassando recursos de golpe (Pix induzido, mão fantasma, ATS de trojan), e quais outras contas, dispositivos e pagadores formam a mesma rede?

O BCB diz, na apresentação do MED 2.0, que o dinheiro de golpe é "rapidamente pulverizado" por contas de laranjas e que o bloqueio na primeira conta recebedora recuperava pouco. A Recuperação de Valores (Res. BCB 493/2025, Guia MED) passou a seguir as transações subsequentes. Para o hunt, a conta mula é o elo entre muitas vítimas e o fraudador.

## Hipóteses (ABLE)
- **Principal (complacente ou alugada):** quadrilha (A) recruta laranjas, às vezes por anúncio de "renda fácil", ou compra e aluga contas (B). A ENCCLA descreve esse mercado em redes sociais. As contas recebem e repassam no nosso banco (L), o que aparece como conta recente ou dormente que passa a receber de muitos pagadores sem relação entre si, repasse rápido para outras contas, corretora ou saque, e marcação de fraude ou notificação de infração do MED (E).
- **Principal (conta fria ou tomada):** conta aberta com documento de terceiro, sem o titular saber, ou conta legítima tomada (ATO) e usada como passagem. Isso aparece como onboarding com dispositivo, telefone ou e-mail compartilhado com outras contas e perfil de uso diferente do declarado.
- **Alternativa benigna:** comerciante PF ou MEI, prestador de serviço, vaquinha ou rifa, conta de passagem do próprio titular, conta de grupo.
- **Nula:** volume e pagadores no perfil da conta e do seu grupo de pares, saldo que permanece, nenhuma marcação.

## Observáveis por fonte (campos normalizados)
- **Back-end de pagamentos (classe `app`; ações do mapa do caso):** `usuario` (conta recebedora), `usuario.alvo` (contraparte), `acao` `pix_recebido`/`pix_enviado` ou `transacao` com direção no `nativo`, valor e horário; saldo depois da transação, quando o export tiver.
- **Onboarding e cadastro:** data de abertura, canal, `host` (dispositivo do cadastro e dos acessos), `src_ip`, telefone e e-mail (pseudonimizados), troca recente de chave Pix ou de dispositivo.
- **DICT e MED:** marcação de fraude vinculada ao usuário e à chave; notificações de infração recebidas como PSP recebedor, inclusive de transações subsequentes à raiz (Guia MED). A Res. BCB 142, art. 2º-A, exige rejeitar transações para contas com fundada suspeita de fraude.
- **Compartilhamento entre instituições:** indícios de fraude da Res. Conjunta 6/2023 (dados da conta destinatária e do titular), consultados pelo time de fraude. Fora do SIEM, entra por handover.
- **Lado da vítima:** a conta recebedora vem do cartão `golpe-pix-central-falsa` ou `mao-fantasma` (outra instituição é dado de terceiro: só o que o MED ou o compartilhamento trouxe).

## Técnicas e receitas
`receita.muitos-pagadores` conta pagadores distintos por favorecido (no mapa do Pix enviado, o favorecido é `usuario.alvo`) (C3). `receita.passagem-rapida` testa se o saldo fica (C8). `grafo.ego` parte da conta recebedora para pagadores, contas de destino, dispositivos e IPs, e acha a rede (C7). `raridade.prevalencia` do dispositivo ou do telefone do onboarding em N contas. `comparacao.grupo-pares` compara contra contas da mesma safra de abertura e segmento declarado (C2). `estatistica.baseline-robusto` ou `temporal.mudanca-regime` pegam a conta dormente que muda de regime.

## Armadilhas e benignos
- "Mula" por um Pix recebido de vítima → um recebedor pode ser vítima também (conta tomada) ou comerciante → exija padrão (muitos pagadores, repasse rápido, conta recente ou mudança de regime), e a confirmação é do time de fraude por handover.
- Muitos pagadores = mula → comerciante, MEI e vaquinha têm o mesmo fan-in → compare com o grupo de pares e com o segmento declarado; o repasse rápido pesa mais que o fan-in.
- Dispositivo compartilhado entre contas = rede → loja de celular, aparelho de família e emulador de teste do próprio banco também → confira a prevalência e o tipo de ID do dispositivo (reinstalação gera ID novo).
- Afirmar sobre conta de outra instituição → o hunt só vê a ponta no nosso banco → o resto da trilha é do MED ou do compartilhamento; sem isso, é lacuna nomeada.

## Lacunas típicas
Saldo e direção da transação fora do export; onboarding em sistema separado; notificações do MED e marcações do DICT fora do SIEM; contas de destino em outras instituições sem visibilidade; retenção curta do log de dispositivo.

## Referências
BCB, "Aprimoramentos no MED – MED 2.0", Circuito Pix, 14/10/2025 (pulverização por contas de laranjas); Guia MED (marcação de fraude, transações subsequentes); Res. BCB 493/2025 (recuperação de valores); Res. BCB 142/2021, art. 2º-A (rejeição para conta suspeita); Res. Conjunta 6/2023 (compartilhamento de indícios de fraude); Agência Brasil, 27/10/2025 (autorregulação Febraban sobre contas laranja e frias); Lei 15.397/2026 (cessão de conta laranja no art. 171 do CP); ENCCLA 2025, Ação 01, Produto I (recrutamento e mercado de laranjas); ThreatFabric, BrasDex (ATS que paga para contas mula); BioCatch, 26/05/2026 (sinais na conta recebedora; visão de fornecedor); ATT&CK T1657 (`kbctl tecnica T1657`).
