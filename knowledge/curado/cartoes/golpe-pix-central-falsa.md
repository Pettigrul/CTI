---
id: golpe-pix-central-falsa
titulo: "Golpe do Pix por engenharia social (central falsa, falso funcionário, falso suporte)"
versao: "1"
capacidades: [C8, C1, C3, C10]
attack: [T1566.004, T1598.004, T1684.001, T1657, T1078, T1660]
analiticas: [sequencia.ordenada, raridade.first-seen, estatistica.baseline-robusto, temporal.perfil-horario, raridade.prevalencia]
fronteira: [canal-cliente, externa]
receitas:
  - id: receita.pix-induzido
    tecnica: sequencia.ordenada
    descricao: "na mesma conta: login → favorecido novo (ou pedido de aumento de limite) → um ou mais Pix para ele, em minutos, do dispositivo de sempre"
    parametros: {passos: [{filtro: {acao: logon}}, {filtro: {acao: favorecido_cadastrado}}, {filtro: {acao: transacao}}], chave: usuario, janela_s: 1800}
    benignos: ["pagamento de compra grande a favorecido novo (carro, imóvel, sinal de serviço)", "transferência para conta do próprio titular em outra instituição", "cliente PJ ou empresário pagando fornecedor novo"]
  - id: receita.pix-fora-do-perfil
    tecnica: estatistica.baseline-robusto
    descricao: "soma de Pix enviados pela conta, por hora, acima do desvio robusto do próprio cliente"
    parametros: {entidade: usuario, metrica: valor, bucket_s: 3600, direcao: acima}
    benignos: ["data de pagamento de salário, aluguel ou 13º", "resgate de investimento para compra planejada"]
verificacao: nao-verificado
ids_conferidos: "ATT&CK em kb:attack-enterprise@2026-11-04 e kb:attack-mobile@2026-11-03"
fontes:
  - {url: "https://www.gov.br/mj/pt-br/assuntos/alianca-nacional-de-combate-a-fraudes-bancarias-digitais/glossario_final_iniciativa_1-8_v10.pdf", lido_em: "2026-11-28"}
  - {url: "https://www.gov.br/mj/pt-br/assuntos/sua-protecao/lavagem-de-dinheiro/enccla/acoes-enccla/arquivos-enccla-2025/e2025a01-acao-1-enccla-2025-produto-1.pdf", lido_em: "2026-11-28"}
  - {url: "https://www.bcb.gov.br/estabilidadefinanceira/exibenormativo?tipo=Resolução%20BCB&numero=1", lido_em: "2026-11-28"}
  - {url: "https://www.bcb.gov.br/estabilidadefinanceira/exibenormativo?tipo=Resolução%20BCB&numero=142", lido_em: "2026-11-28"}
  - {url: "https://www.bcb.gov.br/estabilidadefinanceira/exibenormativo?tipo=Resolução%20BCB&numero=403", lido_em: "2026-11-28"}
  - {url: "https://www.bcb.gov.br/content/estabilidadefinanceira/pix/Guia_MED.pdf", lido_em: "2026-11-28"}
  - {url: "https://agenciabrasil.ebc.com.br/economia/noticia/2024-01/como-evitar-cair-em-golpes-bancarios", lido_em: "2026-11-28"}
  - {url: "https://attack.mitre.org/techniques/T1566/004/", lido_em: "2026-11-28", via: "kb:attack-enterprise:T1566.004@2026-11-04"}
revisar_em: "2027-05-28"
---
# Golpe do Pix por engenharia social

## Pergunta de hunt
O Pix que o cliente contesta (ou um padrão em muitos clientes) foi feito pelo próprio cliente sob instrução de alguém que se passou pelo banco (central falsa, falso funcionário, falso suporte), e onde estão o contato, o favorecido e a infraestrutura do golpe?

O que distingue este golpe: o cliente é quem autentica e confirma, no dispositivo e na rede de sempre. Controles por dispositivo (Res. BCB 403/2024: Pix de pessoa natural por dispositivo previamente cadastrado) não o barram. O sinal está na sequência, no favorecido e no contexto do contato, não no login.

## Hipóteses (ABLE)
- **Principal:** quadrilha (A) liga, manda SMS ou WhatsApp se passando pela central do banco, muitas vezes com número mascarado, e alega compra suspeita, conta irregular ou "conta segura" (B). O cliente então faz Pix, resgata investimento, contrata crédito pré-aprovado ou pede aumento de limite no app próprio (L). Isso aparece como sessão do dispositivo habitual com favorecido novo, valores fora do perfil e vários Pix em sequência curta, às vezes logo depois de aumento de limite ou de crédito contratado, e reclamação no SAC pouco depois (E).
- **Alternativa benigna:** compra grande legítima a favorecido novo; transferência entre contas do mesmo titular; PJ pagando fornecedor; cliente que de fato pediu aumento de limite para uma compra planejada.
- **Nula:** favorecido com histórico na conta, valor no perfil, sem reclamação nem marcação de fraude.
- **Concorrente técnica:** mão fantasma (cartão `mao-fantasma`): o golpista opera o aparelho em vez de só instruir. A predição que separa as duas é a telemetria de sessão (acesso remoto, Acessibilidade, cadência de toque).

## Observáveis por fonte (campos normalizados)
- **App próprio e internet banking (classe `app` e `autenticacao`; mapa do caso como o fixture da skill):** `usuario` (cliente, pseudonimizado), `host` (ID do dispositivo), `src_ip`, `app.nome` (canal), `usuario.alvo` (favorecido), `acao` `logon`, `favorecido_cadastrado` e `transacao`. Valor, tipo de chave Pix e "chamada telefônica ativa durante a sessão" (se o SDK do app coleta) ficam no `nativo`.
- **Back-end de pagamentos:** pedido de aumento de limite (e o efetivo, que pela Res. BCB 142 só vale depois de no mínimo 24 h nos canais eletrônicos), contratação de crédito, resgate de aplicação, Pix agendado ou fracionado, horário (limite noturno de R$ 1.000 entre pessoas naturais, Res. BCB 142 art. 2º).
- **DICT e MED:** marcação de fraude da chave ou do recebedor e notificação de infração (Guia MED). A conta recebedora é o pivô para o cartão `conta-mula`.
- **SAC e antifraude (fora do SIEM):** hora em que o cliente diz ter sido contatado, número que ligou, roteiro relatado. Registre como `evidencia` interna, nunca como fato do log.
- **Externas:** número de telefone ou perfil de WhatsApp usado; domínio ou página "de atendimento" citada pelo cliente (cartão `phishing-de-marca`).

## Técnicas e receitas
`receita.pix-induzido` reconstrói a sequência (C8). `raridade.first-seen` do favorecido na conta. `receita.pix-fora-do-perfil` mostra o valor contra o próprio cliente. `temporal.perfil-horario` testa se a sessão é fora do hábito. `raridade.prevalencia` do favorecido em outras contas pagadoras mede campanha (C3): muitos clientes pagando o mesmo recebedor é campanha, não azar. O lado externo (número, domínio) vai a `cti-investigation` e `dork-threat-hunt` (C10).

## Armadilhas e benignos
- Procurar "dispositivo novo" → no golpe induzido o cliente usa o próprio aparelho → zero sequências com dispositivo novo não descarta o golpe: use favorecido novo + valor + sequência.
- Tratar a reclamação como prova → o relato do cliente é evidência de outra natureza e pode errar a hora → anote a hora relatada e ancore no log; afirmação Provável, não Confirmada, até o elo.
- Ligar o número da central falsa à conta por narrativa → número mascarado não identifica o autor → o elo observável é o favorecido (e a marcação no DICT), não o número.
- Concluir "golpe" por valor alto → compra grande é o benigno mais comum → exija favorecido sem histórico **e** sequência curta **e** alternativa testada (titularidade do favorecido, contato do SAC).

## Lacunas típicas
Telemetria de sessão do app (chamada ativa, tempo por tela) fora do export; dados do favorecido em outra instituição só via DICT/MED; relato do SAC fora do SIEM e sem hora precisa; limite noturno e aumento de limite em sistema separado do log de transação.

## Referências
Aliança Nacional de Combate a Fraudes Bancárias Digitais (MJSP/Febraban), Glossário de Tipologias de Fraudes e Golpes Digitais, out/2025 ("Falsa Central": falsa central de atendimento, golpe do falso suporte); ENCCLA 2025, Ação 01, Produto I (falsa central como principal modalidade; spoofing de bina e VoIP); BCB, Regulamento do Pix (Res. BCB 1/2020, MED nos arts. 41-B e 41-C), Res. BCB 142/2021 (limite noturno e prazo de aumento de limite), Res. BCB 403/2024 (dispositivo cadastrado), Guia MED; Agência Brasil, 20/01/2024 (falso funcionário segundo a Febraban); ATT&CK T1566.004, T1598.004, T1684.001, T1657 (`kbctl tecnica T1684.001`).
