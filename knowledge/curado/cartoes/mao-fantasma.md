---
id: mao-fantasma
titulo: "Mão fantasma (acesso remoto ao dispositivo do cliente: app de suporte remoto ou trojan com Acessibilidade e overlay)"
versao: "1"
capacidades: [C8, C1, C3, C12, C10]
attack: [T1663, T1453, T1516, T1417.002, T1513, T1628.002, T1655.001, T1660, T1219.002, T1684.001, T1657]
analiticas: [sequencia.ordenada, raridade.first-seen, raridade.prevalencia, comparacao.grupo-pares, temporal.perfil-horario]
fronteira: [canal-cliente, externa]
receitas:
  - id: receita.sessao-remota-pix
    tecnica: sequencia.ordenada
    descricao: "na mesma conta e no mesmo dispositivo: sinal de acesso remoto ou de serviço de Acessibilidade de terceiro → favorecido novo ou troca de chave → Pix, em minutos"
    parametros: {passos: [{filtro: {acao: sinal_acesso_remoto}}, {filtro: {acao: favorecido_cadastrado}}, {filtro: {acao: transacao}}], chave: host, janela_s: 1800}
    benignos: ["cliente com app de assistência ou leitor de tela legítimo", "familiar dando suporte remoto a idoso", "aparelho corporativo gerenciado (MDM) com app de controle remoto"]
  - id: receita.app-remoto-raro
    tecnica: raridade.prevalencia
    descricao: "pacote com Acessibilidade ou acesso remoto ativo raro na base de clientes do app (fora da lista de assistivos conhecidos)"
    parametros: {valor: app.nome, entidade: host, limiar: 0.01}
    benignos: ["gerenciador de senhas e apps de automação que usam Acessibilidade", "assistivos de fabricante"]
verificacao: nao-verificado
ids_conferidos: "ATT&CK em kb:attack-mobile@2026-11-03 e kb:attack-enterprise@2026-11-04; BRATA = kb:attack-mobile:S1094"
fontes:
  - {url: "https://www.gov.br/mj/pt-br/assuntos/alianca-nacional-de-combate-a-fraudes-bancarias-digitais/glossario_final_iniciativa_1-8_v10.pdf", lido_em: "2026-11-28"}
  - {url: "https://www.gov.br/mj/pt-br/assuntos/sua-protecao/lavagem-de-dinheiro/enccla/acoes-enccla/arquivos-enccla-2025/e2025a01-acao-1-enccla-2025-produto-1.pdf", lido_em: "2026-11-28"}
  - {url: "https://www.cleafy.com/cleafy-labs/pixpirate-a-new-brazilian-banking-trojan", lido_em: "2026-11-28"}
  - {url: "https://www.ibm.com/think/insights/pixpirate-brazilian-financial-malware", lido_em: "2026-11-28"}
  - {url: "https://research.checkpoint.com/2021/pixstealer-a-new-wave-of-android-banking-trojans-abusing-accessibility-services/", lido_em: "2026-11-28"}
  - {url: "https://www.threatfabric.com/blogs/double-trouble-in-latam", lido_em: "2026-11-28"}
  - {url: "https://cyble.com/blog/pixbankbot-new-ats-based-malware-poses-threat-to-the-brazilian-banking-sector/", lido_em: "2026-11-28"}
  - {url: "https://zimperium.com/blog/pixrevolution-the-agent-operated-android-trojan-hijacking-brazils-pix-payments-in-real-time", lido_em: "2026-11-28"}
  - {url: "https://securelist.com/spying-android-rat-from-brazil-brata/92775/", lido_em: "2026-11-28"}
  - {url: "https://attack.mitre.org/software/S1094/", lido_em: "2026-11-28", via: "kb:attack-mobile:S1094@2026-11-03"}
revisar_em: "2027-05-28"
---
# Mão fantasma (acesso remoto ao dispositivo do cliente)

## Pergunta de hunt
A transação contestada foi feita no aparelho do cliente, mas por outra mão: por app de acesso remoto instalado a pedido do golpista (AnyDesk, RustDesk, TeamViewer e afins) ou por trojan Android que abusa da Acessibilidade para injetar toques, cobrir a tela com overlay e fazer o Pix sozinho (ATS)? Quantos outros clientes têm o mesmo sinal?

O dispositivo e o IP são os de sempre. A Check Point diz isso do PixStealer: ele roda no aparelho que já passou pela identificação. Login, dispositivo novo e IP não discriminam. O que discrimina é a telemetria de sessão do app (RASP/SDK), quando existe.

## Hipóteses (ABLE)
- **Principal (remoto assistido):** golpista de falsa central ou falso suporte (A) induz o cliente a instalar app de acesso remoto (B) e opera o app do banco no celular ou no computador do cliente (L). Isso aparece como sinal de compartilhamento de tela ou de app remoto ativo durante a sessão, navegação direta para Pix e favorecido novo, e a sessão no dispositivo habitual (E).
- **Principal (trojan com ATS):** família como PixPirate, BrasDex, GoatRAT, PixBankBot, PixStealer, BRATA ou PixRevolution (A), entregue por link de SMS ou WhatsApp ou por dropper com nome de app conhecido (B), usa Acessibilidade e overlay ("sincronizando", "aguarde") para fazer o Pix ou trocar a chave de um Pix legítimo (L). Isso aparece como Pix sem cadência humana (campos preenchidos em milissegundos, tempo entre telas constante), em horário em que o cliente não costuma usar o app, com o favorecido trocado entre a tela e a confirmação e o app com serviço de Acessibilidade de terceiro ativo (E).
- **Alternativa benigna:** assistivo legítimo (leitor de tela, gerenciador de senhas, automação), suporte remoto dado por familiar, MDM corporativo, gravador de tela.
- **Nula:** sessão com cadência humana, sem sinal de remoto nem de Acessibilidade de terceiro, favorecido com histórico.

## Observáveis por fonte (campos normalizados)
- **SDK ou RASP do app próprio (classe `app`; nomes de ação definidos no mapa do caso):** ação `sinal_acesso_remoto` (compartilhamento de tela/MediaProjection, app remoto em execução, overlay `SYSTEM_ALERT_WINDOW` ativo), serviço de Acessibilidade habilitado por pacote que não é do sistema, app instalado fora da loja, root/emulador. O pacote vai em `app.nome` ou no `nativo`, e o dispositivo em `host`.
- **Telemetria comportamental da sessão:** tempo por tela, intervalo entre toques, ausência de eventos de toque com digitação presente, ordem de navegação. Costuma estar em produto separado (biometria comportamental), fora do SIEM.
- **Back-end de pagamentos:** `usuario`, `usuario.alvo` (favorecido), valor, chave de destino mostrada contra a efetivada, horário; Pix com quase todo o saldo (ATS do PixPirate, segundo a Cleafy).
- **Estação do cliente (internet banking no desktop):** user agent, sessão com software de acesso remoto (T1219.002); a máquina do cliente não é telemetria própria.
- **Externas:** APK, dropper, domínio de distribuição e C2 (cartão `phishing-de-marca`, `cti-investigation`; amostra de cliente só vai a sandbox público com confirmação).

## Técnicas e receitas
`receita.sessao-remota-pix` reconstrói a sequência (C8; a chave é o dispositivo, porque é ele que está sob controle). `receita.app-remoto-raro` mede a prevalência do pacote suspeito na base (C3). `raridade.first-seen` do pacote com Acessibilidade no dispositivo. `comparacao.grupo-pares` compara a cadência da sessão contra outros clientes do mesmo modelo de aparelho e versão do app. `temporal.perfil-horario` testa Pix em horário fora do hábito. Família e TTPs pelo ATT&CK: `kbctl tecnica T1516` e BRATA (S1094).

## Armadilhas e benignos
- Concluir "foi o cliente" porque dispositivo e IP são os habituais → é exatamente o que a mão fantasma produz → sem telemetria de sessão, registre lacuna (C12), nunca "não houve acesso remoto".
- Todo app com Acessibilidade vira malware → gerenciadores de senha, assistivos e automação usam a mesma API → compare com a lista de assistivos conhecidos e com a prevalência na base.
- Contar só a família do relatório → as famílias trocam pacote, nome e C2 entre versões (PixPirate escondeu o ícone, segundo a IBM) → cace o comportamento (Acessibilidade de terceiro + Pix sem cadência humana) e use os IOCs só para varredura (C5).
- Ler o overlay como erro do app → a tela "aguarde"/"sincronizando" é o disfarce do ATS → o relato do cliente de "tela travada" durante o Pix é sinal, não ruído.

## Lacunas típicas
SDK do app sem coleta de Acessibilidade, overlay ou compartilhamento de tela; biometria comportamental em produto fora do SIEM; iOS sem os mesmos sinais; sem amostra do APK; máquina do cliente fora da telemetria própria.

## Referências
MJSP/Febraban, Glossário de Tipologias, out/2025 ("Mão Fantasma – Acesso Remoto ao Dispositivo"); ENCCLA 2025, Ação 01, Produto I (falso técnico de TI, AnyDesk e RustDesk); Cleafy, PixPirate (03/02/2023); IBM, PixPirate; Check Point Research, PixStealer (29/09/2021); ThreatFabric, BrasDex (15/12/2022); Cyble, PixBankBot (30/05/2023); Zimperium, PixRevolution (11/03/2026); Kaspersky Securelist, BRATA (29/08/2019); ATT&CK Mobile S1094 BRATA, T1663, T1453, T1516, T1417.002 (`kbctl tecnica T1663`).
