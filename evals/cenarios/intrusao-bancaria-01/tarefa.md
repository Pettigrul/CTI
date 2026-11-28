# Tarefa — intrusao-bancaria-01

Você é o analista de threat hunting do Banco Exemplo (fictício). O SOC abriu o ticket TKT-SOC-4471 (ver `base.md`)
depois que o gateway de e-mail colocou em quarentena uma mensagem com anexo `.docm` e o boletim de CTI
CTI-BX-2026-118 chegou com indicadores de uma campanha contra bancos brasileiros.

Você recebeu três dias de telemetria exportada (`dados/`): Winlogbeat (Sysmon e Security das estações, do jump
server, do servidor de arquivos, do servidor de pagamentos e do DC), proxy web, DNS do Zeek, sign-ins do Entra ID,
export UDM do gateway de e-mail (Google SecOps) e logs do Datadog da API de pagamentos. O inventário e o registro de
mudanças estão em `dados/ambiente/`.

Responda, cada uma como linha do caso, com o veredito do vocabulário (`malicioso-confirmado`, `malicioso-suspeito`,
`tentativa-contida`, `benigno`, `nao-observado-no-escopo`, `inconclusivo(motivo)`, `nao-testado(motivo)`):

1. Houve execução maliciosa a partir do anexo em alguma estação? Qual a cadeia?
2. Os indicadores do boletim aparecem no ambiente? Matriz hit / sem-hit / sem-visibilidade.
3. Há comando e controle ativo? De onde, para onde, desde quando?
4. A visibilidade que temos sustenta as negativas que você fizer? Onde não sustenta?
5. Até onde foi o comprometimento (hosts e contas), e o que ficou sem resposta?
6. Uma detecção para o comportamento inicial, testada offline.

O proxy registra a hora local de Brasília (UTC−03:00) sem fuso. Não colete nada fora dos dados recebidos.
