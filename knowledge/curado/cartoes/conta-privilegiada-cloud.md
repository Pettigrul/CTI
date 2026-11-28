---
id: conta-privilegiada-cloud
titulo: "Abuso de conta privilegiada em cloud"
versao: "1"
capacidades: [C1, C3, C8, C15]
attack: [T1078.004, T1098.001, T1098.003, T1136.003, T1530, T1685.002, T1528]
analiticas: [raridade.first-seen, temporal.perfil-horario, sequencia.ordenada, comparacao.grupo-pares]
fronteira: [interna]
receitas:
  - id: receita.privilegio-cloud
    tecnica: sequencia.ordenada
    descricao: "login de origem nova seguido de criação de chave, concessão de privilégio ou desligamento de log pelo mesmo principal"
    parametros: {passos: [{classe: cloud, acao: console_login}, {classe: cloud, acao: [chave_criada, papel_assumido]}, {classe: identidade, acao: privilegio_concedido}], chave: cloud.conta, janela: "2h"}
    benignos: ["pipeline de IaC (Terraform) rodando com conta de serviço", "break-glass usado em incidente registrado", "rotação programada de chaves"]
verificacao: nao-verificado
ids_conferidos: "ATT&CK em kb:attack-enterprise@2026-11-04"
fontes:
  - {url: "https://attack.mitre.org/techniques/T1078/004/", lido_em: "2026-11-27", via: "kb:attack-enterprise:T1078.004@2026-11-04"}
  - {url: "https://attack.mitre.org/techniques/T1098/001/", lido_em: "2026-11-27", via: "kb:attack-enterprise:T1098.001@2026-11-04"}
  - {url: "https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html", lido_em: null}
revisar_em: "2027-05-27"
---
# Abuso de conta privilegiada em cloud

## Pergunta de hunt
Algum principal privilegiado (humano, serviço ou papel) fez login ou chamada de API de origem nova e, em seguida, criou credencial, concedeu privilégio, criou conta, leu dados em massa ou desligou log?

## Hipóteses (ABLE)
- **Principal:** ator com credencial de cloud (A) escala e persiste (B) na conta AWS/Azure/GCP (L); aparece como `ConsoleLogin`/sign-in novo, `CreateAccessKey`, `AttachUserPolicy`/atribuição de papel, `CreateUser`, `StopLogging`/alteração de diagnóstico (E).
- **Alternativa benigna:** automação de IaC ou administrador em mudança aprovada.
- **Nula:** ações dentro do perfil do principal e da janela de mudança.

## Observáveis por fonte (campos normalizados)
- **CloudTrail, Azure Activity/Entra audit, GCP Audit (classe `cloud`/`identidade`):** `cloud.conta`, `usuario` (ARN, UPN, e-mail do principal), `cloud.servico`, `cloud.operacao`, `cloud.regiao`, `src_ip`, `user_agent`, `resultado`.
- **Sequência a procurar:** login → `papel_assumido` → `chave_criada` → `privilegio_concedido` → leitura de bucket/blob (`GetObject` em massa) ou `StopLogging`.

## Técnicas e receitas
`receita.privilegio-cloud`; `raridade.first-seen` de `src_ip`, ASN, região e `user_agent` por principal; perfil de horário; grupo de pares das contas de serviço.

## Armadilhas e benignos
- Tratar `AssumeRole` como login humano → a cadeia de papéis esconde o principal de origem → seguir `sourceIdentity`/sessão até o principal inicial.
- Eventos de leitura (data events) desligados → leitura em massa invisível → `lacuna` `sem-fonte` no subescopo de dados.
- Região não usada sem log → atividade lá não aparece → conferir trilha multi-região.

## Lacunas típicas
Data events do S3/Blob desligados; trilha só numa região; logs do Entra com retenção curta; contas fora da organização.

## Referências
ATT&CK T1078.004, T1098.001, T1098.003, T1136.003, T1530, T1685.002 (`kbctl tecnica T1078.004`); AWS CloudTrail record contents.
