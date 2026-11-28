---
id: kerberoasting
titulo: "Kerberoasting"
versao: "1"
capacidades: [C1, C3]
attack: [T1558.003, T1087.002]
analiticas: [estatistica.stacking, raridade.first-seen, comparacao.grupo-pares]
fronteira: [interna]
receitas:
  - id: receita.kerberoast
    tecnica: estatistica.stacking
    descricao: "uma conta pedindo TGS para muitos SPNs distintos com cifra RC4 em pouco tempo"
    parametros: {filtro: {classe: autenticacao, acao: tgs}, nativo: {TicketEncryptionType: "0x17"}, chave: [usuario, src_ip], metrica: "count_distinct(ServiceName)", janela: "15m"}
    benignos: ["aplicação legada que só fala RC4", "scanner de inventário de SPN autorizado"]
verificacao: nao-verificado
ids_conferidos: "ATT&CK em kb:attack-enterprise@2026-11-04"
fontes:
  - {url: "https://attack.mitre.org/techniques/T1558/003/", lido_em: "2026-11-27", via: "kb:attack-enterprise:T1558.003@2026-11-04"}
  - {url: "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769", lido_em: null}
revisar_em: "2027-05-27"
---
# Kerberoasting

## Pergunta de hunt
Alguma conta pediu tickets de serviço (TGS) para vários SPNs de contas de serviço, sobretudo com RC4, em rajada e de host incomum?

## Hipóteses (ABLE)
- **Principal:** ator com uma conta de domínio (A) pede TGS para quebrar a senha offline (B) contra o AD (L); aparece como 4769 com cifra `0x17` para muitos `ServiceName` distintos (E).
- **Alternativa benigna:** aplicação legada em RC4, ferramenta de inventário.
- **Nula:** quantidade de SPNs distintos por conta no nível do baseline.

## Observáveis por fonte (campos normalizados)
- **4769 nos DCs (classe `autenticacao`, acao `tgs`):** `usuario` (quem pede), serviço pedido (`ServiceName` no `nativo`), tipo de cifra (`TicketEncryptionType`), `src_ip`, resultado.
- **LDAP (1644 ou telemetria de EDR):** consulta por `servicePrincipalName=*` antes da rajada (T1087.002).
- **Sysmon 1:** `Rubeus`, `Invoke-Kerberoast`, `GetUserSPNs` (nomes mudam; use como reforço, não como filtro).

## Técnicas e receitas
`receita.kerberoast`; `raridade.first-seen` do par conta → SPN; grupo de pares das contas de serviço.

## Armadilhas e benignos
- Excluir contas de máquina (`$`) e o `krbtgt` antes do stacking → senão o ruído domina.
- Ambiente só com AES → o ataque usa AES e o filtro RC4 não vê → olhar a contagem de SPNs distintos sem filtrar a cifra.
- 4769 só auditado em falha → sucesso invisível → `lacuna` `sem-fonte` no subescopo.

## Lacunas típicas
Auditoria "Kerberos Service Ticket Operations" desligada em algum DC; DCs fora do SIEM; volume alto descartado na coleta.

## Referências
ATT&CK T1558.003 (`kbctl tecnica T1558.003`); Microsoft, evento 4769.
