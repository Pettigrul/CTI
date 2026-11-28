---
id: tunelamento-dns
titulo: "Tunelamento DNS"
versao: "1"
capacidades: [C1, C3]
attack: [T1071.004, T1572, T1048.003]
analiticas: [estatistica.stacking, raridade.prevalencia, temporal.periodicidade]
fronteira: [interna]
receitas:
  - id: receita.tunel-dns
    tecnica: estatistica.stacking
    descricao: "domínio pai com muitos subdomínios únicos, longos e de alta entropia, consultado por poucos hosts"
    parametros: {filtro: {classe: dns, acao: consulta}, chave: ["dominio registrável"], metrica: "count_distinct(subdominio), comprimento médio, entropia", janela: "1h"}
    benignos: ["antivírus e reputação por DNS (consultas codificadas)", "CDNs e telemetria com subdomínio único", "serviços anti-spam (DNSBL)"]
verificacao: nao-verificado
ids_conferidos: "ATT&CK em kb:attack-enterprise@2026-11-04"
fontes:
  - {url: "https://attack.mitre.org/techniques/T1071/004/", lido_em: "2026-11-27", via: "kb:attack-enterprise:T1071.004@2026-11-04"}
  - {url: "https://attack.mitre.org/techniques/T1572/", lido_em: "2026-11-27", via: "kb:attack-enterprise:T1572@2026-11-04"}
revisar_em: "2027-05-27"
---
# Tunelamento DNS

## Pergunta de hunt
Algum host envia ou recebe dados codificados em consultas DNS (muitos subdomínios únicos e longos sob o mesmo domínio, registros TXT/NULL incomuns)?

## Hipóteses (ABLE)
- **Principal:** ator (A) usa DNS como canal de C2 ou exfiltração (B) a partir de hosts internos (L); aparece como volume alto de subdomínios únicos de alta entropia sob um domínio raro, com tipos TXT/NULL/CNAME (E).
- **Alternativa benigna:** produto de segurança ou CDN que codifica dado no nome.
- **Nula:** domínio prevalente, subdomínios de baixa entropia.

## Observáveis por fonte (campos normalizados)
- **DNS do resolvedor, Zeek dns, Sysmon 22 (classe `dns`):** `host`/`src_ip`, `dominio` (nome consultado), tipo de registro e resposta no `nativo`, `processo.caminho` (Sysmon 22).
- **Volume:** bytes de consulta por host e por domínio pai; razão NXDOMAIN.

## Técnicas e receitas
`receita.tunel-dns`; prevalência do domínio pai na população; periodicidade das consultas.

## Armadilhas e benignos
- Calcular entropia sobre o FQDN inteiro → o domínio pai dilui o sinal → separar o rótulo à esquerda do domínio registrável.
- Produtos de segurança fazem consultas parecidas → manter lista de domínios conhecidos como benignos (known-benign) com fonte.
- Só o resolvedor central → o host real some atrás do encaminhador → usar Sysmon 22 ou o log do resolvedor interno.

## Lacunas típicas
Resolvedor sem log de consulta; DoH/DoT direto do navegador; resposta (TXT) não registrada.

## Referências
ATT&CK T1071.004, T1572, T1048.003 (`kbctl tecnica T1071.004`).
