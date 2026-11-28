---
id: movimento-lateral
titulo: "Movimento lateral por SMB, RDP, WinRM e PsExec"
versao: "1"
capacidades: [C1, C7, C8, C15]
attack: [T1021.002, T1021.001, T1021.006, T1569.002, T1570, T1550.002, T1078.002]
analiticas: [raridade.first-seen, comparacao.grupo-pares, correlacao.mecanismo, grafo.rastreio-frente, raridade.poda-hubs]
fronteira: [interna]
receitas:
  - id: receita.fan-out-lateral
    tecnica: estatistica.stacking
    descricao: "uma conta ou host de origem autenticando em muitos destinos novos em pouco tempo"
    parametros: {filtro: {classe: autenticacao, acao: logon, logon_tipo: [3, 10]}, chave: [usuario, src_ip], metrica: "count_distinct(host) com first-seen", janela: "1h"}
    benignos: ["scanner de vulnerabilidade e inventário", "contas de serviço de backup e de implantação", "administradores em janela de mudança"]
verificacao: nao-verificado
ids_conferidos: "ATT&CK em kb:attack-enterprise@2026-11-04"
fontes:
  - {url: "https://attack.mitre.org/techniques/T1021/", lido_em: "2026-11-27", via: "kb:attack-enterprise:T1021@2026-11-04"}
  - {url: "https://attack.mitre.org/techniques/T1569/002/", lido_em: "2026-11-27", via: "kb:attack-enterprise:T1569.002@2026-11-04"}
revisar_em: "2027-05-27"
---
# Movimento lateral por SMB, RDP, WinRM e PsExec

## Pergunta de hunt
Alguma conta ou host se autenticou em destinos que nunca acessou, por logon de rede (3) ou remoto interativo (10), seguido de execução remota (serviço novo, WinRM, PsExec)?

## Hipóteses (ABLE)
- **Principal:** ator com credencial válida ou hash (A) se move entre hosts (B) na rede interna (L); aparece como 4624 tipo 3/10 em destinos novos, `ADMIN$`/`C$`, serviço `PSEXESVC` ou criado por 7045, `wsmprovhost.exe` filho de WinRM (E).
- **Alternativa benigna:** ferramenta de administração, scanner, conta de serviço.
- **Nula:** pares origem → destino já vistos no baseline.

## Observáveis por fonte (campos normalizados)
- **4624/4625/4648 (classe `autenticacao`):** `usuario`, `src_ip`, `host` (destino), `logon_tipo`, `sessao`; NTLM em lugar de Kerberos onde não se espera (pass-the-hash).
- **5140/5145 (compartilhamento):** `ADMIN$`, `C$`, `IPC$`.
- **7045/4697 (classe `processo` ou `registro`):** serviço novo com binário em `ADMIN$` ou caminho temporário.
- **Sysmon 1:** `wsmprovhost.exe`, `PSEXESVC.exe`, `mstsc.exe` na origem; `processo.pai_nome` `services.exe` para o binário remoto.
- **Rede (Zeek, firewall):** `dst_porta` 445, 3389, 5985/5986, 135 entre estações.

## Técnicas e receitas
`receita.fan-out-lateral`; `raridade.first-seen` do par origem → destino; grupo de pares (estação falando com estação); `correlacao.mecanismo` por `sessao` (LogonId) entre logon e processo; `grafo.rastreio-frente` com poda de hubs para delimitar alcance (C15).

## Armadilhas e benignos
- Ligar logon e processo por horário → correlação temporal, não causal → usar o LogonId (`sessao`) como chave.
- Servidor de arquivos e controlador de domínio como hubs → explosão do grafo → `raridade.poda-hubs` com contador.
- RDP de jump server é normal → comparar com o grupo de pares, não com toda a população.

## Lacunas típicas
Estações sem auditoria de logon; firewall leste-oeste sem log; 5145 desligado (volume); NTLM sem auditoria.

## Referências
ATT&CK T1021 e subtécnicas, T1569.002, T1550.002 (`kbctl tecnica T1021.002`).
