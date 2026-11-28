---
id: powershell-abuso
titulo: "Abuso de PowerShell"
versao: "1"
capacidades: [C1, C2, C3]
attack: [T1059.001, T1027.010, T1105, T1140, T1620]
analiticas: [estatistica.stacking, raridade.prevalencia, raridade.first-seen, correlacao.mecanismo]
fronteira: [interna]
receitas:
  - id: receita.powershell-raro
    tecnica: raridade.prevalencia
    descricao: "linha de comando PowerShell (normalizada) rara na população de hosts, com pai incomum"
    parametros: {filtro: {classe: processo, acao: process_start, processo.nome: powershell.exe}, valor: [processo.pai_nome, "processo.linha_comando normalizada"], populacao: inventario}
    benignos: ["SCCM/Intune e scripts de logon", "ferramentas de administração (RMM) e agentes de backup", "instaladores que chamam PowerShell com -EncodedCommand"]
verificacao: nao-verificado
ids_conferidos: "ATT&CK em kb:attack-enterprise@2026-11-04"
fontes:
  - {url: "https://attack.mitre.org/techniques/T1059/001/", lido_em: "2026-11-27", via: "kb:attack-enterprise:T1059.001@2026-11-04"}
  - {url: "https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows", lido_em: null}
revisar_em: "2027-05-27"
---
# Abuso de PowerShell

## Pergunta de hunt
Há execução de PowerShell com codificação, download, carga em memória ou pai incomum que não se explica pelas ferramentas de gestão do ambiente?

## Hipóteses (ABLE)
- **Principal:** ator com execução no host (A) usa PowerShell para baixar e rodar carga em memória (B) em estações ou servidores (L); aparece como `-enc`/`-w hidden`/`IEX`/`DownloadString` em 4104 ou na linha de comando, filho de Office, navegador ou WMI (E).
- **Alternativa benigna:** ferramenta de gestão ou instalador com o mesmo padrão.
- **Nula:** linha de comando prevalente na população, com pai de gestão conhecido.

## Observáveis por fonte (campos normalizados)
- **Sysmon 1 / 4688 (classe `processo`):** `processo.nome`, `processo.linha_comando`, `processo.pai_nome`, `processo.pai_linha_comando`, `usuario`, `host`, `processo.guid`.
- **PowerShell 4104 (Script Block) e 4103 (Module):** texto do bloco decodificado (vem como dado não confiável; leia por `ev_ref`).
- **Sysmon 3 / proxy (classe `rede`/`http`):** conexão de saída do mesmo `processo.guid` logo após o início.
- **Sysmon 7 (image_load):** `System.Management.Automation.dll` em processo que não é PowerShell (PowerShell sem powershell.exe).

## Técnicas e receitas
`receita.powershell-raro`; stacking de pai × filho; `raridade.first-seen` da linha de comando por host; `correlacao.mecanismo` por `processo.guid` para ligar processo, rede e arquivo.

## Armadilhas e benignos
- Procurar só `powershell.exe` → `pwsh.exe` e hospedeiros de runspace escapam → incluir `pwsh.exe` e o image_load da DLL.
- Comparar linha de comando bruta → GUIDs e caminhos temporários tornam tudo único → normalizar antes do stacking.
- Sem 4104 habilitado → conteúdo do script invisível → `lacuna` `sem-fonte`, e não "nada encontrado".

## Lacunas típicas
Script Block Logging desligado; 4688 sem linha de comando; Constrained Language Mode não registrado; servidores fora do EDR.

## Referências
ATT&CK T1059.001 (`kbctl tecnica T1059.001`); Microsoft, about_Logging_Windows.
