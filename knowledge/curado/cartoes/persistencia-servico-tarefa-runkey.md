---
id: persistencia-servico-tarefa-runkey
titulo: "Persistência por serviço, tarefa agendada e Run key"
versao: "1"
capacidades: [C1, C2, C3, C15]
attack: [T1543.003, T1053.005, T1547.001, T1547.009, T1112]
analiticas: [raridade.prevalencia, raridade.first-seen, estatistica.stacking]
fronteira: [interna]
receitas:
  - id: receita.autorun-raro
    tecnica: raridade.prevalencia
    descricao: "entrada de autorun (serviço, tarefa, Run key, Startup) cujo binário é raro na população e mora em caminho gravável pelo usuário"
    parametros: {filtro: {classe: [registro, processo, arquivo]}, valor: [registro.valor, arquivo.caminho], populacao: inventario}
    benignos: ["atualizadores de navegador e de software (Google, Adobe, Teams) em AppData", "agentes corporativos recém-implantados", "tarefas de GPO"]
verificacao: nao-verificado
ids_conferidos: "ATT&CK em kb:attack-enterprise@2026-11-04"
fontes:
  - {url: "https://attack.mitre.org/techniques/T1547/001/", lido_em: "2026-11-27", via: "kb:attack-enterprise:T1547.001@2026-11-04"}
  - {url: "https://attack.mitre.org/techniques/T1053/005/", lido_em: "2026-11-27", via: "kb:attack-enterprise:T1053.005@2026-11-04"}
  - {url: "https://attack.mitre.org/techniques/T1543/003/", lido_em: "2026-11-27", via: "kb:attack-enterprise:T1543.003@2026-11-04"}
revisar_em: "2027-05-27"
---
# Persistência por serviço, tarefa agendada e Run key

## Pergunta de hunt
Algum host ganhou autorun novo (serviço, tarefa, Run/RunOnce, atalho em Startup) apontando para binário raro, não assinado ou em diretório gravável pelo usuário?

## Hipóteses (ABLE)
- **Principal:** malware ou operador (A) garante execução no boot ou logon (B) em estações (L); aparece como 4698/Sysmon 13/7045 com caminho em `AppData`, `ProgramData`, `Temp` ou `Users\Public` (E).
- **Alternativa benigna:** atualizador de software legítimo instalado pelo usuário.
- **Nula:** entrada prevalente e assinada.

## Observáveis por fonte (campos normalizados)
- **Sysmon 13 / 4657 (classe `registro`):** `registro.chave` em `...\CurrentVersion\Run`, `RunOnce`, `Winlogon\Shell`; `registro.valor` com o caminho.
- **4698/4702 e `Microsoft-Windows-TaskScheduler/Operational` (classe `processo`/`registro`):** nome e ação da tarefa (XML no `nativo`).
- **7045/4697:** serviço novo, `ImagePath`, conta do serviço.
- **Sysmon 11 (classe `arquivo`):** `.lnk` em `Startup`.
- **Inventário de autoruns (osquery, EDR):** foto do estado, para diferença entre recortes.

## Técnicas e receitas
`receita.autorun-raro`; `raridade.first-seen` da entrada por host; `comparacao.diferenca-recortes` entre a foto antes e depois da janela suspeita.

## Armadilhas e benignos
- Prevalência calculada sobre "hosts vistos na janela" → superestima o raro → usar inventário como denominador.
- Atualizadores em AppData são comuns → olhar assinatura e editor, não só o caminho.
- Tarefa criada por GPO aparece em massa num dia → é mudança, não ataque → cruzar com a janela de mudança.

## Lacunas típicas
Auditoria de tarefa agendada desligada; Sysmon sem regra de Run keys; ausência de foto de autoruns para comparação.

## Referências
ATT&CK T1547.001, T1053.005, T1543.003 (`kbctl tecnica T1547.001`).
