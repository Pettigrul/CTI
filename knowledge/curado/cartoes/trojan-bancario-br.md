---
id: trojan-bancario-br
titulo: "Fraude bancária por trojan brasileiro (Grandoreiro, Mekotio, Casbaneiro e afins)"
versao: "1"
capacidades: [C1, C3, C4, C9]
attack: [T1566.002, T1204.002, T1218.007, T1027.001, T1574.001, T1547.001, T1185, T1056.002, T1113, T1115, T1555.003, T1102.001, T1568.002, T1614.001]
analiticas: [raridade.prevalencia, raridade.first-seen, correlacao.mecanismo, sequencia.ordenada]
fronteira: [canal-cliente, interna]
receitas:
  - id: receita.cadeia-trojan-br
    tecnica: sequencia.ordenada
    descricao: "clique ou anexo → msiexec/script baixando pacote → binário novo em AppData → Run key → conexão a destino raro"
    parametros: {passos: [{classe: processo, processo.nome: [msiexec.exe, wscript.exe, mshta.exe]}, {classe: arquivo, acao: criado}, {classe: registro, acao: valor_definido}, {classe: rede, acao: conexao}], chave: host, janela: "30m"}
    benignos: ["instalação legítima por MSI de software corporativo", "módulo de segurança bancária (plugin do internet banking) instalado pelo cliente"]
verificacao: nao-verificado
ids_conferidos: "ATT&CK em kb:attack-enterprise@2026-11-04; famílias em knowledge/curado/ameacas/"
fontes:
  - {url: "https://attack.mitre.org/software/S0531/", lido_em: "2026-11-27", via: "kb:attack-enterprise:S0531@2026-11-04"}
  - {url: "https://attack.mitre.org/software/S0455/", lido_em: "2026-11-27", via: "kb:attack-enterprise:S0455@2026-11-04"}
  - {url: "https://securelist.com/the-tetrade-brazilian-banking-malware/97779/", lido_em: null}
  - {url: "https://www.welivesecurity.com/2020/08/13/mekotio-these-arent-the-security-updates-youre-looking-for/", lido_em: null}
revisar_em: "2027-05-27"
---
# Fraude bancária por trojan brasileiro

## Pergunta de hunt
Há sinais, nas estações próprias ou no canal do cliente, da cadeia típica dos trojans bancários latino-americanos (instalação por MSI ou script, binário inflado, side-loading, persistência em Run key, janela falsa sobre o banco, troca de clipboard, C2 por dead drop ou DGA)?

## Hipóteses (ABLE)
- **Principal (interna):** operador de MaaS (A) instala trojan (B) em estação de funcionário (L); aparece como `msiexec`/`wscript` baixando pacote, binário novo em `AppData`, Run key e conexão a destino raro (E).
- **Principal (canal-cliente):** o trojan na máquina do cliente (A) sequestra a sessão do internet banking (B) no canal digital (L); aparece como sessão com dispositivo e origem do cliente, mas com navegação e transação fora do perfil, sobreposição de tela ou troca de destino de PIX/boleto (E).
- **Alternativa benigna:** instalação legítima de software ou do módulo de segurança do banco; cliente usando dispositivo novo.
- **Nula:** cadeia incompleta sem binário novo nem persistência.

## Observáveis por fonte (campos normalizados)
- **EDR/Sysmon (interna):** `processo.nome` (`msiexec.exe`, `wscript.exe`, `mshta.exe`, `rundll32.exe`), `processo.linha_comando` com URL, `arquivo.caminho` em `AppData` com tamanho anômalo, `registro.chave` Run, image_load de DLL não assinada por executável assinado.
- **Proxy/DNS:** `dominio` gerado (DGA), acesso a serviço legítimo como dead drop antes do C2.
- **Canal digital (antifraude, log do app; classe `app`):** `app.nome`, `usuario`, `src_ip`, `user_agent`, identificador de dispositivo e de sessão no `nativo`, `acao` `transacao`, valor e destino; mudança de destino entre a tela e a confirmação.

## Técnicas e receitas
`receita.cadeia-trojan-br` (com `correlacao.mecanismo` por `processo.guid` para a cadeia ser causal e não só temporal); `raridade.prevalencia` do binário; `raridade.first-seen` do dispositivo do cliente. Para pacote por família: `kbctl ameaca grandoreiro`, `casbaneiro`, `astaroth`, `mispadu`.

## Armadilhas e benignos
- Varrer só IOC de relatório → as famílias trocam infraestrutura e hash a cada campanha → caçar o comportamento (C1) e usar IOC só como varredura (C5).
- Binário inflado (centenas de MB) é descartado por EDR e sandbox por tamanho → olhar o tamanho como sinal, não como erro de coleta.
- Mekotio não tem entrada no ATT&CK compilado → não inventar TTP; usar o relatório público e marcar `nao-verificado`.

## Lacunas típicas
Sem telemetria da máquina do cliente (só do canal); logs do antifraude fora do SIEM; amostra interna que não pode ir a sandbox público sem confirmação.

## Referências
ATT&CK S0531, S0455, S0373, S1122 (`kbctl ameaca grandoreiro`); Kaspersky, The Tetrade; ESET, Mekotio.
