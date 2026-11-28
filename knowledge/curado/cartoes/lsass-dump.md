---
id: lsass-dump
titulo: "Dump de credenciais do LSASS"
versao: "1"
capacidades: [C1, C3, C8]
attack: [T1003.001, T1003]
analiticas: [raridade.prevalencia, estatistica.stacking, correlacao.mecanismo, sequencia.ordenada]
fronteira: [interna]
receitas:
  - id: receita.lsass-acesso
    tecnica: raridade.prevalencia
    descricao: "processo que abre handle ao lsass.exe com direito de leitura de memória, raro na população"
    parametros: {filtro: {classe: processo, acao: process_access}, nativo: {TargetImage: "lsass.exe", GrantedAccess: "leitura de memória"}, valor: [processo.caminho], populacao: inventario}
    benignos: ["EDR e antivírus", "agentes de monitoração e de backup", "WerFault em crash do LSASS"]
verificacao: nao-verificado
ids_conferidos: "ATT&CK em kb:attack-enterprise@2026-11-04"
fontes:
  - {url: "https://attack.mitre.org/techniques/T1003/001/", lido_em: "2026-11-27", via: "kb:attack-enterprise:T1003.001@2026-11-04"}
  - {url: "https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon", lido_em: null}
  - {url: "https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection", lido_em: null}
revisar_em: "2027-05-27"
---
# Dump de credenciais do LSASS

## Pergunta de hunt
Algum processo fora da lista de agentes conhecidos leu a memória do LSASS ou gravou um dump dele na janela?

## Hipóteses (ABLE)
- **Principal:** ator com privilégio local (A) extrai credenciais da memória do LSASS (B) num host (L); aparece como acesso com direitos de leitura (Sysmon 10), `rundll32 comsvcs.dll MiniDump`, `procdump -ma lsass` ou arquivo `.dmp` novo (E).
- **Alternativa benigna:** EDR, AV, WerFault ou ferramenta de suporte.
- **Nula:** só processos prevalentes e assinados acessam o LSASS.

## Observáveis por fonte (campos normalizados)
- **Sysmon 10 (classe `processo`, acao `process_access`):** processo de origem (`processo.caminho`), alvo `lsass.exe`, direitos concedidos (máscara de acesso no `nativo`), pilha de chamadas.
- **Sysmon 1 / 4688:** `processo.linha_comando` com `comsvcs.dll`, `MiniDump`, `procdump`, `-ma`, `sekurlsa`.
- **Sysmon 11 (classe `arquivo`):** `arquivo.caminho` terminando em `.dmp` criado por processo não esperado.
- **Depois:** uso das credenciais (movimento lateral, cartão `movimento-lateral`).

## Técnicas e receitas
`receita.lsass-acesso`; stacking de processo de origem × máscara; `correlacao.mecanismo` por `processo.guid` entre acesso, criação de dump e saída de rede.

## Armadilhas e benignos
- Filtrar só por nome do binário → ferramenta renomeada passa → usar caminho, hash e assinatura, não o nome.
- Sysmon 10 sem filtro → volume enorme de acessos benignos → excluir por caminho assinado conhecido e manter a máscara de leitura de memória.
- LSA Protection (RunAsPPL) ligado → acesso falha (evento de falha, não de sucesso) → registrar a tentativa como `tentativa-contida`.

## Lacunas típicas
Sysmon sem regra para ProcessAccess no LSASS; EDR que não exporta o evento; Credential Guard sem registro de estado.

## Referências
ATT&CK T1003.001 (`kbctl tecnica T1003.001`); Sysmon (Event ID 10); Microsoft, proteção adicional da LSA.
