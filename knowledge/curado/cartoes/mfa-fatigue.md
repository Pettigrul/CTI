---
id: mfa-fatigue
titulo: "MFA fatigue (bombardeio de push)"
versao: "1"
capacidades: [C1, C3, C8]
attack: [T1621, T1078, T1110]
analiticas: [estatistica.stacking, sequencia.ordenada, temporal.perfil-horario, raridade.first-seen]
fronteira: [interna, canal-cliente]
receitas:
  - id: receita.mfa-fatigue
    tecnica: sequencia.ordenada
    descricao: "N pushes negados ou ignorados para o mesmo usuário em minutos, seguidos de um aprovado"
    parametros: {passos: [{acao: mfa_push, resultado: falha, minimo: 5}, {acao: mfa_push, resultado: sucesso}], chave: usuario, janela: "30m"}
    benignos: ["usuário com app de MFA em dois aparelhos", "cliente de e-mail ou VPN reautenticando em loop após troca de senha"]
verificacao: nao-verificado
ids_conferidos: "ATT&CK em kb:attack-enterprise@2026-11-04"
fontes:
  - {url: "https://attack.mitre.org/techniques/T1621/", lido_em: "2026-11-27", via: "kb:attack-enterprise:T1621@2026-11-04"}
  - {url: "https://www.cisa.gov/sites/default/files/publications/fact-sheet-implementing-phishing-resistant-mfa-508c.pdf", lido_em: null}
revisar_em: "2027-05-27"
---
# MFA fatigue (bombardeio de push)

## Pergunta de hunt
Algum usuário recebeu uma sequência de pedidos de MFA que não iniciou, e um deles foi aprovado, seguido de sessão de origem incomum?

## Hipóteses (ABLE)
- **Principal:** ator com a senha válida (A) dispara pushes repetidos (B) no IdP (L) até a aprovação; aparece como `mfa_negado`/sem resposta em rajada e depois `mfa_push` aprovado, com `src_ip` ou dispositivo novo (E).
- **Alternativa benigna:** cliente legado em loop de reautenticação, ou usuário aprovando o próprio login com atraso.
- **Nula:** taxa de negação no nível do baseline do usuário.

## Observáveis por fonte (campos normalizados)
- **IdP (Entra ID sign-in, Okta System Log; classe `autenticacao`):** `acao` `mfa_push`/`mfa_negado`, `resultado`, `usuario`, `src_ip`, `geo.pais`, `user_agent`, `app.nome`.
- **Depois da aprovação:** registro de novo método de MFA ou dispositivo (classe `identidade`), acesso a app sensível, criação de regra de caixa de e-mail.
- **Service desk:** chamado do usuário relatando pushes (dado fora do SIEM; registre como `evidencia` interna).

## Técnicas e receitas
`receita.mfa-fatigue`. Stacking de negações por usuário na janela. `raridade.first-seen` do dispositivo ou ASN da sessão aprovada. Perfil de horário do usuário.

## Armadilhas e benignos
- Contar só `mfa_negado` → push ignorado (sem resposta) não aparece → incluir timeout/sem resposta como falha.
- Aprovação seguida de sessão do IP de sempre → é o próprio usuário → exigir origem nova ou cadastro de método depois da aprovação.
- Number matching ativo reduz o ataque, mas não zera (engenharia social por telefone) → não descarte por configuração; verifique.

## Lacunas típicas
Log de MFA em produto separado do IdP; ausência de "sem resposta" como evento; retenção de sign-in curta no plano do IdP.

## Referências
ATT&CK T1621 (`kbctl tecnica T1621`); CISA, Implementing Phishing-Resistant MFA.
