---
id: password-spray-credential-stuffing
titulo: "Password spray e credential stuffing no canal digital"
versao: "1"
capacidades: [C1, C2, C3, C5]
attack: [T1110.003, T1110.004, T1078]
analiticas: [estatistica.stacking, raridade.prevalencia, comparacao.grupo-pares, temporal.perfil-horario, cobertura.sonda]
fronteira: [canal-cliente, interna]
receitas:
  - id: receita.spray
    tecnica: estatistica.stacking
    descricao: "spray: muitas contas distintas com poucas falhas cada, a partir da mesma origem"
    parametros: {filtro: {classe: autenticacao, acao: logon_falha}, chave: [src_ip], metrica: "count_distinct(usuario)", janela: "1h"}
    benignos: ["NAT corporativo ou CGNAT de operadora móvel concentrando muitos clientes", "monitoração sintética do próprio banco", "app com token expirado repetindo login"]
  - id: receita.stuffing
    tecnica: estatistica.stacking
    descricao: "stuffing: pares usuário/senha de vazamento, taxa de sucesso baixa mas não nula, user agents e IPs rotativos"
    parametros: {filtro: {classe: autenticacao}, chave: [user_agent, geo.pais], metrica: "count_distinct(usuario) e razão sucesso/falha", janela: "1h"}
    benignos: ["campanha de reset de senha que gera onda de logins", "agregador financeiro autorizado (open finance) com IPs fixos"]
verificacao: nao-verificado
ids_conferidos: "ATT&CK em kb:attack-enterprise@2026-11-04 (teste tests/test_kbctl_conteudo.py)"
fontes:
  - {url: "https://attack.mitre.org/techniques/T1110/003/", lido_em: "2026-11-27", via: "kb:attack-enterprise:T1110.003@2026-11-04"}
  - {url: "https://attack.mitre.org/techniques/T1110/004/", lido_em: "2026-11-27", via: "kb:attack-enterprise:T1110.004@2026-11-04"}
  - {url: "https://learn.microsoft.com/en-us/security/operations/incident-response-playbook-password-spray", lido_em: null}
  - {url: "https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html", lido_em: null}
revisar_em: "2027-05-27"
---
# Password spray e credential stuffing no canal digital

## Pergunta de hunt
Alguma origem (IP, ASN, user agent, dispositivo) tentou autenticar muitas contas distintas de clientes ou funcionários na janela, com padrão de spray (poucas senhas em muitas contas) ou de stuffing (pares vazados), e houve sucesso?

## Hipóteses (ABLE)
- **Principal:** ator externo (A) testa credenciais (B) no login do internet banking, do app ou do IdP corporativo (L); aparece como falhas concentradas por origem e contas distintas, com alguns sucessos (E).
- **Alternativa benigna:** NAT/CGNAT, monitoração sintética ou cliente com token vencido explica a concentração.
- **Nula:** distribuição de falhas por origem igual à do baseline.

## Observáveis por fonte (campos normalizados)
- **WAF/CDN ou log do app (classe `http`/`app`):** `src_ip`, `user_agent`, `url` do endpoint de login, `http.status`, `usuario` (se o app registra), `geo.pais`.
- **IdP (Entra ID, Okta; classe `autenticacao`):** `acao` `logon`/`logon_falha`, `motivo_falha` (senha errada, conta inexistente, bloqueio), `usuario`, `src_ip`, `app.nome`.
- **AD (4625, 4771, 4776; classe `autenticacao`):** `usuario`, `src_ip`, `motivo_falha`, `logon_tipo`.
- Sucesso depois da onda de falhas para o mesmo `usuario` e origem é o sinal que importa.

## Técnicas e receitas
`receita.spray` e `receita.stuffing` (stacking por origem). Prevalência do `user_agent` e da origem na população de clientes (`raridade.prevalencia`). Comparar com o grupo de pares da mesma operadora ou ASN (`comparacao.grupo-pares`). Sonda antes de afirmar "não houve" (`cobertura.sonda`).

## Armadilhas e benignos
- Contagem por IP em CGNAT móvel → um IP agrega milhares de clientes → normalizar por ASN e por prevalência, e olhar `count_distinct(usuario)` e não o total de falhas.
- App que repete login com token vencido → falhas em rajada do mesmo `usuario` → separar falha por conta (repetição) de falha em contas distintas (spray).
- Log do app sem o `usuario` em falha (só em sucesso) → spray invisível na fonte → registrar `lacuna` `sem-campo` e usar o IdP ou WAF.

## Lacunas típicas
Logs de login do canal digital no fornecedor de CDN/antifraude e não no SIEM; retenção curta do WAF; `motivo_falha` ausente; IP real do cliente atrás do proxy sem `X-Forwarded-For`.

## Referências
ATT&CK T1110.003 e T1110.004 (`kbctl tecnica T1110.003`); playbook de password spray da Microsoft; OWASP Credential Stuffing Prevention.
