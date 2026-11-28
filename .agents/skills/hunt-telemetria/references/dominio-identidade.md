# Domínio identidade

Método de hunt em AD, Kerberos, Entra ID, Okta e MFA. Campos, eventos e limiares estão nos cartões, nas chaves e no vocabulário; consulte pelo `kbctl`.

## Fontes e o que cada uma responde

- **Controlador de domínio (Windows Security)**: logon, Kerberos, conta, grupo e privilégio no AD.
- **Entra ID e Okta**: login federado, MFA, consentimento de app, sessão e risco.
- **VPN e bastion**: origem externa do logon.

## Cartões do domínio

`password-spray-credential-stuffing`, `kerberoasting`, `mfa-fatigue`, `conta-privilegiada-cloud`, `movimento-lateral`. Receitas: `password-spray`, `brute-force`, `mfa-fatigue`, `impossible-travel`, `kerberoasting`, `conta-nova-privilegiada`.

## Ordem das perguntas

1. **Quem é a identidade.** Normalize a conta entre fontes (UPN, SAM, e-mail) antes de contar; a mesma pessoa em três grafias vira três entidades.
2. **De onde.** Origem do logon (IP, host, país) e se a origem é NAT, proxy ou VPN corporativa, que concentra muitas contas num IP.
3. **Com que força.** Tipo de logon, MFA aplicado ou não, tíquete com criptografia fraca.
4. **Mudou o quê.** Conta criada, grupo alterado, privilégio concedido, app consentido. Chaves: `Conta-criada`, `Grupo-alterado`, `Logon-conta`.
5. **Onde a sessão foi usada.** Sessão → ações pelas chaves `LogonGuid`, `Entra-sid`, `Okta-rootSessionId`; Kerberos pela `Kerberos-TGT-TGS`.

## Armadilhas de método

- Conta de serviço e de inventário tocam muitos hosts e falham por senha antiga: são a população de pares, não o suspeito.
- Senha expirada em massa produz o padrão do spray; separe pelo motivo da falha.
- Viagem impossível depende de geoIP, que é premissa, não fato: registre-a no Key Assumptions Check.
- MFA negado sem push enviado pode ser falha do app: confira a fonte do push.
- A janela de retenção do IdP costuma ser curta; o que sai dela é `fora-da-retencao`, nunca negativa.

## Pivôs do domínio

Conta → sessões (mecanismo), sessão → hosts e apps (mecanismo), IP de origem → outras contas (correlação de entidade), conta → grupo e privilégio (mecanismo), conta nova → quem a criou (mecanismo).
