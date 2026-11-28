# Domínio cloud

Método de hunt em CloudTrail, Entra ID e trilhas de auditoria de cloud: identidade, papel assumido, chave de acesso, política e dados. Campos e operações estão nos cartões e nos mapas.

## Fontes e o que cada uma responde

- **Trilha de auditoria (CloudTrail e equivalentes)**: quem chamou qual API, de onde, com que credencial.
- **IdP (Entra ID, Okta)**: o login que originou a sessão federada.
- **Logs de dados (acesso a bucket, storage)**: leitura e escrita de objeto, quando habilitados.

## Cartões do domínio

`conta-privilegiada-cloud`, `exfiltracao-http-cloud`. Receitas: `privilegio-cloud`, `conta-nova-privilegiada`. Mapas: `cloudtrail`, `entra-signin` (`scripts/motorctl mapas --caso <caso>`).

## Ordem das perguntas

1. **Qual identidade humana está por trás.** Papel assumido esconde a origem; siga a cadeia de assunção pela chave `AssumeRole-accessKeyId` até o usuário ou a federação.
2. **A operação é nova para essa identidade?** First-seen por identidade e operação, com aprendizado declarado anterior à janela suspeita.
3. **O que mudou de permissão.** Política anexada, papel criado, chave nova, consentimento de app.
4. **Que dado foi tocado.** Só com log de dados habilitado; sem ele, a pergunta é `nao-observavel`, não negativa.

## Armadilhas de método

- Pipeline de infraestrutura como código executa as mesmas operações de privilégio; identifique a conta do pipeline antes de triar.
- Eventos de leitura de dados raramente estão habilitados por padrão: a sonda decide se a pergunta tem resposta.
- Região e conta: a trilha pode estar em outra conta de log central; a ausência na conta local não diz nada.
- Latência de entrega da trilha corta o fim da janela: use a janela efetiva da sonda.

## Pivôs do domínio

Chave de acesso → identidade (mecanismo), sessão federada → login no IdP (mecanismo pela chave do IdP), operação nova → mesma operação em outras identidades (prevalência), IP de origem → outras contas (correlação de entidade).
