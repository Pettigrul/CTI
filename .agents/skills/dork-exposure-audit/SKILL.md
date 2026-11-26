---
name: dork-exposure-audit
description: Auditoria de exposição via Google em domínios autorizados da organização. Use para descobrir o que o Google indexou de um ativo próprio (segredos, backups, logs, documentos, dados pessoais/LGPD, painéis, sinais de comprometimento), para revisão recorrente de superfície ou para vazamentos em GitHub, Trello e buckets.
---

# Auditoria de exposição

Aplica `google-dorking` a ativos que a organização controla ou está autorizada a avaliar. Carregue essa skill para o fluxo de execução, triagem e relatório; aqui ficam apenas as escolhas da auditoria.

## 1. Delimite o escopo

Reúna os domínios autorizados, os nomes de marca e a base de autorização. Confirme com o usuário a posse de cada domínio que ele não tenha declarado como próprio. Concluído quando cada domínio tiver uma base registrada.

## 2. Monte o plano

```bash
python3 $D plan --case <id> --mode audit --scope-note "<base>" \
  --domain empresa.com.br --brand "Empresa" --param-surface \
  --catalog-cats secrets-credentials,database-dumps,config-files,backup-files,logs,devops-cloud \
  --catalog-per-cat 5 --max 120
```

- Sem `--packs`, o plano usa todos os pacotes de auditoria. Limite com `--packs` se o usuário pedir uma frente específica.
- Inclua `--catalog-cats iot-ot-camera,network-devices` apenas quando esses equipamentos forem ativos do escopo.
- Concluído quando `truncated_by_max` for 0 ou o corte tiver sido aceito pelo usuário.

## 3. Execute em ondas

1. `critical` e `high`, com `--min-severity high`.
2. Valide os achados dessas consultas. Um segredo ativo ou dado pessoal interrompe a campanha: **avise o usuário imediatamente** e siga a remediação de `references/handling.md`.
3. `medium` e abaixo, incluindo `param-surface`, para inventário.

## 4. Cruze com as demais fontes

Trate cada subdomínio novo como descoberta e compare com:

- `crt_sh_search` e `dns_lookup` (MCP `osint`) para confirmar subdomínios e detectar os que o Google não indexou.
- `shodan.get_domain_info` para ver serviços expostos nos mesmos hosts.
- `darknet.stealer_domain` e `darknet.breachList` quando houver indício de credencial vazada.
- `github_code_search` (MCP `osint`) para repetir, com precisão, buscas de segredos em código.

`param-surface` é inventário: entregue como entrada para um teste de aplicação autorizado. Testar os parâmetros não faz parte desta auditoria.

## 5. Conclua

Entregue o relatório de `references/handling.md`, com uma linha para cada classe auditada dizendo `achados`, `sem resultados` ou `não executada`. Para revisões recorrentes, compare com `triage.jsonl` do caso anterior e destaque as URLs novas.
