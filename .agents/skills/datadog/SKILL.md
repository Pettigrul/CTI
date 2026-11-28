---
name: datadog
description: "Plataforma Datadog Logs, só leitura: sintaxe de busca, atributos e facetas, agregação (aggregate), cursor, índices e limites, e como ler zero ou truncado. Use para escrever, validar e executar busca ou agregação de logs do Datadog pelo fonte. Não use para SecOps: use secops; para arquivo entregue: logs-fornecidos; para escolher o que caçar: hunt-telemetria."
---

# Datadog Logs (busca e agregação)

Skill de **plataforma**: o dialeto, a validação e os limites da Logs API do Datadog pelo adaptador `fonte` (só leitura, N0; as duas rotas `POST` de busca não alteram nada). O que perguntar vem da skill de capacidade; o laço, de `ciclo-investigativo`.

## Armadilhas

- **A agregação conta o índice inteiro** → o filtro foi posto em `corpo.filter.query`, que o adaptador descarta e troca pelo `texto` (vazio vira `*`) → ponha o filtro em `texto` e só `compute`, `group_by` e afins em `corpo`; confira `query` na `consulta_efetiva` antes de executar.
- **`*CertUtil*` não acha `certutil`** → valor de atributo é sensível a maiúsculas (doc, 2026-11-27) → confira a grafia por `fonte amostrar` ou pelo perfil; agregue sem o valor para ver as grafias.
- **Zero porque o log nem chegou à busca** → filtro de exclusão do índice ou cota diária (`is_rate_limited`) descartam antes da busca, e Flex e archives ficam fora do `storage_tier` padrão (doc, 2026-11-27) → `fonte descrever datadog --api` mostra índices, retenção e cota; sem isso, o zero é inconclusivo.
- **`status:error` lido como "falhou o login"** → `status` é o nível do log, não o resultado da ação (doc, 2026-11-27) → resultado é `@evt.outcome`.
- **`group_by` falha ou volta vazio** → atributo não é facet, e o top-N corta no `limit` do grupo (doc, 2026-11-27) → declare o atributo como facet ou agregue no motor; bucket cheio no `limit` é `parcial(truncado)`.
- **`kbctl campos datadog --validar @usr.id` diz inexistente** → o catálogo grava o caminho do mapa (`attributes.usr.id`), e a busca usa a forma com `@` → valide o caminho `attributes.<atributo>` e escreva `@<atributo>` na consulta.

## Comece por

```bash
scripts/fonte descrever datadog --caso <caso>            # credencial, camadas; --api: índices, retenção, cota
scripts/kbctl campos datadog                             # atributos conhecidos e o mapa normalizado
scripts/kbctl campos datadog --validar attributes.<atributo>
```

## Árvore de decisão

- **Quero eventos** (lista curta) → busca (`dd-logs-search`): texto nativo com janela absoluta; paginação por cursor até o teto de linhas.
- **Já tenho o filtro comum** (o mesmo do motor ou do mock) → passe `{"filtro": …}` (com `dialeto` e `corpo` para agregar): o adaptador traduz pelo mapa `datadog-logs` e a `consulta_efetiva` mostra o `query`. O aviso `tradução:` de maiúsculas é real: o Datadog distingue caixa e a forma comum não. Regex que não vira curinga (classe `[a-z]`, `\d`, `+` sobre literal) é erro de validação: escreva a busca nativa.
- **Quero contar, agrupar ou ranquear** → agregação (`dd-logs-aggregate`): JSON com `texto` (o filtro) e `corpo` (`compute`, `group_by` com `facet` e `limit`).
- **Quero saber se a fonte existe e cobre a janela** → sonda por host e série (exemplos `sonda-*` em `knowledge/curado/datadog/exemplos.yaml`), pelo `fonte sonda`.
- **A consulta precisa de DDSQL** → fora da v1 do adaptador: exporte e use `logs-fornecidos`, ou registre a lacuna.

## Procedimento

1. **Descreva a fonte.** `scripts/fonte descrever datadog --caso <caso>`; com credencial, `--api` lê índices, retenção, `daily_limit` e `is_rate_limited`.
   Concluído quando índices e retenção que cobrem a janela forem conhecidos, ou a falta estiver gravada como lacuna.
2. **Traduza os atributos.** Do campo normalizado para o atributo: `scripts/kbctl campos datadog --validar attributes.<atributo>`; atributos padrão e sintaxe em `knowledge/curado/datadog/busca.yaml`.
   Concluído quando todo atributo da consulta existir no mapa ou estiver marcado como "não remapeado neste tenant" para conferir por amostra.
3. **Escreva a consulta** pelo exemplo mais próximo de `knowledge/curado/datadog/exemplos.yaml`. Agregação em JSON: `{"dialeto": "dd-logs-aggregate", "texto": "<filtro>", "corpo": {"compute": […], "group_by": […]}}`.
   Concluído quando o filtro estiver em `texto` e cada `group_by` tiver `facet` e `limit`.
4. **Valide.** `scripts/fonte validar datadog --consulta '<q>' --janela <de/ate>`. O Datadog não valida busca para principal só leitura: a validação é local (parênteses, aspas, janela, facet, buckets).
   Concluído quando `ok: true` e a `consulta_efetiva` mostrar o `query` que você quis.
5. **Conte e execute.** `scripts/fonte executar datadog --caso <caso> --passo <P> --consulta '<q>' --janela <de/ate> [--max-linhas N]` (COUNT-FIRST pelo aggregate; a busca pagina por cursor).
   Concluído quando o `resultado` estiver gravado e `meta.status`, `meta.warnings` e a truncagem tiverem sido lidos.
6. **Confira a grafia** com `scripts/fonte amostrar datadog --caso <caso> --passo <P> --consulta '<q>' --janela <de/ate> -n 5` quando o valor depender de caixa.
   Concluído quando a amostra mostrar o atributo e o valor como a consulta os escreve.

## Interpretação

- **Zero:** separe índice excluído ou com cota, janela fora da retenção, atributo não remapeado, caixa do valor e zero real. Só o último, com sonda verificada, sustenta "não observado".
- **Truncado:** `meta.status: timeout`, `meta.warnings` com HTTP 200, cursor interrompido no teto ou bucket cheio no `limit` → `parcial(truncado)`.
- **Cota:** 429 com `X-RateLimit-Reset` vira `parcial(cota)`; registre e espere.
- **Contagem baixa:** amostragem de ingestão e filtro de exclusão produzem população parcial; a sonda por host mostra quem some.

Exemplo trabalhado. Pergunta: "quantas falhas de login por IP de origem no serviço auth?"

<!-- exemplo: agregacao -->
```bash
scripts/kbctl campos datadog --validar attributes.evt.outcome
scripts/fonte validar datadog --consulta '{"dialeto":"dd-logs-aggregate","corpo":{"filter":{"query":"service:auth @evt.outcome:failure"},"compute":[{"aggregation":"count"}],"group_by":[{"facet":"@network.client.ip","limit":10}]}}' --janela 2026-11-19T00:00:00Z/2026-11-20T00:00:00Z
scripts/fonte validar datadog --consulta '{"dialeto":"dd-logs-aggregate","texto":"service:auth @evt.outcome:failure","corpo":{"compute":[{"aggregation":"count"}],"group_by":[{"facet":"@network.client.ip","limit":10}]}}' --janela 2026-11-19T00:00:00Z/2026-11-20T00:00:00Z
```

```text
attributes.evt.outcome: existe em datadog (mapa datadog-logs.yaml → status_codigo)
\"query\": \"*\"}","contavel":false}
\"query\": \"service:auth @evt.outcome:failure\"}","contavel":false}
```

Leitura: as duas formas validam, mas a primeira contaria todo o índice: o filtro dentro de `corpo.filter` foi descartado e a `consulta_efetiva` mostra `"query": "*"`. A segunda, com o filtro em `texto`, conta só as falhas do serviço. O `limit` de 10 no `group_by` corta o ranking: se os dez buckets vierem cheios, o resultado é `parcial(truncado)` e o IP de spray pode estar fora do top.

## Suficiência e parada

Plataforma não serve capacidade. Antes de devolver um resultado: atributos validados ou conferidos por amostra, `consulta_efetiva` lida, `resultado` gravado com execução, `meta.warnings` e truncagem declaradas, e índice, retenção e cota da janela conhecidos. Limites de página, buckets e retenção estão em `knowledge/curado/datadog/busca.yaml`.

## Ponteiros

- Todas as armadilhas com o efeito no resultado: `knowledge/curado/datadog/armadilhas.yaml`, quando a consulta usar curinga, intervalo numérico, Flex ou atributo não padrão.
- Sintaxe, atributos padrão, agregação e paginação: `knowledge/curado/datadog/busca.yaml`.
- Exemplos por técnica (sonda, stacking, prevalência): `knowledge/curado/datadog/exemplos.yaml`.
- Mapa atributo → campo normalizado: `knowledge/curado/mapas/datadog-logs.yaml`.
- Conteúdo OOTB do Datadog (regras, dashboards): só por nome e link; nada é copiado.
