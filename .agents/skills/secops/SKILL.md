---
name: secops
description: "Plataforma Google SecOps (Chronicle), só leitura: UDM Search, YARA-L de busca, estatística (match/outcome), validação de campo UDM, limites e como ler zero ou truncado. Use para escrever, validar e executar consulta UDM ou YARA-L de busca pelo fonte. Não use para Datadog: use datadog; para arquivo entregue: logs-fornecidos; para escolher o que caçar: hunt-telemetria."
---

# Google SecOps (UDM Search e estatística)

Skill de **plataforma**: o dialeto, a validação e os limites do SecOps pelo adaptador `fonte` (só leitura, N0). O que perguntar vem da skill de capacidade ou de composição; o laço, de `ciclo-investigativo`. Regra YARA-L (`rule … { meta: events: condition: }`) é recusada: aqui só busca e estatística.

## Armadilhas

- **Zero numa busca que "validou"** → o validador local confere sintaxe, janela e forma, não a existência do campo UDM → rode `scripts/kbctl campos udm --validar <campo>` para cada campo antes de executar; campo inexistente dá zero falso.
- **A linha de comando "não aparece" em PROCESS_LAUNCH** → em PROCESS_LAUNCH o processo lançado é `target.process` e o pai é `principal.process` (doc, 2026-11-27) → filtre a linha de comando em `target.process.command_line`.
- **A contagem infla em campos repetidos** → IP, `security_result` e e-mail são desaninhados e multiplicam `count` (doc, 2026-11-27) → use `count_distinct` ou `count(metadata.id)`; contagem inflada não sustenta prevalência.
- **O resultado parece completo e não é** → `udmSearch` não pagina: acima do `limit` só vem `moreDataAvailable`, e a estatística sinaliza `tooManyResults` (doc, 2026-11-27) → o adaptador marca `parcial(truncado)`; estreite a janela em vez de aumentar o limite.
- **A janela que termina em "agora" conta menos** → a estatística só existe depois do processamento da ingestão (doc, 2026-11-27) → use a janela efetiva da sonda, cortada pela latência.
- **Caminho Windows não casa** → entre aspas a barra invertida precisa de escape; entre crases a string é literal (doc, 2026-11-27) → prefira crases ou `\\`, e confira com `fonte amostrar`.

## Comece por

```bash
scripts/fonte descrever secops --caso <caso>            # credencial, camadas, retenção, permissões
scripts/kbctl campos udm                                # campos UDM conhecidos e o mapa normalizado
scripts/kbctl campos udm --validar <campo>              # existe? parecidos?
```

## Árvore de decisão

- **Quero eventos** (lista curta para ler) → busca UDM: filtro de predicados, sem prefixo `$e.`, com janela absoluta.
- **Já tenho o filtro comum** (o mesmo do motor ou do mock: `classe`, `acao`, `resultado`, `entidade`, `campos`) → passe `{"filtro": …}`: o adaptador traduz pelo mapa `secops-udm` e a `consulta_efetiva` mostra o UDM gerado; avisos `tradução:` dizem onde a semântica alarga (campo repetido). O que não traduz com exatidão (regex sobre basename, classe `outro` sem ação, agregação) é erro de validação: escreva a busca nativa.
- **Quero contar, agrupar ou ranquear** (stacking, prevalência, volume por host) → estatística: filtro + `match:` + `outcome:` (+ `order:`, `limit:`).
- **Quero saber se a fonte existe e tem campo** → sonda: estatística por `metadata.log_type` e `metadata.event_type` (exemplos `sonda-*` em `knowledge/curado/yaral/exemplos.yaml`), pelo `fonte sonda`.
- **Recebi uma regra YARA-L** → reescreva como busca ou estatística; para virar detecção, `engenharia-deteccao` traduz offline.

## Procedimento

1. **Descreva a fonte.** `scripts/fonte descrever secops --caso <caso>`; com credencial, `--api` descobre retenção e catálogo (o papel viewer não lista log types: o catálogo sai `sem-permissao` e a presença se mede por estatística).
   Concluído quando o estado da credencial e das camadas for conhecido; sem credencial, a pergunta vira lacuna `sem-permissao` ou `nao-executado`, nunca outra fonte em silêncio.
2. **Traduza os campos.** Do campo normalizado do cartão para o UDM: `scripts/kbctl campos udm --validar <campo>` para cada um; tipos de evento em `knowledge/curado/udm-event-types.yaml`.
   Concluído quando todo campo da consulta responder "existe em udm".
3. **Escreva a consulta** pelo exemplo mais próximo de `knowledge/curado/yaral/exemplos.yaml` (parametrizado por técnica) e pela estrutura de `knowledge/curado/yaral/busca.yaml`.
   Concluído quando a consulta tiver janela absoluta e, na estatística, `outcome:` com agregação que não infle campos repetidos.
4. **Valide.** `scripts/fonte validar secops --consulta '<q>' --janela <de/ate>`; com credencial, repita com `--remoto` (validateQuery).
   Concluído quando `ok: true`, sem erro, e o `dialeto` for o esperado (`udm-search` ou `yl2-stats`).
5. **Conte e execute.** `scripts/fonte executar secops --caso <caso> --passo <P> --consulta '<q>' --janela <de/ate> [--max-linhas N]`. O COUNT-FIRST é o padrão; `--sem-contagem` só com motivo no passo.
   Concluído quando o `resultado` estiver gravado com `execucao`, `linhas_devolvidas`, `linhas_totais` e `consulta_efetiva`.
6. **Confira a grafia por amostra** quando o valor for sensível a caixa ou escape: `scripts/fonte amostrar secops --caso <caso> --passo <P> --consulta '<q>' --janela <de/ate> -n 5`.
   Concluído quando a amostra mostrar o valor como a consulta o escreve.

## Interpretação

- **Zero:** separe (1) campo inexistente ou mal escrito (passo 2), (2) janela fora da retenção ou dentro da latência, (3) permissão (403 vira `sem-permissao`), (4) zero real. Só o último, com sonda verificada, sustenta "não observado".
- **Truncado:** `moreDataAvailable` ou `tooManyResults` → `parcial(truncado)`: existência, nunca contagem exata nem ausência. Fatie por janela ou agregue mais.
- **Cota:** 429 `RESOURCE_EXHAUSTED` vira `parcial(cota)`; registre e espere, sem trocar de fonte em silêncio.
- **Contagem baixa:** desconfie de `nocase` ausente, de enriquecimento não retroativo e de campo agrupado (`ip`, `hostname`, `user` cobrem vários caminhos; use o caminho exato quando o papel importa).

Exemplo trabalhado. Pergunta: "quais eventos têm o IP 198.51.100.23? escrevi `network.ip`."

<!-- exemplo: campo-udm -->
```bash
scripts/fonte validar secops --consulta 'network.ip = "198.51.100.23"' --janela 2026-11-19T00:00:00Z/2026-11-20T00:00:00Z
scripts/kbctl campos udm --validar network.ip
scripts/kbctl campos udm --validar principal.ip
```

```text
{"ok":true,"erros":[],"avisos":[],"dialeto":"udm-search","superficie":"busca"
network.ip: inexistente em udm; parecidos: network.ip_protocol, network.session_id, network.email.from, network.http.method
principal.ip: existe em udm (mapa secops-udm.yaml → src_ip (repetido))
```

Leitura: o validador aceitou a consulta porque a sintaxe está certa, mas `network.ip` não existe no UDM: executada, ela daria um zero falso. O IP mora nos papéis (`principal.ip`, `target.ip`, …), e `principal.ip` é repetido, então uma estatística sobre ele precisa de `count_distinct` ou `count(metadata.id)`. Reescreva com o papel certo, ou com o campo agrupado `ip` quando o papel não importar, e valide de novo.

## Suficiência e parada

Plataforma não serve capacidade. Antes de devolver um resultado à skill que perguntou: campos validados, consulta validada (remota quando houver credencial), `resultado` gravado com execução e consulta efetiva, truncagem e cota declaradas. Os limites de linhas, janela, cota e latência estão em `knowledge/curado/yaral/busca.yaml` (`limites`), não aqui.

## Ponteiros

- Todas as armadilhas de busca e estatística, com o efeito no resultado: `knowledge/curado/yaral/armadilhas.yaml`, quando a consulta usar `match`, regex, lista de referência ou enriquecimento.
- Estrutura, operadores, funções e limites: `knowledge/curado/yaral/busca.yaml`.
- Exemplos por técnica (sonda, stacking, prevalência): `knowledge/curado/yaral/exemplos.yaml`.
- Mapa UDM → campo normalizado: `knowledge/curado/mapas/secops-udm.yaml`.
- Credencial e variáveis do adaptador (só pelo ambiente): docstring de `scripts/cti/fonte/secops.py`.
