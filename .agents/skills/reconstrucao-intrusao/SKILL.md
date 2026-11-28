---
name: reconstrucao-intrusao
description: "Reconstrução de intrusão a partir de uma semente (alerta, host, conta, processo, IOC): árvore de processos, movimento lateral, cadeia de identidade, timeline, ATT&CK fundamentado, vetor de entrada, escopo de comprometimento e blast radius. Use para \"como o ataque aconteceu\", \"o que mais foi afetado\" e a narrativa do incidente. Não use para hunt sem semente: use hunt-telemetria; para fraude no app do cliente: fraude-canal-cliente."
---

# Reconstrução de intrusão

Composição de C7 (relações), C8 (sequência), C12 (visibilidade), C14 (julgamento) e C15 (escopo de comprometimento): de uma semente à cadeia, com cada aresta provada por mecanismo ou marcada como pista. O motor monta o grafo e as vistas; você decide o que vira afirmação, o que vira lacuna e quando o escopo fecha. O laço é o de `ciclo-investigativo`; a coleta passa pela skill de plataforma (`logs-fornecidos`, `secops`, `datadog`).

## Armadilhas

- **A cadeia sai completa, da entrada ao impacto** → fase preenchida por expectativa do kill chain → fase é tag de evidência: tática sem nó observado fica vazia ou vira lacuna, e `attack.md` mostra só o que tem `ev_ref`.
- **"WINWORD executou o PowerShell" porque um veio logo depois do outro** → causalidade por proximidade → verbo causal só sobre aresta `relacao-comprovada` por chave `ativa` do catálogo (R-G1, R-V5); sem a chave, a relação é `precede` ou `co-ocorre`.
- **Um IP em comum vira host comprometido** → pista propagou o rastreio → correlação de entidade ou temporal é fronteira contada (R-G2, R-T4): cada pista vira hipótese numa linha C1, não nó comprometido.
- **O servidor sem alerta entra como "não comprometido"** → ausência sem varredura → sem cobertura verificada, o estado é `desconhecido` (R-G5); `nao-comprometido` pede varredura com cobertura e evidência benigna.
- **Depois da limpeza do log, "nada mais aconteceu"** → ausência após Defense Impairment → a entidade fica `insuficiente(adulterada)` desde o timestamp (R-G4); o que fecha é forense independente do log, não o silêncio.
- **Chave correlaciona, mas o `add` recusa a aresta** → chave `candidata` ou `a-provar` no catálogo → `scripts/kbctl chave <id>` mostra o estado; só `ativa` prova mecanismo.

## Comece por

```bash
python3 scripts/cases.py proximo <caso>
scripts/motorctl estado --caso <caso>                   # que fontes e janelas já estão no store
scripts/kbctl chave <chave>                             # o que a chave prova, escopo, sentinelas, estado
scripts/kbctl capacidade C15                            # suficiência do escopo de comprometimento
```

## Árvore de decisão

- **Semente é processo ou alerta de endpoint** → árvore de processos para trás até a raiz (rastrear para trás), depois para frente.
- **Semente é conta ou logon** → cadeia de identidade (sessões, hosts tocados, privilégio) e movimento lateral.
- **Semente é IOC de rede** → conexão → processo no host (se houver chave de rede por processo), senão pista e linha C1.
- **Pergunta é "o que mais foi afetado"** → rastreio para frente com orçamento e escopo C15 (observado, blast radius potencial, fila prospectiva).
- **Pergunta é "por onde entrou"** → hipóteses de vetor (`vetor.md`) testadas como hipóteses de C1, cada uma com o mecanismo que falta.
- **Telemetria ainda não está no caso** → `logs-fornecidos` (arquivo) ou skill da plataforma antes de reconstruir.

## Procedimento

1. **Abra a linha com a semente.** Capacidade C8 (ou C15 quando a pergunta é escopo), entidades da semente e janela. Hipóteses de vetor entram pré-registradas pela `ciclo-investigativo`.
   Concluído quando a linha existir e a semente estiver na forma `tipo:valor` (`host:ws-fin-01`, `processo:<host>:<guid>`, `ip:…`).
2. **Ponha a telemetria no caso, com relógio.** Cada fonte ingerida com fuso declarado (`logs-fornecidos`); tolerância de relógio por fonte no contexto (técnica `temporal.relogio`). O contexto JSON leva telemetria por host, inventário, export de acesso (AD/IAM) e varreduras com cobertura.
   Concluído quando `scripts/motorctl estado --caso <caso>` mostrar cada fonte com janela que cobre a semente, e o contexto declarar que host tem que fonte.
3. **Reconstrua.** `python3 scripts/cases.py reconstruir <caso> --entidade <semente> --de <ISO> --ate <ISO> --contexto <ctx.json>` (sem `--eventos`, lê o store do motor). Ajuste `--profundidade` só com motivo gravado.
   Concluído quando o resumo listar nós, arestas causais e pistas, lacunas e o estado do escopo.
4. **Leia as vistas** em `vistas/reconstrucao/`: `processos.md` (árvore por GUID), `lateral.md`, `identidade.md`, `timeline.md`, `attack.md`, `vetor.md`, `escopo.md`.
   Concluído quando cada aresta causal citada tiver chave e `ev_ref`, e cada pista tiver destino (linha C1 ou descarte com motivo).
5. **Proponha e grave.** `python3 scripts/cases.py reconstruir <caso> --entidade <semente> --propor --linha L-…` imprime afirmações e lacunas propostas; revise uma a uma e grave as aceitas com `python3 scripts/cases.py add <caso> afirmacao --json …` e `… lacuna --json …`. Depois, `--gravar` registra os artefatos das vistas.
   Concluído quando o `add` aceitar cada aresta (as causais sem mecanismo são recusadas) e as lacunas tiverem `dados_que_fechariam`.
6. **Feche o escopo pelas pendências.** Para cada pendência de `escopo.md`: (a) entrada por mecanismo ou lacuna em todo nó; (b) rastreio para frente sem achado novo e sem poda; (c) persistência procurada com cobertura declarada (`hunt-telemetria`, cartão `persistencia-servico-tarefa-runkey`); (d) alvos potenciais varridos com sonda ou listados; (e) achado novo reabre e repete o passo 3.
   Concluído quando `escopo.md` disser "Escopo fechado: sim", ou quando cada pendência restante estiver gravada como lacuna e a linha suspensa com motivo.
7. **Escreva a narrativa.** `python3 scripts/cases.py relatorio <caso>`: cada frase cita nó, aresta ou `E-` (R-G7); verbo causal só sobre `relacao-comprovada`; o vetor sai como hipótese com status, não como fato.
   Concluído quando o `check` do caso não apontar frase sem vínculo nem causal sem mecanismo.

## Interpretação

- **Zero arestas causais entre dois hosts:** não há chave de mecanismo entre eles na telemetria; a relação possível é pista. Procure a chave (`kbctl chave LogonGuid-lateral`, `LogonRemoto-ip-origem`) na fonte do destino antes de concluir.
- **Truncado:** fonte exportada com corte (`parcial(truncado)`) não fecha o rastreio para frente; a pendência (b) fica aberta.
- **Contagem baixa de nós:** quase sempre falta de fonte, não intrusão pequena; leia a coluna telemetria e cobertura de `escopo.md`.
- **Ruído:** hubs (DC, proxy, servidor de arquivos) atraem pistas; o motor poda e prioriza por raridade de aresta. Não seguir uma pista é decisão registrada, não esquecimento.

Exemplo trabalhado. Pergunta: "a partir do alerta em ws-fin-01, o que aconteceu e o escopo já fecha?"

<!-- exemplo: ws-fin-01 -->
```bash
python3 scripts/cases.py reconstruir 2026-11-20-ws-fin-01 --eventos .agents/skills/reconstrucao-intrusao/evals/fixtures/ws-fin-01/eventos.jsonl --contexto .agents/skills/reconstrucao-intrusao/evals/fixtures/ws-fin-01/contexto.json
```

```text
eventos: 26 (arquivo); nós 30, arestas 35 (causais 22, pistas 12), lacunas 5, hipóteses 3
escopo: comprometido=4, desconhecido=2, nao-comprometido=1, suspeito=1; fechado: não
  pendência (d) 1 alvo(s) potencial(is) sem varredura com cobertura verificada
  pendência lacunas abertas no escopo: 5
  pendência fronteira de pistas não seguidas: 1 (podem abrir linha C1)
```

Leitura: há cadeia provada (22 arestas por mecanismo) e 12 pistas que não propagaram. O escopo não fecha: um alvo potencial (um host alcançável pelas contas envolvidas) não foi varrido com cobertura, cinco lacunas seguem abertas (entre elas, host sem telemetria e log limpo, que vira `adulterada`) e uma pista pede linha C1. O único `nao-comprometido` é o host com varredura verificada e baseline benigno; os dois `desconhecido` não podem ir ao relatório como limpos. Próximo passo: sonda e varredura no alvo pendente, ou lacuna nomeada para ele.

## Suficiência e parada

- **C8:** em Windows, cadeia de GUID de processo até a raiz ou lacuna nomeada para o pai ausente; ordem entre fontes só acima da tolerância de relógio.
- **C7:** cada aresta com base e evidência; pistas contadas na fronteira.
- **C15:** escopo fechado pelas pendências (a)–(e) de R-G6, ou suspenso com cada pendência como lacuna.
- **C12:** a coluna de telemetria e cobertura do escopo preenchida para todo host citado.
- **C14:** vetor de entrada como hipótese julgada; atribuição, se pedida, só pela `ciclo-investigativo`.
- **Classes de pivô:** para trás por mecanismo (pai, logon de origem, entrega), para frente por mecanismo (filho, conexão, logon de destino, credencial), alcance potencial por acesso (export de AD/IAM), pistas por entidade ou tempo (linha C1). Critérios genéricos: `scripts/kbctl capacidade C8` e `scripts/kbctl capacidade C15`.

## Ponteiros

- Método por domínio (processo e credencial, identidade, rede, cloud): `.agents/skills/hunt-telemetria/references/dominio-windows.md`, `dominio-identidade.md`, `dominio-rede.md`, `dominio-cloud.md`, quando a cadeia entrar nesse terreno.
- Ransomware: `scripts/kbctl ameaca <familia>` para os observáveis e cartões ligados; o procedimento é este.
- Indicadores externos achados na cadeia (servidor de comando e controle, domínio de entrega): enriqueça em `cti-investigation`.
- Comportamento achado que deve virar regra: `engenharia-deteccao`.
