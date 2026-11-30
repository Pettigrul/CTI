---
name: ciclo-investigativo
description: "Método de toda linha de investigação: abrir a linha, pré-registrar hipóteses com alternativa benigna, escolher a técnica pelo catálogo, seguir o cases.py proximo, contestar e encerrar. Use para decidir o próximo passo, julgar com ACH, atribuir a ator, rotular confiança e fechar o caso ou o relatório. Não use para executar a coleta: use a skill de capacidade (hunt-telemetria, cti-investigation) com a de plataforma."
---

# Ciclo investigativo

O laço que toda linha percorre, qualquer que seja a capacidade. O código lê o ledger e sugere; você escolhe o movimento e grava; o `check` cobra. Esta skill é a de **método**: carregue junto a skill de capacidade ou de composição que executa a coleta e, se houver SIEM ou arquivo, a de plataforma.

## Armadilhas

- **A hipótese "fica sustentada" sem ninguém ter testado a benigna** → a alternativa foi pensada depois do resultado, ou nunca → pré-registre a `alternativa-benigna` (ou `nula`) antes do primeiro passo que testa a principal; o `add` recusa `sustentada` sem ela (R-V8).
- **Um vazio vira "não houve"** → resultado sem cobertura verificada é ausência de evidência (R-V2) → rode a sonda (`fonte sonda`) ou grave a `lacuna`; a frase negativa só sai com a cobertura do passo `verificada`.
- **A linha pivota em círculo e gasta o orçamento** → pivô sem `motivado_por` ou sobre entidade já vista → todo pivô cita o E/A/D que o motivou; quando o `proximo` sugerir `parar-inconclusivo`, pare: o teto é do vocabulário (`ciclo.orcamento`), não da sua paciência.
- **Atribuição a ator por semelhança de TTP** → TTP é compartilhada entre grupos e copiada → atribuição só com `cases.py ach`, duas fontes independentes e contestação isolada (`cases.py revisar`); sem isso, o texto diz "consistente com", nunca "foi".
- **O rótulo de confiança passa do que a base permite** → `correlacao-temporal` ou `inferencia` rotuladas como Confirmado → o teto vem da base (`kbctl regras R-V6`); suba a base com um passo que prove o mecanismo, não o adjetivo.
- **Proximidade temporal escrita como causa** → "logo depois, o processo executou" → verbo causal só sobre `relacao-comprovada` com mecanismo (R-V5, G-4); de resto, "precede" ou "co-ocorre".

## Comece por

```bash
python3 scripts/cases.py status                        # casos abertos e próximo passo
python3 scripts/cases.py proximo <caso>                # gatilhos verdadeiros, orçamento por linha e ordem ACH
python3 scripts/cases.py disponivel <caso> --capacidade <Cn>   # a capacidade roda aqui? com que falta?
scripts/kbctl capacidade <Cn>                          # pergunta, desfecho, suficiência, skills e técnicas
```

## Árvore de decisão

- **Não há linha** para a pergunta → passo 1 (abrir a linha).
- **Há linha sem hipótese** e a capacidade testa comportamento (C1) → passo 2.
- **Há hipóteses e nenhum passo** → passo 3 (técnica pelo catálogo).
- **Há resultado novo** → passo 4: leia o `proximo` e escolha um movimento do menu.
- **A ordem ACH estabilizou e a suficiência da capacidade foi atingida** → passo 5 (contestar) e passo 6 (encerrar).
- **Orçamento esgotado, fonte inexistente ou escopo fora da base** → passo 6 com `parar-inconclusivo`, ou `escalar` para o especialista.

## Procedimento

1. **Abra a linha.** Grave a pergunta como `linha` com capacidade, finalidade e escopo (entidades, terreno, janela, denominador quando houver):
   `python3 scripts/cases.py add <caso> linha --json '{"titulo": …, "capacidade": "C1", "finalidade": …, "escopo": {…}}'`.
   Concluído quando o `add` devolver o `L-` e o escopo couber na base de autorização do caso; pivô para fora dela é `decisao{tipo_decisao: pivo-fora-da-base}` com a resposta do especialista.
2. **Pré-registre as hipóteses.** Uma `principal` e ao menos uma `alternativa-benigna` ou `nula`, cada uma com `prediz` e `refuta_se` observáveis; `concorrente` quando houver outra explicação maliciosa. O teto de hipóteses abertas é `ciclo.hipoteses_abertas_max`.
   `python3 scripts/cases.py add <caso> hipotese --json '{"linha": "L-…", "texto": …, "prediz": […], "refuta_se": […], "papel": "alternativa-benigna"}'`.
   Concluído quando cada hipótese tiver uma predição que a outra não faz (evidência diagnóstica).
3. **Escolha a técnica pelo catálogo.** Parta da estratégia (afunilar, expandir por pivô, varrer, comparar com baseline ou par, reconstruir em timeline, reaplicar ao passado, rastrear) e da técnica que serve à capacidade:
   `scripts/kbctl capacidade <Cn>` lista as técnicas de `serve_a`; `scripts/kbctl analitica <id>` dá parâmetros, denominador, corte mínimo e armadilhas. Grave o `passo` com `testa`, `proposito` e `tecnica: <id>@<versao>`.
   Concluído quando o passo disser que predição testa e de qual hipótese.
4. **Leia o `proximo` e mova.** Depois de cada resultado, rode `python3 scripts/cases.py proximo <caso> --linha L-…`. O menu é fechado: aprofundar, sondar, alargar, refinar, pivotar, redirecionar, testar-alternativa, reformular, nova-hipotese, abrir-linha, contestar, encerrar, parar-inconclusivo, escalar. Escolha um, grave o passo com `motivado_por` (pivô também com `pai` e `pivo{chave, alvo}`; refinamento com `refina` e `mudou{o_que, por_que}`) e registre cada afirmação com `base`, `confianca`, `sustentada_por` e `avalia_hipoteses`. Gatilho é sugestão: ignorar um pede justificativa no passo ou numa `decisao`.
   Concluído quando o resultado novo tiver virado afirmação ou lacuna e o próximo movimento estiver gravado.
5. **Conteste antes do veredito.** `python3 scripts/cases.py ach <caso> --linha L-…` grava a matriz; antes do julgamento ICD 203, liste as premissas (Key Assumptions Check, técnica `julgamento.premissas`). Gere o pacote e a revisão isolada:
   `python3 scripts/cases.py pacote <caso> --papel contestador` e `python3 scripts/cases.py revisar <caso> --papel contestador --runtime <runtime>`. Responda cada objeção com passo, `correcao` ou `decisao`; objeção grave depois das rodadas do vocabulário vira `escalar`.
   Concluído quando toda objeção tiver resposta gravada; na atribuição, quando a rodada for de contexto isolado ou sequencial limpo.
6. **Encerre.** Grave a `transicao` da linha para `encerrada(desfecho)` com escopo, janela, fontes com cobertura e `revisar_quando`; ou `suspensa(motivo)`. Gere o relatório e escreva só os blocos `escrever:`:
   `python3 scripts/cases.py relatorio <caso>`, depois `python3 scripts/cases.py check <caso>` e `python3 scripts/cases.py index`.
   Escreva os blocos em prosa completa, com o raciocínio e os IDs, seguindo `references/escrita-relatorio.md`; o comando grava também `relatorio.html` (visual, interativo, uso interno).
   Concluído quando o `check` sair sem erro, cada frase do relatório citar um ID do ledger, `kb:` ou URL, e o `case.md` disser a outra sessão o que fazer.

## Interpretação

- **Zero no resultado:** leia a `cobertura` do passo, não a contagem. `nao-verificada` ou `desconhecida` → ausência de evidência; `insuficiente(...)` → `lacuna` com a classe do motivo; só `verificada(controle, população, janela)` sustenta "não observado no escopo".
- **Truncado:** `parcial(truncado)` sustenta que existe (cota inferior de n), nunca contagem exata, raridade nem ausência. Estreite a janela ou conte antes de listar.
- **Contagem baixa:** abaixo do corte mínimo da técnica (`kbctl analitica <id>`) não há raridade nem desvio: triagem um a um (C3), não estatística.
- **Ruído:** muito resultado é sinal de hipótese larga demais. Refine (`refina`) em vez de ler tudo; cada recorte novo é passo novo.
- **ACH:** a ordem é por menos inconsistências, não por mais consistências. Evidência que todas as hipóteses explicam não é diagnóstica e não move a ordem.
- **Julgamento:** palavra e faixa do ICD 203 vêm do vocabulário (`eixos.icd203`); confiança analítica (`alta`, `media`, `baixa`) é sobre a base, separada da probabilidade.

Exemplo trabalhado. Pergunta: "a linha do rundll32 tem um resultado observado; o que faço agora?"

<!-- exemplo: proximo -->
```bash
python3 scripts/cases.py proximo 2026-11-20-rundll32
```

```text
L-0001 rundll32 incomum em wks-001 [C1; aberta]
- pivotar: E-0001 é novo e ainda não motivou pivô (passo com `pai`, `pivo` e `motivado_por: E-0001`) [E-0001]
- nova-hipotese: linha sem alternativa benigna ou nula pré-registrada (exigida para veredito, R-V8) [H-0001]
  ACH (menos inconsistências primeiro): H-0001 (0)
```

Leitura: o resultado observado ainda não sustenta nada sobre H-0001, porque não há alternativa contra a qual ele seja diagnóstico. A ordem certa é pré-registrar a benigna ("DLL de software inventariado", com `refuta_se` próprio) e só então pivotar pela conexão de E-0001, com `motivado_por: E-0001`. Uma ACH com uma hipótese só é ordem vazia.

## Suficiência e parada

- **C14:** julgamento com confiança, alternativas descartadas por evidência citada e indicadores de mudança (`indicadores[{observavel, direcao, como_vigiar}]`). O critério genérico está em `scripts/kbctl capacidade C14`.
- **Pare** quando a suficiência da capacidade servida estiver atingida, quando o `proximo` sugerir `parar-inconclusivo` (orçamento ou pivôs sem novidade) ou quando o escopo de C15 fechar. Desfecho `inconclusivo` leva motivo (R-V11).
- **Classes de pivô** (para escolher o próximo): entidade, tempo, fonte, infraestrutura e mecanismo. Pivô por mecanismo é o único que propaga causalidade.
- **Atribuição:** ACH gravada, duas fontes independentes, contestação isolada e rótulo "consistente com" até a revisão aceitar.

## Ponteiros

- Regra citada por ID (R-V, R-G, R-T, R-A, G-): `scripts/kbctl regras <id>`.
- Termo do harness: `scripts/kbctl termo <termo>`.
- Atribuição a partir de OSINT de pessoa ou empresa: a coleta segue em `osint-investigation`; o julgamento volta aqui.
- Relatório para gestão ou MISP: `python3 scripts/cases.py relatorio <caso> --publico gestao` ou `--exportar misp`.
- Handover para IR, detecção, CTI ou backlog: `python3 scripts/cases.py handover <caso> --destino <destino> --afirmacao A-…`.
