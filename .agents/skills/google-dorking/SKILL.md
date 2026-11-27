---
name: google-dorking
description: Google dorking com escopo e evidência, usando operadores (site:, filetype:, intitle:, inurl:), catálogo de 19 mil dorks e o CLI dorkctl. Use para escrever, corrigir ou explicar um dork, buscar no catálogo, montar uma campanha, executar consultas e triar resultados. Para auditoria de exposição use dork-exposure-audit; para caça a ameaças, dork-threat-hunt.
---

# Google dorking

Trabalhe a partir da raiz do projeto. O motor é `D=.agents/skills/google-dorking/scripts/dorkctl.py`; veja as opções com `python3 $D <comando> -h`.

Todo dork tem uma **âncora**: um domínio autorizado, marca, IOC, ator ou família de malware. O `dorkctl` recusa alvos em sufixo público e só emite dorks do catálogo com `site:<domínio autorizado>`. Pedidos de varredura ampla (toda câmera exposta, todo `.gov`, alvos vulneráveis em massa) ficam de fora: proponha a versão ancorada ao ativo do caso.

## Fluxo

1. **Enquadre.** Registre a pergunta, a âncora e a base de autorização (ativo próprio, ticket, caso). Sem base clara, pergunte antes de seguir. Concluído quando a base couber em `--scope-note`.
2. **Escolha o caminho.**
   - Auditar ativos da organização: siga `dork-exposure-audit`.
   - Caçar abuso de marca, IOC, ator ou malware: siga `dork-threat-hunt`.
   - Consulta avulsa: leia [`references/operators.md`](references/operators.md), escreva a consulta e valide com `lint`.
3. **Planeje.** `python3 $D plan --case <id> --mode audit|hunt --scope-note "..." [âncoras]` grava `plan.json` e `plan.md` em `cases/<id>/` (o mesmo diretório do caso; crie-o antes com `python3 scripts/cases.py new`). Veja os pacotes com `packs`; `search --text <regex> --cat <categoria>` encontra dorks no catálogo, e `--catalog-cats` os inclui no plano. Concluído quando `rejected_by_lint` e `skipped_missing_anchor` estiverem explicados.
4. **Execute** pelo primeiro caminho disponível:
   - Com `SERPER_API_KEY` ou `SERPAPI_API_KEY`: `python3 $D run <caso> --backend serper --min-severity high --max-queries 25`. Comece pelas severidades altas e confirme com o usuário antes de gastar cota em planos grandes. A conta gratuita da Serper rejeita `intext:` com HTTP 400: nesse caso acrescente `--drop-intext`, que registra na evidência a consulta realmente enviada.
   - Sem chave: entregue ao usuário os links de `plan.md` e importe os resultados com `ingest <caso> <QID> <arquivo>` (`url<TAB>título<TAB>trecho`).

   `WebSearch` ignora operadores (testado: `site:python.org filetype:pdf` trouxe openSUSE e AliExpress). Use-a para pesquisa geral e registre qualquer resultado dela como busca comum, nunca como execução de dork. Relate falhas e cortes de cota exatamente como o `run` os informar. Concluído quando cada consulta planejada estiver executada ou declarada como pendente.
5. **Trie.** `python3 $D triage <caso>` gera `triage.md`. Leia [`references/handling.md`](references/handling.md) antes de abrir qualquer resultado. Concluído quando toda linha `needs-review` tiver um veredito ou estiver listada como pendente.
6. **Reporte** no formato de `references/handling.md`, com as consultas não executadas na seção de lacunas.

## Quando o resultado decepcionar

Os resultados oscilam entre execuções idênticas, e zero é **inconclusivo**: `run` tenta três vezes e relata `zero_results_inconclusive`. Declare essas consultas como lacuna, sem concluir ausência. Para investigar, rode `calibrate` e afrouxe a consulta, um filtro por vez. Excesso de ruído pede exclusões vindas do próprio resultado. Para contornar o limite de páginas do Google, fatie por `filetype:`, subdomínio ou janela de datas.

## Manutenção

Depois de alterar `knowledge/dorks-corpus/`, rode `scripts/build_catalog.py`. Depois de alterar código ou pacotes, rode `scripts/test_dorkctl.py`. As decisões sobre o material de origem estão em [`references/corpus.md`](references/corpus.md).
