---
name: google-dorking
description: "Plataforma Google dorking com escopo e evidência: operadores (site:, filetype:, intitle:, inurl:), catálogo de 19 mil dorks e o CLI dorkctl. Use para escrever, corrigir ou explicar um dork, buscar no catálogo, montar uma campanha, executar consultas e triar resultados. Não use para auditar ativo próprio: use dork-exposure-audit; para caçar ameaça: dork-threat-hunt."
---

# Google dorking

Skill de **plataforma** do Google como fonte: operadores, catálogo, execução e triagem. O que procurar vem de `dork-exposure-audit` (ativo próprio) ou `dork-threat-hunt` (ameaça).

## Armadilhas

- **Zero resultados vira "não está exposto"** → o Google oscila entre execuções idênticas e o índice não é completo → zero é **inconclusivo**: o `run` tenta três vezes e relata `zero_results_inconclusive`; declare como lacuna e calibre.
- **`WebSearch` "executou" o dork** → ela ignora operadores (testado: `site:python.org filetype:pdf` trouxe openSUSE e AliExpress) → use-a só para pesquisa geral e registre como busca comum, nunca como execução de dork.
- **`ext:` não filtra o tipo** → no teste real `ext:` não restringiu por extensão → use `filetype:`; o `lint` avisa (`ext-unreliable`).
- **HTTP 400 na Serper** → a conta gratuita rejeita `intext:` → acrescente `--drop-intext`, que registra na evidência a consulta realmente enviada.
- **Marca genérica devolve homônimos** → o nome da marca aparece em contextos sem relação → acrescente um termo do setor ou o domínio oficial como exclusão antes de executar.
- **Abrir o resultado alerta o operador ou baixa dado de vítima** → acesso direto expõe o seu IP e copia o conteúdo → valide da menor para a maior interação, como em [`references/handling.md`](references/handling.md).

## Comece por

Trabalhe a partir da raiz do projeto. O motor é `D=.agents/skills/google-dorking/scripts/dorkctl.py`; veja as opções com `python3 $D <comando> -h`.

Todo dork tem uma **âncora**: um domínio autorizado, marca, IOC, ator ou família de malware. O `dorkctl` recusa alvos em sufixo público e só emite dorks do catálogo com `site:<domínio autorizado>`. Pedidos de varredura ampla (toda câmera exposta, todo `.gov`, alvos vulneráveis em massa) ficam de fora: proponha a versão ancorada ao ativo do caso.

## Procedimento

1. **Enquadre.** Registre a pergunta, a âncora e a base de autorização (ativo próprio, ticket, caso). Sem base clara, pergunte antes de seguir. Concluído quando a base couber em `--scope-note`.
2. **Escolha o caminho.**
   - Auditar ativos da organização: siga `dork-exposure-audit`.
   - Caçar abuso de marca, IOC, ator ou malware: siga `dork-threat-hunt`.
   - Consulta avulsa: leia [`references/operators.md`](references/operators.md), escreva a consulta e valide com `lint`.
3. **Planeje.** `python3 $D plan --case <id> --mode audit|hunt --scope-note "..." [âncoras]` grava `plan.json` e `plan.md` em `cases/<id>/` (o mesmo diretório do caso; crie-o antes com `python3 scripts/cases.py new`). Veja os pacotes com `packs`; `search --text <regex> --cat <categoria>` encontra dorks no catálogo, e `--catalog-cats` os inclui no plano. Concluído quando `rejected_by_lint` e `skipped_missing_anchor` estiverem explicados.
4. **Execute** pelo primeiro caminho disponível:
   - Com `SERPER_API_KEY` ou `SERPAPI_API_KEY`: `python3 $D run <caso> --backend serper --min-severity high --max-queries 25`. Comece pelas severidades altas e confirme com o usuário antes de gastar cota em planos grandes; na Serper gratuita, `--drop-intext`.
   - Sem chave: entregue ao usuário os links de `plan.md` e importe os resultados com `python3 $D ingest cases/<id> <QID> <arquivo>` (o diretório do caso; `url<TAB>título<TAB>trecho`).

   Em caso com ledger, `run` e `ingest` gravam cada consulta como evidência (`ferramenta:dorkctl`) e regeneram `evidence-log.md`. Relate falhas e cortes de cota exatamente como o `run` os informar. Concluído quando cada consulta planejada estiver executada ou declarada como pendente.
5. **Trie.** `python3 $D triage <caso>` gera `triage.md`. Leia [`references/handling.md`](references/handling.md) antes de abrir qualquer resultado. Concluído quando toda linha `needs-review` tiver um veredito ou estiver listada como pendente.
6. **Reporte** no formato de `references/handling.md`, com as consultas não executadas na seção de lacunas.

## Interpretação

- **Zero:** inconclusivo (ver Armadilhas). Para investigar, rode `calibrate` e afrouxe a consulta, um filtro por vez.
- **Ruído:** exclusões vindas do próprio resultado (`-site:`, `-inurl:` do que se repete).
- **Truncado:** o Google limita as páginas de resultado; fatie por `filetype:`, subdomínio ou janela de datas.
- **Um hit:** candidato, no máximo `não verificado` até a validação.

Exemplo trabalhado. Pergunta: "esse dork acha dump SQL exposto no nosso domínio?"

<!-- exemplo: lint-ext -->
```bash
python3 .agents/skills/google-dorking/scripts/dorkctl.py lint 'site:empresa.com.br ext:sql "INSERT INTO"'
python3 .agents/skills/google-dorking/scripts/dorkctl.py lint 'site:empresa.com.br filetype:sql "INSERT INTO"'
```

```text
"code": "ext-unreliable",
"message": "ext: não filtrou por tipo no teste real; use filetype:"
"query": "site:empresa.com.br filetype:sql \"INSERT INTO\"",
"findings": [],
```

Leitura: a primeira forma passa sem erro, mas `ext:` não restringe o tipo no Google atual e traria páginas que só mencionam "sql"; a segunda, com `filetype:`, sai limpa do `lint`. Mesmo assim, zero resultados com ela não prova ausência de dump: é inconclusivo.

## Ponteiros

- Operadores e sintaxe: [`references/operators.md`](references/operators.md), ao escrever ou corrigir uma consulta avulsa.
- Manuseio, validação, vereditos e relatório: [`references/handling.md`](references/handling.md), antes de abrir qualquer resultado.
- Origem e decisões do catálogo: [`references/corpus.md`](references/corpus.md), ao alterar `knowledge/dorks-corpus/`.

### Manutenção

Depois de alterar `knowledge/dorks-corpus/`, rode `scripts/build_catalog.py`. Depois de alterar código ou pacotes, rode `scripts/test_dorkctl.py`. 
