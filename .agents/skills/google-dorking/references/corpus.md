# Análise do corpus `knowledge/dorks-corpus/`

Contagens atuais: `dorkctl.py stats`. Este arquivo guarda o raciocínio por trás delas (build de 2026-11-07: 32.277 linhas, 19.838 únicas).

## Fontes

| Arquivo | Conteúdo | Valor |
|---|---|---|
| `cheatsheet.md` | Operadores, exemplos, avisos legais | Base de `operators.md`, com correções |
| `list.md` | Coleção BullsEye0, 13 mil linhas | Principal fonte de dorks com operadores |
| `list2.md` | Foco em `inurl:` com parâmetros, aspas duplicadas | Muito parâmetro; cerca de 80% não aparece em `list.md` (868 de 4.197 em comum) |
| `list3.md` | "7000 dorks", blocos repetidos | Quase só formas `arquivo.php?param=` |

## O que a limpeza revelou

- **38% de duplicatas (12.248 linhas).** Muitas diferiam só pelas aspas tipográficas ou por escapes.
- **65% das únicas (12.973) são formas de parâmetro.** Isoladas, servem para achar alvos de injeção em massa. Por isso viraram o pacote gerado `param-surface`: nomes de parâmetro agrupados por função, em poucas consultas por domínio.
- **Corpus antigo.** Abundam produtos e versões dos anos 2000. Menos de 1% é de DevOps ou nuvem (30 dorks). Por isso os pacotes curados de `data/packs.json` são a fonte padrão, e o catálogo é complemento.
- **779 entradas quebradas** (aspas ou parênteses desbalanceados, mojibake, operadores colados como `inurlUgallery`, concatenações). Ficam marcadas e fora dos planos; `search --include-broken` as mostra.

## Decisões de projeto

- **Âncora obrigatória:** câmeras, ICS, painéis e parâmetros sem `site:` enumerariam terceiros. No plano, o catálogo sempre recebe `site:<domínio autorizado>`, que substitui qualquer `site:` original.
- **Pontuação e categorias são heurísticas** para ordenar e filtrar. Uma pontuação alta indica forma promissora, não eficácia comprovada no Google.
- **Sem cobertura de CPF/LGPD no corpus** (só `intext:"Portador do CPF"`). `personal-data-br` e `br-banking-fraud` foram escritos para o contexto do harness, sem validação contra o Google até a calibragem em um caso real.
