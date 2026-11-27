# Operadores e construção de consultas

O Google muda operadores sem aviso. Esta tabela consolida `knowledge/dorks-corpus/cheatsheet.md`, `vendor/osint-agent-skills/knowledge/techniques/google-dorks.md`, pesquisa de 2026-11 e o teste real abaixo. Refaça a calibragem com `dorkctl.py calibrate` quando um operador parecer estranho.

## Teste real (2026-11-07, Serper em conta gratuita, poucas amostras)

| Forma | Observado |
|---|---|
| `site:`, `-site:`, `site:*.dominio` | Filtraram como esperado |
| `filetype:pdf` | Trouxe PDFs |
| `ext:pdf` | **Não filtrou**: trouxe páginas sobre PDF. O `plan` converte `ext:` do catálogo em `filetype:` |
| `intitle:` e `OR` entre `intitle:` | Funcionaram |
| `inurl:` | Impreciso: alguns resultados sem o termo na URL |
| `(filetype:a OR filetype:b)` | Funcionou, mas instável |
| `intext:` | **HTTP 400 em conta gratuita** ("Query pattern not allowed for free accounts"). Use `run --drop-intext` ou contrate plano pago |
| `num` acima de 10 | **HTTP 400 em conta gratuita**, com a mesma mensagem de `intext:`. Mantenha `--num 10` e fatie por UF ou setor |
| Repetir a mesma consulta | **Instável**: em 2 de 4 formas, 10 resultados e depois 0; outra forma fez 0 e depois 10 |

Por causa dessa instabilidade, `run` tenta de novo duas vezes e lista os zeros em `zero_results_inconclusive`. Zero resultados nunca significa "sem exposição", e dois conjuntos de resultados da mesma consulta podem diferir.

## Operadores

| Operador | Uso | Estado |
|---|---|---|
| `site:` | Domínio, subdomínio ou caminho | Núcleo; o mais confiável |
| `-site:` | Exclui host, ex.: `-site:www.a.com` | Núcleo |
| `"frase"` | Termo ou frase exata | Núcleo; o Google ainda pode aproximar |
| `-termo` | Exclusão | Núcleo |
| `OR`, `\|`, `( )` | Alternativas e agrupamento | Núcleo; `OR` sempre em maiúsculas |
| `filetype:` | Extensão indexada | Núcleo; padrão desta skill |
| `ext:` | Tratado como sinônimo pelas fontes | Falhou no teste real, apesar de aparecer em 354 dorks do corpus; use `filetype:` |
| `intitle:`, `inurl:`, `intext:` | Título, URL, corpo | Núcleo |
| `allintitle:`, `allinurl:`, `allintext:` | Todos os termos no campo | Absorvem o resto da consulta; prefira repetir o operador simples |
| `*` | Curinga dentro de frase | Útil, impreciso |
| `100..200` | Intervalo numérico | Funciona; substitui `numrange:` |
| `before:`, `after:` | Datas `AAAA-MM-DD` | Aproximados: as fontes divergem entre publicação e indexação. Sem valor como prova de data |
| `AROUND(n)` | Proximidade | Instável fora do Scholar e do Books |
| `cache:`, `related:`, `link:`, `info:`, `phonebook:`, `daterange:`, `numrange:`, `inanchor:` | Legados | O `lint` rejeita. Para histórico use `wayback_cdx` |

## Correções ao material de origem

- `site:a.com -www` só exclui a palavra `www`; escreva `site:a.com -site:www.a.com`.
- `&num=100` deixou de funcionar em setembro de 2025. Fatie as consultas.
- `related:` ainda aparece como ativo no guia do repositório OSINT; o cheatsheet o marca como removido, e esta tabela segue o cheatsheet.
- `+` e `&` não têm efeito, e variar maiúsculas (`admin.PhP`) não amplia resultados.
- O limite que o `lint` aplica é o de 32 palavras. A regra de "dez operadores" do guia OSINT não tem fonte; trate-a como heurística.
- A Custom Search JSON API do Google fechou para novos clientes e encerra em 2027-01-01. Por isso os backends são Serper e SerpAPI.

## Forma de uma boa consulta

`[âncora] [local] [conteúdo] [exclusões]`

```text
site:empresa.com.br (filetype:xlsx OR filetype:csv) (cpf OR "data de nascimento") -inurl:modelo
```

1. **Âncora:** `site:` para ativos próprios, frase exata (`"empresa.com.br"`) somada a `-site:` para o que está fora deles.
2. **Local:** tipo de arquivo ou parte da URL onde o achado viveria.
3. **Conteúdo:** marcadores específicos, nos idiomas do alvo. Prefira os que só aparecem no artefato real (`"-- phpMyAdmin SQL Dump"` em vez de `sql`).
4. **Exclusões:** adicione depois de ver o ruído real.

Ajuste um filtro por vez e registre cada variação que valer como evidência.
