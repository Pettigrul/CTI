# Escrita do relatório

O relatório tem dois leitores: quem decide (lê o resumo e as ações) e quem revisa ou continua o caso (lê tudo e confere cada ID). Os blocos `gerado:` trazem os dados; os blocos `escrever:` trazem o raciocínio, e é nesse texto que o relatório é bom ou ruim. Texto curto não economiza tempo do leitor: ele o obriga a reconstruir o raciocínio a partir das tabelas.

## Regras

- **Prosa, não telegrama.** Parágrafos completos, com sujeito e verbo. Lista só nas ações e quando a ordem importa.
- **Cada afirmação aponta para o registro.** Cite o ID entre colchetes logo após o fato: `[A-0003]`, `[E-0012]`, `[G-0002]`. Uma frase sem ID é opinião; se for opinião, diga que é.
- **Rótulo de confiança junto do fato.** Confirmado, Provável ou Não verificado, com o porquê (fonte, cobertura, independência das evidências).
- **Mostre o raciocínio.** Do dado à conclusão: o que foi observado, como foi interpretado, que alternativa benigna foi considerada e por que caiu. Causalidade só com mecanismo (`relacao-comprovada`).
- **Nomeie o que falta.** Lacuna que muda a conclusão vai no resumo e na conclusão, com o G-id e o dado que a fecharia.
- **Diga o impacto para o banco.** Cliente, fraude, operação, regulatório (BACEN, LGPD), reputação; sem exagero e sem minimizar.
- **Negativa só com cobertura verificada.** Sem ela, escreva "ausência de evidência no escopo X" e cite a lacuna.

## Tamanho de referência

| Bloco | Mínimo | Conteúdo |
|---|---|---|
| `resumo` | 2–4 parágrafos (~150–300 palavras) | pergunta e por que importa; veredito, severidade, impacto; confiança e o que a sustenta; lacuna que mais pesa; ação mais urgente |
| `achados-L-xxxx` | um parágrafo de 3–6 frases por achado | observação e fonte; interpretação; alternativa descartada; rótulo |
| `conclusao` | 2–3 parágrafos (~120–250 palavras) | resposta direta à pergunta; cadeia de raciocínio com IDs; o que muda; o que segue aberto |
| `acoes` | uma linha rica por ação | o quê, quem (SOC, CSIRT, Fraude, Jurídico, TI), prazo, A-id que justifica, como verificar |
| `narrativa` | parágrafos em ordem cronológica | uma frase por fato com nó, aresta ou E-id; feche com o que a narrativa não explica |

`cases.py relatorio` avisa (não bloqueia) quando um bloco escrito fica abaixo do mínimo ou não cita nenhum ID. O especialista decide; o aviso só lembra.

## Exemplo de parágrafo de achado

> O domínio `exemplo-cobranca.example` hospeda uma página que copia o login do internet banking, com o logotipo e os textos da marca, e foi registrado três dias antes do primeiro acesso de cliente reportado [A-0004] [E-0007]. A alternativa benigna (página de campanha legítima hospedada por agência) foi descartada: o registrante não consta no cadastro de fornecedores e o formulário envia credenciais para um bot de Telegram [E-0009]. Confirmado: o conteúdo foi capturado em duas varreduras independentes, com 12 h de intervalo.

## Versão HTML

Cada `cases.py relatorio` grava também `relatorio.html` (e `relatorio-publico.html` no `--publico`), autocontido, sem rede, com o design system: capa, indicadores, panorama (confiança, avaliação, fontes, linhas, linha do tempo, ATT&CK, grafo, ACH, lacunas), IDs clicáveis que abrem o registro e tabela de IOCs com filtro, defang e exportação CSV. O markdown continua sendo o entregável oficial; o HTML é derivado e se regenera a cada `relatorio`. Para um relatório markdown sem ledger (legado): `cases.py relatorio --html caminho/relatorio.md`. `--sem-html` desliga.

O HTML carrega o material de marca do design system: uso interno, nunca publicar fora do ambiente autorizado. O `templates/relatorio-html/ds.css` e o `marca.json` são gerados do `design-system/` local por `scripts/build-relatorio-html.sh` e ficam fora do git; sem eles, o HTML sai sem o design system e o `relatorio` avisa.
