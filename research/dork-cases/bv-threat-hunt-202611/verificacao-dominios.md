# Verificação de titularidade dos links sinalizados

**Data:** 2026-11-07. **Base:** todos os links de `relatorio.md` e `iocs.csv`. **Classificação:** uso interno; contém links ativos e suspeitos, e nomes de clientes em dois links do Scribd. Não clique nos links suspeitos fora de um ambiente isolado.

## Resultado

**Nenhum site com imitação validada está registrado em nome do BV.** Dos 57 links verificados, 7 são comprovadamente do grupo BV. Os demais estão em nome de terceiros, em plataformas ou com titular oculto.

Na lista de 16 imitações, 11 links usam domínio próprio, em nome de terceiro ou com titular oculto. Os outros 5 ficam em plataformas (Netlify, Lovable e Vercel), onde a conta do criador não é pública. Para titular oculto e plataforma, o resultado significa "nenhum vínculo encontrado", não prova absoluta.

**Antes de agir:**

- Cruze esta lista com o inventário interno de domínios e fornecedores do BV antes de pedir derrubadas.
- Não abra os links suspeitos fora de um ambiente isolado.
- Não repasse os dois links do Scribd: as URLs trazem nomes de clientes e foram mantidas completas a pedido.

**Correção:** a resposta dada no terminal citava 6 links em plataformas. O número certo é 5.

| Resultado | Links | Significado |
|---|---|---|
| Do BV | 7 | Registro.br mostra titular do grupo e DNS na Akamai, como nos domínios oficiais |
| Não é do BV, com vínculo indicado | 2 | Titular é terceiro, mas há citação ou campanha em página oficial |
| Não é do BV, fornecedor a confirmar | 7 | Titular é terceiro ou plataforma; o vínculo não foi comprovado |
| Sem vínculo: imitação | 16 | 14 confirmadas por captura de tela, 1 provável e 1 subdomínio sem captura própria |
| Sem vínculo: suspeito ou não analisado | 16 | Sem validação visual completa |
| Sem vínculo: descartado | 8 | Sem imitação do BV |
| Referência | 1 | Notícia, não é suspeito |

## Como foi verificado

- **Referência do BV:**

| Domínio | Titular no Registro.br | CNPJ |
|---|---|---|
| `bv.com.br`, `bvfinanceira.com.br` | BV Financeira S/A | 01.149.953/0001-89 |
| `bancobv.com.br`, `bancovotorantim.com.br` | Banco Votorantim S/A | 59.588.111/0001-03 |
| `bvrelacionar.com.br` | BV Leasing Arrendamento Mercantil S/A | 01.858.774/0001-10 |

- **Fontes:** Registro.br (RDAP) para `.br`; WHOIS e RDAP para os demais; DNS via Google. Os sites suspeitos não foram acessados.
- **Limites:**
  - **Titular oculto:** WHOIS com privacidade não mostra o dono. Nesses casos, o resultado significa "nenhum vínculo encontrado", não prova definitiva.
  - **Plataformas:** em `netlify.app`, `vercel.app`, `lovable.app`, `weebly.com` e `run.app`, a dona do domínio é a plataforma, e a conta que criou o site não é pública.
  - **Falhas de consulta:** o `rdap.org` limitou parte das consultas (429), e para esses domínios usei o WHOIS. As páginas oficiais do BV não responderam (tempo esgotado); a citação oficial vem dos trechos indexados pelo Google.
  - **Confirmação final:** só o inventário interno de domínios e fornecedores do BV dá a palavra final. Vale cruzá-lo antes de pedir qualquer derrubada.

## 1. Do BV

| Link | Titular | Resultado |
|---|---|---|
| `https://www.bv.com.br/` | BV Financeira S/A | Do BV |
| `https://www.bv.com.br/boletos` | BV Financeira S/A | Do BV; endereço exibido de forma invertida pelo clone |
| `https://www.bancobv.com.br/` | Banco Votorantim S/A | Do BV |
| `https://www.bvfinanceira.com.br/` | BV Financeira S/A | Do BV |
| `https://www.bancovotorantim.com.br/` | Banco Votorantim S/A | Do BV |
| `https://developers-uat.bancovotorantim.com.br/` | Banco Votorantim S/A (domínio pai) | Do BV; é exposição própria, não imitação |
| `https://bvrelacionar.com.br/` | BV Leasing Arrendamento Mercantil S/A | Do BV |

## 2. Não é do BV, com vínculo indicado

| Link | Titular | Resultado |
|---|---|---|
| `https://www.promoganhomais.com.br/` | Rede Magic Ltda., CNPJ 04.002.375/0001-41 | Terceiro. Página oficial do BV cita o site e a promoção. Provável agência. Domínio hoje inativo no Registro.br |
| `https://www.promoentreemcampo.com.br/` | Rede Magic Ltda., CNPJ 04.002.375/0001-41 | Terceiro, mesmo titular. Página oficial cita a campanha "Entre em campo", mas não vi o endereço citado. Confirmar com Marketing |

## 3. Não é do BV, fornecedor a confirmar

| Link | Titular | Resultado |
|---|---|---|
| `https://www.bancobvestagio.com.br/` | Matchbox Tecnologia em Recursos Humanos Ltda., CNPJ 14.434.244/0001-97 | Terceiro. Parece edição anterior do estágio; vínculo não comprovado. Inativo |
| `https://www.bancobvestagio2026.com.br/` | Colina Tech Ltda., CNPJ 44.170.032/0001-00 | **Terceiro; sem vínculo encontrado. Ativo. Confirmar com RH** |
| `https://bvauto-admin-stage.devpartner.com.br/` | Devpartner Tecnologia da Informação Ltda., CNPJ 07.121.836/0001-93 | Terceiro. Título "Portal BV" sugere fornecedor |
| `http://h-bancobv.projuris.com.br/` | Starian Sistemas S/A, CNPJ 58.690.015/0001-09 | Terceiro. O BV tem `projuris.bancovotorantim.com.br`, o que sugere fornecedor |
| `http://bancobv.connect.digitalengage.app/` | Oculto; registrado em 2026-05-12 via GoDaddy | Sem vínculo comprovado. Domínio pai é recente; confirmar |
| `http://fn23621-genesys-a3s-bancobv.sa-east-1.aws.snowflake.app/` | Plataforma Snowflake | Conta não pública. Parece instância de fornecedor |
| `http://agility-bancobv--uat-2332--dev.sandbox.my.site.com/` | Plataforma Salesforce | Conta não pública. Parece ambiente de teste de fornecedor |

## 4. Sem vínculo com o BV: imitação validada

| Link | Titular ou plataforma | Resultado |
|---|---|---|
| `https://bvaprovado.online/` | Oculto; GoDaddy, criado em 2026-08-18 | Não é do BV; imitação confirmada. Ativo |
| `https://consultepresselhoje.com.br/` | Pessoa física, CPF mascarado | Não é do BV; imitação confirmada. Inativo |
| `https://www.acessocreditobv.online/` | Oculto; NameSilo, criado em 2026-07-24 | Não é do BV; imitação confirmada. Ativo |
| `https://bvcredito.click/` | Oculto; Dynadot, criado em 2026-07-29 | Não é do BV; imitação confirmada em julho. Ativo |
| `https://app.bvcredito.click/` | Oculto; Dynadot | Não é do BV; mesmo domínio, sem captura própria. Ativo |
| `https://boletos.space/` | Oculto; Hostinger | Não é do BV; imitação confirmada. Ativo |
| `https://www.boletobrasil.com/` | Oculto; Hostinger, criado em 2026-04-25 | Não é do BV; imitação confirmada. Ativo |
| `http://oferta.financeiro.fun/` | Oculto; Hostinger | Não é do BV; imitação confirmada. Sem DNS hoje |
| `https://bancobv.netlify.app/` | Plataforma Netlify | Conta não pública; imitação confirmada. Ativo |
| `https://bvboleto.netlify.app/` | Plataforma Netlify | Conta não pública; imitação provável. Ativo |
| `https://bvfinanceira.lovable.app/` | Plataforma Lovable | Conta não pública; imitação confirmada. Ativo |
| `https://bvboleto.lovable.app/` | Plataforma Lovable | Conta não pública; imitação confirmada. Ativo |
| `https://bvfinanceira.vercel.app/` | Plataforma Vercel | Conta não pública; imitação confirmada. Ativo |
| `https://financiabv.online/` | Oculto; Hostinger | Não é do BV; imitação confirmada. Sem DNS hoje |
| `https://acessoriamais.online/` | Oculto; GoDaddy | Não é do BV; imitação confirmada. Venceu em 2026-10-27 |
| `https://www.xn--execuoativosbvgmac-5sb3f.com.br/` | "Gmac Leilões", pessoa física, CPF mascarado | Não é do BV; alega ser "agente exclusivo". Ativo. Checar se é correspondente |

## 5. Sem vínculo com o BV: suspeitos ou não analisados

| Link | Titular ou plataforma | Resultado |
|---|---|---|
| `https://limitesbvaprovado.com/` | Oculto; Hostinger | Não é do BV; imitação provável. Sem DNS hoje |
| `http://webminhabvmeuslimitesdecredito.firewall-gateway.com/` | Serviço de DNS dinâmico; IP da DigitalOcean | Não é do BV; nome imita "Minha BV". Ativo |
| `https://emprestimobv.weebly.com/` | Plataforma Weebly | Conta não pública; suspeito |
| `https://bvcreditoonline.com/` | Oculto; Dynadot, criado em 2026-09-01 | Não é do BV; suspeito pelo nome |
| `https://www.quitarbvfinanceira.com/` | Oculto, estado MT; criado em 2026-06-08 | Não é do BV; suspeito pelo nome |
| `https://www.facebook.com/p/Agiota-Online-100063710550442/` | Página no Facebook | Não é do BV; suspeito |
| `https://www.facebook.com/groups/1409261462955981/` | Grupo no Facebook | Não é do BV; suspeito |
| `https://pt.scribd.com/document/965808278/CONTRATO-SEGURO-BANCO-VOTORANTIM-Debora-Regina-Silva-2` | Usuário do Scribd | Não é do BV; documento de cliente exposto |
| `https://es.scribd.com/document/985572499/Vitor-Hugo-Da-Silva` | Usuário do Scribd | Não é do BV; documento de cliente exposto |
| `https://ftp.blok-knives.co.uk/luxury-edge/bv-financeira-login-accessing-pseiminha-bv-1767648385` | Terceiro; titular oculto | Não é do BV; spam SEO |
| `https://chapmanspingola.ngagecontent.com/ngagecontent-news/bv-financeira-login-accessing-pseiminha-bv-1767648385` | Terceiro; titular oculto | Não é do BV; spam SEO |
| `https://www.easycredito.me/parceiros/bv` | Oculto | Não é do BV; não analisado |
| `https://migration-frontend-106619059884.us-east1.run.app/` | Plataforma Google Cloud | Conta não pública; não analisado |
| `https://nknewz.com/r/bv-financiamento-de-veiculos/?utm_source=google&utm_campaign=gvn_23500216306&utm_medium=gvn&mb=gvn&pixel=AW-16753471792/8WQeCOLQrJAaELDi1rQ-&platform=google&gad_source=2&gad_campaignid=23500216306&gclid=Cj0KCQiAm9fLBhCQARIsAJoNOcud_yO72-i-Bm7nCK1VxE_jd45AebiXab8ea_oHZPRksdweycfPaScaAtkZEALw_wcB` | Oculto; NameCheap | Não é do BV; não analisado |
| `https://2viadeconta.com.br/boleto/2-via-boleto-bv-financeira-2-via-do-contrato-boletos-bv/` | Pessoa física, CPF mascarado | Não é do BV; não analisado |
| `http://bv.br.com/boletos` | Não localizado | Sem registro A e sem RDAP; é só texto exibido por um clone |

## 6. Sem vínculo com o BV: descartados

| Link | Titular | Resultado |
|---|---|---|
| `https://bancobva.com.br/` | Pessoa física, CPF mascarado; registro atual de 2026-10-02 | Não é do BV; vende IPTV |
| `https://www.creditobvempresas.shop/` | Oculto; Spaceship, criado em 2026-07-14 | Não é do BV; conteúdo sobre a Venezuela |
| `https://bvcredito.com/` | Oculto, estado RJ; criado em 2026-09-25 | Não é do BV; site vazio. **Monitorar:** domínio novo com nome da marca |
| `https://bancobv.ph/` | Não disponível | Não é do BV segundo a captura: estacionado e à venda |
| `https://de-bancobva.com/login` | Pessoa física na Alemanha, conforme WHOIS | Não é do BV; login genérico sem a marca |
| `https://minhabvs.bvsalud.org/client/controller/authentication/?lang=pt` | Biblioteca Virtual em Saúde | Não é do BV; homônimo |
| `https://t.me/s/yuriiroot?before=4837` | Canal no Telegram | Não é do BV. **Correção:** não oferece APK do BV; o post 4823 só cita o app oficial numa lista de um guia de root |
| `https://t.me/s/yuriiroot?before=4842` | Canal no Telegram | Não é do BV; mesmo post |

## 7. Referência

| Link | Resultado |
|---|---|
| `https://www.campograndenews.com.br/brasil/cidades/com-novas-vitimas-toda-semana-policia-faz-alerta-sobre-golpe-do-boleto-falso` | Veículo de imprensa; não é do BV nem suspeito |

## Itens de `iocs.csv` que não são links

| Indicador | Verificação | Resultado |
|---|---|---|
| `187.61.101.197` | AS53153, CINTE Telecom | Não é do BV |
| `158.173.2.28` | AS53107, EVEO S.A. | Não é do BV |
| `replit-verify=8fe94667-8b22-4469-9ea9-3f2ec75c23b6` | Token de verificação da Replit | Não atribuível a um titular |

Ficaram de fora os itens citados no relatório que não são alvo de verificação: `crt.sh`, `api.qrserver.com`, `*.ecs.*.on.aws` e os nomes de arquivos do caso.

## Mudanças em `relatorio.md`

- A linha das promoções passou a registrar que página oficial do BV cita a promoção "Com o BV eu ganho mais" e o site `promoganhomais`.
- A linha de `bvcredito.com` passou a recomendar monitoramento, pois o domínio foi criado em 2026-09-25.

## Uso do token `replit-verify`

### O que é

É um registro TXT público de DNS, usado para provar à Replit o controle de um domínio. Não é credencial: não dá acesso a nada e, sozinho, não identifica o operador.

### Tokens observados

| Token | `bvaprovado.online` | `consultepresselhoje.com.br` |
|---|---|---|
| `8fe94667-8b22-4469-9ea9-3f2ec75c23b6` | Sim | Sim |
| `86837f34-78f6-4369-8866-c8afc1842977` | Sim | Não visto |
| `13b30398-ac0c-42da-bd7a-f5c1456049b4` | Sim | Não visto |

Registros vistos pelo VirusTotal. O de `consultepresselhoje.com.br` é de outubro, e o domínio hoje está sem DNS; só uma base histórica consegue mostrá-lo agora.

### O que dá para fazer

1. **Procurar outros domínios:** buscar os tokens em bases históricas de DNS, como SecurityTrails, VirusTotal Intelligence ou Validin. Outro domínio com o mesmo valor é forte candidato à mesma campanha, mesmo que use outra marca.
2. **Reforçar a denúncia à Replit:** informar o token junto com os dois domínios ajuda a localizar o projeto ou a conta e a derrubar tudo de uma vez.
3. **Apoiar o caso jurídico:** o token é evidência técnica de ligação entre os dois sites. Com ordem judicial, o Jurídico pode pedir à Replit os dados da conta, como pagamentos e logs de acesso.
4. **Monitorar:** criar um alerta em ferramenta de DNS para avisar se o token aparecer em um domínio novo. Isso só detecta a campanha se o operador reaproveitar o token.

### Cuidados

- **Sem bloqueio direto:** o token não serve para regra de firewall ou proxy. Bloqueie os domínios.
- **O IP não ajuda:** `34.111.179.208` é compartilhado por outros clientes da Replit, e bloqueá-lo pode afetar sites legítimos.
- **Prova limitada:** dois domínios com o mesmo token indicam vínculo forte, mas não provam que é a mesma pessoa.
- **Escopo do token:** não sei se ele é único por conta ou por projeto; só a Replit pode confirmar.

## Investigação dos tokens (2026-11-07)

### Resultado

**Os três tokens de `bvaprovado.online` não apareceram em nenhum outro domínio ativo dos 76 comparados.** A ligação com `consultepresselhoje.com.br` continua a única por token, e o registro dele é histórico. A investigação encontrou um parente por outro caminho: `creditoaprovadopro.online` usa o mesmo modelo de página com outra marca.

### Como foi feito

1. Li os registros TXT atuais de `bvaprovado.online`, que confirmam os três tokens. `consultepresselhoje.com.br` segue sem DNS.
2. Listei no urlscan 76 hosts ligados à Replit no IP `34.111.179.208`, filtrando por termos de crédito e pelas ferramentas Utmify e Kwai.
3. Comparei os tokens desses hosts via DNS. Dos 76, 62 têm token, 11 estão sem DNS e nenhuma consulta falhou. Resultado bruto em `tokens_txt.json`.
4. Li as capturas públicas dos candidatos. Nenhum site suspeito foi acessado.

### Busca reversa nas bases

| Fonte | Resultado | Leitura |
|---|---|---|
| VirusTotal `search_vt` | 0 resultados para os 3 tokens | Inconclusivo: pode ser limite do plano ou da sintaxe |
| Google Threat Intelligence | 403, sem autorização | Não executado |
| SecurityTrails | 401, credencial rejeitada | Não executado |

**Sem uma dessas bases, não dá para afirmar que o token não existe em outros domínios.** Os 76 hosts são só o que o urlscan registrou, uma amostra dos clientes da Replit.

### O que foi encontrado

| Link | Relação | Evidência | Grau |
|---|---|---|---|
| `https://creditoaprovadopro.online/` | Mesmo modelo de `bvaprovado.online`, com a marca "AGIL" em verde | Captura de 2026-10-05: mesmo texto "Até R$ 30.000 na sua conta hoje", mesmo simulador e selos. Mesma pilha Replit, Utmify e Kwai | Moderado: um modelo pode ser vendido ou copiado |
| `http://financeirocreditoativos.com/` | Compartilha o token `d2e0a0fe-1d7e-4881-9088-408433d04545` com `creditoaprovadopro.online` | Registros TXT atuais; publica 8 tokens. A captura mostra um blog da marca "iCred" | Forte com `creditoaprovadopro.online` |
| `https://acessocredis.digital/` | Compartilha o token `8eb3c55e-b394-475b-8a12-1a4706e09029` com `financeirocreditoativos.com` | Registros TXT atuais. A captura mostra simulação da marca "iCred" | Forte com `financeirocreditoativos.com` |

**Cadeia observada:**

`bvaprovado.online` → (modelo) → `creditoaprovadopro.online` → (token) → `financeirocreditoativos.com` → (token) → `acessocredis.digital`

O primeiro elo é o mais fraco, por ser só visual. **Não dá para afirmar que as quatro páginas têm o mesmo operador.** Nenhuma destas três exibe a marca BV nas capturas analisadas, então elas não entram na contagem de imitações do BV.

### O que isto ensina sobre o token

- **Token compartilhado parece indicar projeto comum:** outros pares têm nomes claramente relacionados, como `rexcredito.com` e `rexcredit.net`. Isso reforça o vínculo de `consultepresselhoje.com.br` com `bvaprovado.online`, mas segue sendo inferência; só a Replit pode confirmar.
- **O token não é exclusivo de um domínio:** um mesmo domínio pode publicar vários, e `financeirocreditoativos.com` tem 8. Vários tokens antigos podem permanecer no DNS.

### Fora do escopo

A mesma infraestrutura hospeda nomes que sugerem outras marcas e órgãos, como `cnhbrasilsocialgovbr.org`, `gov.recuperarsenha.org`, `maquininha-brb.com`, `maquininha-pagbank.com` e `desenrolahoje.online`; este último exibe a identidade do gov.br na captura. Não foram analisados, e nada os liga ao operador do BV. O IP é compartilhado, então estar nele não prova relação. Podem ser úteis para o time de inteligência ou um grupo setorial de fraude.

### Próximos passos

1. **Denúncia à Replit:** citar os 3 tokens, `bvaprovado.online` e `consultepresselhoje.com.br`. Citar `creditoaprovadopro.online` como relação a verificar, sem afirmar que é o mesmo operador.
2. **Busca reversa:** configurar uma credencial válida de SecurityTrails ou usar um plano do VirusTotal com busca em DNS, e repetir para os 3 tokens e os 2 da cadeia.
3. **Monitoramento:** repetir semanalmente a comparação de tokens e procurar novas páginas com a mesma pilha.
4. **Avisar a marca "AGIL":** primeiro confirmar qual instituição, se houver alguma, está sendo imitada.

