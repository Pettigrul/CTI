# Threat hunt: abuso da marca Banco BV

**Data:** 2026-11-07. **Classificação:** uso interno; não circular fora das equipes de segurança, fraude e jurídico.

## Resumo

**Hipótese: confirmada.** Existem páginas fora dos domínios oficiais imitando o Banco BV, com logo, nome e layout do banco. Encontrei 14 hosts com imitação validada por captura de tela, em 4 frentes:

| Frente | Isca | Hosts validados | Situação |
|---|---|---|---|
| A. Empréstimo com anúncios pagos | "Até R$ 30.000 na sua conta hoje", mesmo para negativados | 4 | `bvaprovado[.]online` no ar ontem |
| B. Clone da página de boletos | 2ª via por WhatsApp e QR Code | 6 | Três deles foram capturados ontem |
| C. Simuladores e quitação | Coleta de nome, CPF e telefone; quitação com "até 80% de desconto" | 3 | `bvfinanceira.vercel[.]app` no ar ontem |
| D. Falso vínculo com o banco | "Agente exclusivo BV Financeira" | 1 | Domínio ativo |

**O que isto não prova:** não há evidência de vítima nem de golpe consumado por estes sites. Nenhum formulário ou número de WhatsApp foi testado. "Confirmado" aqui significa que a imitação da marca foi validada; a fraude é a explicação mais provável, mas é uma inferência.

**Os bloqueios não pegam estes sites.** Dos domínios consultados no VirusTotal, só `limitesbvaprovado.com` e `boletos.space` têm alguma detecção, e o urlscan não marcou nenhum como malicioso. Esperar a detecção automática não resolve.

**Prioridades:**

1. Pedir a derrubada de `bvaprovado[.]online`, pois é a página com mais sinais de campanha paga ativa.
2. Pedir a derrubada dos clones de boleto ativos. Neles a vítima pode pagar um boleto falso.
3. Confirmar com o RH se `bancobvestagio2026.com.br` é legítimo.

## Escopo

- **Mandato:** defesa de marca, como colaborador do Banco BV. Apenas abuso fora dos domínios oficiais.
- **Oficiais excluídos:** `bv.com.br`, `bancobv.com.br`, `bvfinanceira.com.br`.
- **Coleta passiva:** 45 consultas Serper, urlscan (buscas e capturas existentes), VirusTotal, WHOIS/RDAP, DNS via Google, dnstwist, crt.sh, Wayback e Hudson Rock.
- **Sem contato com a infraestrutura suspeita:** nenhum site foi acessado diretamente, nenhum scan novo foi submetido e nada foi enviado a terceiros.

## Achados

Os endereços estão inativados com `[.]` para evitar clique acidental. Versões prontas para ferramentas estão em `iocs.csv`. "Ativo" significa que o DNS resolveu em 2026-11-07; a captura pode ser mais antiga, e o conteúdo atual precisa ser reconferido antes de cada pedido de derrubada.

### Imitação validada

| Sev. | Veredito | Host | O que a captura mostra (data) | Fonte | Ação |
|---|---|---|---|---|---|
| Crítica | confirmado | `bvaprovado[.]online` | Logo BV, "Até R$ 30.000 na sua conta hoje", simulador, selos de Bacen e Reclame Aqui (11-06). Pixels de Meta, TikTok e Kwai, mais Utmify. Registrado em 2026-08-18. **Ativo** | urlscan `01a1b27c` | Derrubar: Replit, GoDaddy |
| Alta | confirmado | `boletos[.]space` | Cópia da página de boletos com WhatsApp e QR Code (04-27). Gera QR via `api.qrserver.com`. 1 detecção no VT. **Ativo** | urlscan `019dcdc7` | Derrubar: Hostinger, CINTE |
| Alta | confirmado | `boletobrasil[.]com` | Logo BV e "Você está sendo redirecionado para um ambiente seguro" (04-25). **Ativo**, mesmo IP do anterior | urlscan `019dc58a` | Derrubar: Hostinger, CINTE |
| Alta | confirmado | `bancobv.netlify[.]app` | "Boletos BV": emitir, validar, renegociar; WhatsApp (11-06). **Ativo** | urlscan `01a1b279-691e` | Derrubar: Netlify |
| Alta | confirmado | `bvfinanceira.lovable[.]app` | "BV Financeira", "Atendimento oficial", 2ª via e WhatsApp (11-06). **Ativo** | urlscan `01a1b295` | Derrubar: Lovable |
| Alta | confirmado | `bvboleto.lovable[.]app` | "BV Boleto", emissão e validação de boleto (11-06). Carrega scripts de anúncios do Google. **Ativo** | urlscan `01a1b279-df53` | Derrubar: Lovable |
| Alta | confirmado | `bvfinanceira.vercel[.]app` | Logo BV, "Simulador Empréstimo com Garantia de Veículo BV", pede CPF (11-06). **Ativo** | urlscan `01a1b279-64c4` | Derrubar: Vercel |
| Alta | confirmado | `acessocreditobv[.]online` | Logo BV, "receba hoje via PIX, mesmo com nome sujo" (09-24). Pixel da Meta. Registrado em 2026-07-24. **Ativo** | urlscan `01a0d571` | Derrubar: Vercel, NameSilo |
| Alta | confirmado | `bvcredito[.]click`, `app.bvcredito[.]click` | "Banco BV: Seu dinheiro, no seu ritmo" (07-29). Em 09-27 a raiz virou página de entregas "Jadpress" que pede CPF: o mesmo servidor mudou de marca. **Ativo** | urlscan `019fac8e`, `01a0e1ac` | Reconferir; avisar EVEO, Dynadot |
| Média | confirmado | `xn--execuoativosbvgmac-5sb3f.com[.]br` | "GMAC Execução de Ativos", "Agente exclusivo BV Financeira", liquidação de veículos (2025-12-04). Registrante "Gmac Leilões". **Ativo** | urlscan `019aeb8a` | Checar vínculo; jurídico |
| Média | confirmado | `consultepresselhoje.com[.]br` | Mesma página de `bvaprovado` (outubro). Registrado em 2026-10-16 por pessoa física, hoje inativo | urlscan `01a14a99` | Monitorar |
| Média | confirmado | `oferta.financeiro[.]fun` | Clone idêntico ao de `boletos[.]space` (04-25). Hoje sem DNS | urlscan `019dc4ec` | Monitorar |
| Média | confirmado | `financiabv[.]online` | Logo BV, "Financiamento de Veículos BV", coleta nome, CPF, celular e e-mail (03-11). Hoje sem DNS | urlscan `019cdcb4` | Monitorar |
| Média | confirmado | `acessoriamais[.]online` | Logo BV, "Quitamos seu financiamento Banco BV", até 80% de desconto. Domínio venceu em 2026-10-27 e hoje aponta para outro IP | urlscan `019ac48f` | Monitorar |

### Suspeitos ainda sem validação visual

| Sev. | Veredito | Host ou URL | Motivo (tipo de dado mascarado quando houver) | Fonte | Ação |
|---|---|---|---|---|---|
| Alta | provável | `bvboleto.netlify[.]app` | "Portal de Serviços Veiculares": quitação e 2ª via; não vi a marca BV na captura, só no nome do host. **Ativo** | urlscan `01a1b27f` | Reconferir e derrubar |
| Média | provável | `limitesbvaprovado[.]com` | Título "banco BV" em fevereiro e categoria "Phishing and Other Frauds" (Webroot). Captura em branco, hoje sem DNS | urlscan `019c6c2f`, VT | Monitorar |
| Média | não verificado | `webminhabvmeuslimitesdecredito.firewall-gateway[.]com` | Nome imita "Minha BV" em DNS dinâmico; **ativo** em IP da DigitalOcean; sem captura | urlscan `01a0dd73` | Scan privado |
| Média | não verificado | `bancobvestagio2026.com[.]br` | Página profissional de estágio, registrada por Colina Tech LTDA. A edição anterior era da Matchbox, empresa de RH: registrante diferente | urlscan `019f77fd`, Registro.br | **Confirmar com RH** |
| Média | não verificado | `emprestimobv.weebly[.]com` | "BV FINANCEIRA: Empréstimo para Negativados" coletando nome e telefone | Q011 | Scan privado; Weebly |
| Média | não verificado | Facebook: página "Agiota Online" e grupo `1409261462955981` | Empréstimo "BV financeira" por WhatsApp | Q037 | Denunciar à Meta |
| Média | não verificado | Scribd: `pt.scribd.com/document/965808278`, `es.scribd.com/document/985572499` | Contrato e boleto de clientes publicados, com nome e `[CPF]` | Q045, Q029 | Pedir remoção; avaliar LGPD |
| Baixa | não verificado | `blok-knives.co[.]uk` e `ngagecontent[.]com` (spam SEO "bv-financeira-login") | Texto idêntico nos dois; sites de terceiros possivelmente invadidos | Q040 | Observar |
| Baixa | não verificado | `bvcreditoonline[.]com`, `quitarbvfinanceira[.]com` | Nome suspeito; erro 1000 no Cloudflare e sem captura, respectivamente | urlscan | Monitorar |
| Baixa | pendente | `easycredito[.]me/parceiros/bv`, `migration-frontend-106619059884.us-east1.run[.]app`, `nknewz[.]com`, `2viadeconta.com[.]br` | Encontrados, mas não analisados nesta rodada | urlscan, Q029 | Próxima rodada |

### Exposição ligada ao próprio BV ou a fornecedores

| Sev. | Veredito | Item | Observação | Ação |
|---|---|---|---|---|
| Média | não verificado | `developers-uat.bancovotorantim.com.br` | Login de homologação indexado pelo Google (Q040) | Restringir o acesso |
| Média | não verificado | `bvauto-admin-stage.devpartner.com.br` | "Portal BV" de homologação de fornecedor, indexado (Q044) | Cobrar o fornecedor |
| Baixa | pendente | `*.snowflake.app`, `h-bancobv.projuris.com.br`, `bancobv.connect.digitalengage.app`, `agility-bancobv--uat-2332--dev.sandbox.my.site.com` | Parecem instâncias de fornecedores | Confirmar se são do BV |

### Credenciais em logs de infostealer (Hudson Rock, apenas agregados)

Nenhuma credencial foi obtida. Os números contam máquinas infectadas ao longo do tempo, e a mesma máquina pode aparecer em mais de um domínio; não somar.

| Domínio | Total | Funcionários | Usuários | Terceiros | Último funcionário | Último usuário |
|---|---|---|---|---|---|---|
| `bv.com.br` | 23.903 | 52 | 23.766 | 85 | 2026-06-23 | 2026-11-01 |
| `bvfinanceira.com.br` | 866 | 2 | 789 | 75 | 2026-03-25 | 2026-10-18 |
| `bancovotorantim.com.br` | 78 | 22 | 54 | 2 | **2026-10-17** | 2026-10-15 |
| `bancobv.com.br` | 63 | 0 | 62 | 1 | sem dado | sem dado |

- **Funcionários:** os acessos expostos são de VPN, Citrix e ADFS, e o caso mais recente tem três semanas. Sem MFA, cada um é uma porta de entrada.
- **Parceiros:** os portais de parceiros estão entre os mais presentes em `bv.com.br` e `bvfinanceira.com.br`. Isso afeta diretamente os COBANs.
- **Limite da fonte:** a classificação "funcionário" é da Hudson Rock; não verifiquei pessoas nem máquinas. Os nomes internos dos hosts ficam na resposta da ferramenta, fora deste relatório.

### Descartados

| Host | Motivo |
|---|---|
| `bvrelacionar.com.br` | Do próprio grupo: registrante BV Leasing, CNPJ 01.858.774/0001-10 |
| `promoganhomais.com.br`, `promoentreemcampo.com.br` | Registrados pela Rede Magic Ltda.; página oficial do BV cita a promoção "Com o BV eu ganho mais" e o site `promoganhomais`. Provável agência; vale o Marketing confirmar |
| `bancobvestagio.com.br` | Registrado pela Matchbox, de RH; provável edição anterior legítima, hoje inativo |
| `bancobva.com.br` | Vende IPTV; sem relação com a marca |
| `creditobvempresas.shop` | Conteúdo de investimento na Venezuela; sem marca BV |
| `bvcredito.com` | Blog vazio "Footcredit" na captura; domínio criado em 2026-09-25, então vale monitorar |
| `bancobv.ph` | Domínio estacionado, à venda |
| `de-bancobva.com` | Login genérico em alemão, sem marca BV. É suspeito por si, mas não há indício de que mire o BV |
| `minhabvs.bvsalud.org` | Biblioteca Virtual em Saúde; homônimo |
| Canal `t.me/s/yuriiroot` | **Correção:** antes classificado por engano como canal de APK modificado do BV. O post `yuriiroot/4823` é um guia de root de um Motorola, e o app oficial `com.votorantim.bvpd` aparece numa lista de apps marcados com ✅ |

## Ligações entre os sites

São vínculos técnicos. Não apontam quem opera os sites, e nenhuma atribuição foi feita.

- **Frente A, vínculo forte:** `bvaprovado[.]online` e `consultepresselhoje.com[.]br` publicam o mesmo token no DNS (`replit-verify=8fe94667-8b22-4469-9ea9-3f2ec75c23b6`) e mostram a mesma página. "Pressel" é jargão de marketing para página de pré-venda, o que combina com anúncios pagos.
- **Frente A, modelo repetido:** `creditoaprovadopro[.]online` usa o mesmo modelo com a marca "AGIL", sem marca BV. Detalhes em `verificacao-dominios.md`.
- **Frente B, vínculo moderado:** `boletos[.]space`, `boletobrasil[.]com` e `oferta.financeiro[.]fun` usaram o IP `187.61.101.197` e foram capturados entre 25 e 27 de abril. Os dois primeiros têm também o mesmo registrador e a mesma idade de domínio.
- **Pista descartada:** os hosts `*.ecs.*.on.aws` citados nas capturas pareciam exclusivos de uma campanha, mas aparecem em sites sem relação. O IP `34.111.179.208` da Replit também é compartilhado.
- **Texto a investigar:** `boletobrasil[.]com` exibe "bv.br.com/boletos", endereço que inverte o oficial `bv.com.br/boletos`. Hoje `bv.br.com` não tem registro A no DNS, e não há evidência de que o operador o controle.

## Contexto da ameaça

- **Golpe do boleto:** um resultado do Campo Grande News cita 56 ocorrências policiais envolvendo o Banco BV de janeiro a outubro (Q039). Li apenas o trecho do buscador, e a data da matéria não foi confirmada; não usar como estatística atual.
- **Padrão observado:** a isca fala com quem tem pouco crédito ("nome sujo", "score baixo") ou está com parcela em atraso, o que combina com golpes de depósito antecipado e boleto falso. O próprio BV já alerta sobre o primeiro em seus canais.

## Lacunas

- **Conteúdo das páginas:** o urlscan recusou (403) as cópias de HTML. Não tentei contornar. As análises vêm das capturas de tela, então não extraí números de WhatsApp, CNPJs citados nem o destino dos formulários.
- **Estado atual:** o DNS ativo não garante que a página continue igual, sobretudo nas capturas de março a setembro.
- **Lista de novos domínios:** `crt.sh` não retornou dados, e o `search_vt` por padrão de nome voltou vazio. Isso é inconclusivo: há domínios recentes que esta busca não vê.
- **dnstwist:** só encontrou variações próximas do nome e nenhuma imitação relevante. Domínios como `bvaprovado` não são erros de digitação, então essa técnica não os detecta.
- **Buscas no Google:**
  - 6 consultas de vazamento (Q003–Q005, Q024–Q026) foram recusadas pela conta gratuita e simplificadas. Só trouxeram ruído, o que não prova ausência.
  - Outras 5 retornaram zero (Q002, Q012, Q022, Q023, Q028), também inconclusivas.
- **Fontes não usadas:** Instagram, TikTok, anúncios da Meta e lojas alternativas não foram varridos, e são onde a Frente A provavelmente capta vítimas. O PhishTank respondeu 403.
- **Recriação:** as hospedagens gratuitas (Netlify, Lovable, Vercel) permitem recriar a página em minutos. A derrubada reduz o dano, mas não encerra a campanha.

## Próximos passos

| Dono | Ação |
|---|---|
| Segurança (com sua aprovação) | Reconferir hosts ativos com `urlscan_submit` privado e extrair WhatsApp e destino dos formulários |
| Fraude ou Jurídico | Abrir pedidos de derrubada junto aos provedores indicados nas tabelas, anexando as capturas de `urlscan/` |
| Segurança (com sua aprovação) | Registrar no MISP os IOCs de `iocs.csv` como evento não publicado |
| Fraude | Cruzar os números de WhatsApp e beneficiários dos boletos falsos com as queixas no SAC, quando extraídos |
| SOC | Revisar os casos de funcionários: trocar senhas, invalidar sessões, checar MFA e o estado das máquinas |
| Canal de parceiros | Forçar troca de senha e MFA nos portais de parceiros |
| RH | Confirmar `bancobvestagio2026.com.br` |
| Segurança mobile | Avaliar se o app BV detecta aparelhos com root oculto, a partir do post `https://t.me/yuriiroot/4823` |
| Auditoria COBAN | Verificar "Gmac Leilões" e o domínio GMAC na lista de correspondentes |
| Segurança | Bloquear os hosts ativos no proxy e no filtro de e-mail, e monitorar `page.title:"banco BV"` no urlscan toda semana |
| Jurídico | Avaliar LGPD nos documentos de clientes no Scribd |

## Evidências

Pasta `research/dork-cases/bv-threat-hunt-202611/`, com acesso restrito ao usuário local:

- `plan.md`, `results.jsonl`, `raw/`: consultas e resultados
- `urlscan/*.png`, `urlscan/hashes.json`: capturas públicas e SHA-256
- `iocs.csv`: indicadores para bloqueio e MISP
- `evidence-log.md`: registro cronológico
