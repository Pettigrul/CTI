# Investigação do host 177.220.190.251:20246

**Data da coleta:** 07/11/2026. **Origem:** achado paralelo da auditoria `coban-bv-202611`. **Classificação sugerida:** restrita. O caso envolve dados pessoais de terceiros e exposição técnica de um órgão público ainda não corrigida.

## 1. Conclusão

**Não é um vazamento do Banco BV. O host é, com alta confiança, um servidor da Prefeitura de Marialva (PR).** A pasta com o nome da BV Financeira está em um arquivo de documentos de despesa do município, ao lado de dezenas de outros credores, como Itaú, Bradesco, Copel, TIM e pessoas físicas. Nada indica que seja um balancete da BV. A correção se aplica à descrição anterior, no relatório da auditoria de COBANs.

| Para quem | Severidade | Motivo |
|---|---|---|
| **Banco BV** | **Informativa** | Três imagens em uma pasta de julho de 2007. Conteúdo não aberto |
| **Prefeitura de Marialva e titulares** | **Alta** (avaliação técnica preliminar) | Documentos indexados no Google trazem CPF, RG, dados bancários e informações sociais e de saúde. O mesmo host expõe serviços administrativos e está ligado ao sistema de saúde e-SUS |

Não há indício de comprometimento do servidor nas fontes de reputação consultadas, mas restou um ponto em aberto (seção 5).

## 2. Titularidade do servidor

| Evidência | Fonte | Peso |
|---|---|---|
| `esus.marialva.pr.gov.br` resolve hoje para este IP | DNS, 07/11/2026 | Forte |
| Portal oficial, menu "Licitações na Íntegra", aponta para `http://177.220.190.251:9001/` | `www.marialva.pr.gov.br`, cópia em `portal_home.html` | Forte |
| Certificados Let's Encrypt de `esus.marialva.pr.gov.br` observados no IP, em 2026 | VirusTotal | Forte |
| `ncloud` e `ncloud-aio.marialva.pr.gov.br` (jan/2026) e `servicos.marialva.pr.gov.br` (2020) resolveram para o IP | VirusTotal | Média |
| PDFs indexados com "Prefeitura de Marialva", CNPJ 76.282.680/0001-45, Rua Santa Efigênia, 680 | Trechos do Google | Forte |
| IP fixo de provedor local: Ligga Telecom (AS14868, ex-Copel Telecom); Shodan geolocaliza em Marialva | Shodan, Censys, IPinfo (este último indica Curitiba) | Apoio |

**Veredito: `confirmado`** que o host é operado pela prefeitura ou para ela. Não foi possível dizer se a operação é interna ou de um fornecedor. O site principal do município está em outro IP (177.72.161.18).

## 3. A pasta da BV

**Caminho:** `http://177.220.190.251:20246/2007/JULHO/BALANCETE%20JULHO-2007/BV%20FINANCEIRA%20S%20A%20-%20CREDITOS,%20FINANCIAMENTOS%20E%20INVESTIMENTOS/908/`

- **Conteúdo:** três arquivos JPG. Li apenas os nomes (`20200522062157147_0002.JPG`, `..148_0001.JPG`, `..148_0003.JPG`).
- **Estrutura:** `ano/mês/balancete/credor/número`. O número (908) parece ser de empenho, formato visto em outros documentos do mesmo servidor. O prefixo dos arquivos sugere digitalização em 22/05/2020, o que é uma inferência.
- **Hipótese mais provável (`não verificado`):** comprovante de pagamento da prefeitura à BV Financeira em 2007, possivelmente repasse de empréstimo consignado de servidores. Documentos de outros anos citam retenções de consignado na folha, mas de outra instituição. **Essa hipótese não foi testada** porque exigiria abrir as imagens, que podem conter nomes de servidores.
- **Outras menções:** foi a única pasta da BV encontrada no que o Google indexou. As buscas por "BANCO VOTORANTIM" e por "BV" com "consignado" voltaram sem resultados do host, o que é inconclusivo.

## 4. O que o servidor expõe

### 4.1 Documentos

| Porta | Conteúdo observado | Período |
|---|---|---|
| **20246** | Despesas: balancetes por credor, empenhos, notas de liquidação, **folha de pagamento**, FUNDEB, saúde | Raiz com pastas de 2005 a 2024 |
| **20245** | Licitações: pregões, dispensas, tomadas de preço | 2013 a 2020 no índice |

Listagem de diretório aberta, sem `robots.txt` (HTTP 404) e indexada: o Google retornou **153 URLs** do host nesta amostra, 69 delas PDFs. O total real é desconhecido e provavelmente muito maior, dado o limite de 10 resultados por consulta.

**Publicar gastos é dever do município, e isso não é irregular por si só.** O portal oficial aponta para o mesmo host (porta 9001) em "Licitações na Íntegra", o que sugere publicação intencional ao menos das licitações. **Nas cinco páginas de transparência que verifiquei não havia link para a porta 20246**, e não dá para afirmar que esse arquivo é divulgado de propósito. O problema está no excesso de dados pessoais sem tarja:

| Tipo de dado (só nos trechos do Google) | Exemplos, para a prefeitura localizar | Sensibilidade |
|---|---|---|
| CPF e RG de pessoas nomeadas, "titulares conta" | `/2023/ABRIL/Caixa%2005,10,11,12,13,14,17/2071-2023.pdf`, `/2023/SETEMBRO/caixa%2001,04,05,06,08,11,12,13,14/6388-2023.pdf` | Alta |
| CPF com campo de data de nascimento | `/2022/AGOSTO/6730-2022/6730-2022.pdf` | Alta |
| Chave Pix e conta de pessoa física | `/2023/SETEMBRO/.../7742-2023...` | Alta |
| Agência e conta de credores | Vários empenhos de 2021 a 2023 | Média |
| **Parecer de assistente social sobre vulnerabilidade e saúde** | `/2023/MAIO/caixa%2016,17,18,19,22,23,24/3457-2023.pdf` | **Muito alta** (dado sensível, LGPD Art. 5º, II) |
| Paciente citada em processo de dispensa | Porta 20245: `/2018/DISPENSA%202018/09-2018/09-2018.pdf` | **Muito alta** |
| Folha de pagamento digitalizada | `.../FOLHA%20DE%20PAGAMENTO/...` em vários anos, imagens não abertas | Provável alta |
| Nomes de pessoas físicas como nome de pasta | Vários | Média |

Veredito: `não verificado`, por se apoiar em trechos do Google. Nenhum PDF ou imagem foi aberto.

### 4.2 Serviços de rede

Dados do Censys e do Shodan, sem nenhuma conexão minha a essas portas.

| Porta | Serviço | Observação |
|---|---|---|
| 80, 443 | OpenResty | Proxy reverso |
| **81** | **Nginx Proxy Manager** | Painel administrativo visível na internet |
| **3080** | **OpenSSH** | Acesso remoto em porta não padrão |
| **4443** | Apache 2.4.29, PHP, título "SGI" | Certificado autoassinado, vencido em 28/05/2024. Versão antiga |
| 8084 | Apache, PHP | Não identificado |
| 8096 | Kestrel (.NET) | Porta padrão do Jellyfin, que é servidor de mídia (inferência) |
| **13000** | **Nextcloud** | Possível armazenamento de arquivos internos |
| 20245, 20246 | Apache | Arquivos da seção 4.1 |
| **21116, 21118** | **RustDesk** | Ferramenta de acesso remoto |
| 9001 | Não identificado | Só conhecida pelo link do portal; não apareceu nas duas bases |

**Riscos:** e-SUS (dados de saúde), Nextcloud, painéis e arquivos públicos parecem depender do mesmo ponto de rede. O Shodan lista mais de 100 CVEs, **deduzidas pela versão anunciada e não testadas**. Distribuições costumam corrigir falhas sem mudar o número de versão, então a lista é só um ponto de partida para a equipe de TI.

## 5. Sinais de comprometimento

| Fonte | Resultado |
|---|---|
| VirusTotal | 0 de 92 motores maliciosos; sem arquivos em comunicação |
| AbuseIPDB (365 dias) | 0 denúncias |
| GreyNoise | Não observado varrendo a internet |
| Hudson Rock (stealer logs) | Sem máquina infectada associada |
| urlscan (últimos 30 dias) | Sem resultados |
| AlienVault OTX | 1 pulso: honeypot da LCIA, março/2024, sem indicadores detalhados. Sinal fraco e antigo |
| **Joe Sandbox** | Relatório do arquivo `amd64.elf` cita o IP entre os contatados. **`pendente`:** a página respondeu 403 e não insisti. Binários ELF desse tipo muitas vezes varrem IPs aleatórios, então o host pode ser só um alvo, mas isso não foi verificado |

**Avaliação:** sem evidência de comprometimento, o que **não prova ausência**. Cabe à TI da prefeitura verificar os logs. O relatório da Joe Sandbox é o ponto mais útil a checar: `joesandbox.com/analysis/1702058`.

## 6. Hipóteses avaliadas

| Hipótese | Evidência | Avaliação |
|---|---|---|
| Vazamento de dados do Banco BV | Só o nome de um credor em arquivo municipal | **Descartada** com a evidência atual |
| Kit de fraude ou uso da marca BV | Estrutura repetida com dezenas de credores; zero em reputação | **Descartada** |
| Arquivo de transparência municipal publicado sem anonimização | Domínios, CNPJ, estrutura contábil, link oficial na porta 9001 | **Mais provável** |
| Arquivo interno exposto por engano | Sem link oficial para a porta 20246 nas páginas verificadas; dados sensíveis | **Possível**, não se exclui com a anterior |

## 7. Método e limites

**Feito:** 40 consultas Google no plano (`plan.json`), com 226 resultados e 208 URLs únicas; Shodan, Censys, VirusTotal, AbuseIPDB, GreyNoise, OTX, Hudson Rock, urlscan, crt.sh e DNS.

**Acesso direto ao host, somente quatro requisições HTTP** na porta 20246, com identificação padrão, em `validacao_listagem.json`: `robots.txt`, raiz, pasta da BV e subpasta 908. Também li a página inicial do portal oficial e cinco páginas públicas de transparência.

**Deliberadamente não feito:**

- abrir ou baixar PDFs, imagens ou folha de pagamento;
- enumerar diretórios além dos citados;
- acessar 81, 3080, 4443, 8084, 8096, 9001, 13000 e 20245;
- fazer varredura de portas ou testar vulnerabilidades.

Este é um órgão público sem autorização para testes. A investigação foi até onde a observação pública permite.

**Limites:**

- **Wayback indisponível** (timeout e HTTP 503): sem histórico de quando a exposição começou. Consulta a refazer.
- **Índice parcial:** 12 consultas com zero resultado são inconclusivas (`xls`, `xlsx`, `doc`, `txt`, `zip`, `csv`, entre outras). Q014 e Q019 retornaram ruído sem relação com o host, descartado.
- **VirusTotal:** a relação `urls` foi negada pelo plano da API.
- **Trechos podem estar desatualizados:** o Google mostra o último rastreamento. Não confirmei se cada PDF citado ainda existe.
- **Sem parecer jurídico:** as referências à LGPD e à transparência são avaliação técnica.

**Dados pessoais neste caso:** os trechos em `results.jsonl` e `raw/` contêm dados pessoais reais, nem sempre mascarados. Este relatório os omite. A pasta tem acesso restrito e deve ser **apagada** após o encaminhamento.

## 8. Recomendações

Nada foi enviado a ninguém. Notificar um órgão público é decisão sua e da sua empresa.

| Prioridade | Responsável | Ação |
|---|---|---|
| 1 | **Você, com o Jurídico ou DPO do BV** | Decidir quem notifica a prefeitura e por qual canal: Ouvidoria municipal (existe no portal), encarregado de dados e CERT.br (`cert@cert.br`). Enviar só o IP, os caminhos e o tipo de dado, sem cópia de documentos |
| 2 | **Prefeitura, urgente** | Retirar da internet os documentos com dados sensíveis e de saúde; desativar a listagem; pedir remoção do índice no Google. Avaliar comunicação à ANPD, conforme o Art. 48 da LGPD |
| 3 | **Prefeitura, TI** | Tirar da internet os painéis 81, SSH, RustDesk e serviços não essenciais (VPN); atualizar o Apache; separar e-SUS e Nextcloud; revisar logs, inclusive pelo relatório da Joe Sandbox |
| 4 | **Prefeitura, jurídico** | Republicar a transparência em portal próprio com tarja de CPF, RG, conta e dados sociais |
| 5 | **Banco BV** | Sem ação de segurança. Se quiser esclarecer os JPGs de 2007, a prefeitura pode ser consultada no mesmo contato |

Se preferir, redijo a notificação para você revisar.

## 9. Arquivos

Em `research/dork-cases/opendir-177-220-190-251/`: `plan.json`, `results.jsonl`, `raw/`, `evidence-log.md`, `validacao_listagem.json` (hashes das requisições), `portal_home.html`.
