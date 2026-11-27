# Relatório de Threat Intelligence: infraestrutura ARTEX e operador focado em fintechs BR

**Caso:** 23 IPs do incidente.
- Fase 1 (planilha `IPsIoCs.md`, 10 IPs): C2/injeção, invasor perimetral no FortiGate, canários Axis2/OIDC e proxies residenciais BR (Atos 1 e 3, Bankly).
- Fase 2 (13 IPs, §8): bypass de JWT/DWR, injeção no mTLS do BV, sondagem do sandbox e do painel BaaS, e proxies residenciais transacionais.

**Data da coleta:** 2026-11-26 (fase 1) e 2026-11-27 (fase 2) · **TLP:AMBER** · **Analista:** CTI (coleta 100% passiva, nenhuma conexão com a infra adversária)
**Severidade:** ALTA (sobe para CRÍTICA se houver callback de servidor interno para `103.47.145.110`, ver §6)
**Confiança geral:** Alta para a infra ARTEX; média para o papel de `103.47.145.110`; baixa para atribuição de ator

> **Método.** Nenhum pacote foi enviado aos IPs do adversário. Tudo vem de telemetria que terceiros
> já coletaram: VirusTotal, AbuseIPDB, GreyNoise, OTX, ThreatFox, URLhaus, Shodan, InternetDB,
> Censys, Pulsedive, Hybrid Analysis, urlscan.io, RDAP, ipinfo e MISP local. Também foram feitas buscas
> abertas na web (notícias, blogs de vendors, fóruns). As respostas brutas estão em `evidencias/`.

---

## 1. Resumo executivo

1. **`78.153.155.134` e `185.168.208.202` são consoles do ARTEX.** ARTEX é um framework de pentest
   autônomo baseado em LLM, já usado em campanhas criminosas e estatais em 2026. O FBI emitiu um
   FLASH sobre ele em 13/11/2026. Os dois IPs estão no **ThreatFox como `botnet_cc`**, tag `ARTEX`,
   com primeiro registro em 22 e 23/11/2026. A página de login *"ARTEX — Autonomous Penetration
   Testing Console"* aparece no Shodan, no Censys, no urlscan e no offensive.agency. O
   `78.153.155.134` também está na lista de servidores ARTEX ativos publicada junto com o caso
   **EU Academy / Comissão Europeia**. Os dois ficam no **AS215540 (Global Connectivity Solutions
   LLP)**, rede descrita por vários pesquisadores como fachada de *bulletproof hosting* e ligada a
   revendedores russos de proxy (PROXY6).
2. **O achado mais importante é `103.47.145.110`.** Na planilha ele aparece como "Proxy VPN /
   Anonimizador". Os dados mostram que esse IP **serve um diretório aberto (Python SimpleHTTP) com o
   home do operador**. Ali há configurações de **proxy residencial BR com sessão fixa**
   (`.proxy-br`, `.flashproxy_br`, `.flashproxy_sticky`, `.proxyline`, `.nm_sticky`), **ysoserial +
   listener** na porta 8090 (exploração de desserialização Java, compatível com o canário Axis2) e um
   **listener HTTP de callback** na porta 9999. Há também dezenas de artefatos com nomes de fluxos
   bancários/fintech em português (`ag-ocpix.txt`, `ag-retsaldo.txt`, `ag-recarga.txt`,
   `b107-transf.html`, `antecipa-index.html`, `adm_tok.txt`, `acspray.py`...) e certificados `.pfx`
   (`ac_participacoes_2016.pfx`). É a **estação de staging do operador**, exposta pelo IP de VPN.
3. **Os 5 IPs residenciais BR não têm histórico de abuso**, com uma exceção: `177.101.41.206`
   parece um roteador/CPE comprometido. Isso confirma o uso de *pool* comercial de proxy residencial.
   Para **3 desses IPs, o ASN informado na planilha está errado** (§5).
4. `206.72.194.134` é um servidor **Windows/Plesk de hospedagem compartilhada** da InterServer
   (`plesk6600.is.cc`) fazendo varredura ativa agora. Foi visto também contra **outro alvo financeiro
   BR** (`core.mwbank.com.br`). `54.224.35.102` é um EC2 da AWS com nome em domínio criado em
   05/11/2026 (`nknlabs.io`) e foi visto como ruído pelo GreyNoise.
5. **Nenhum dos 10 IPs estava no MISP.**

**Fase 2 (13 IPs adicionais, detalhes em §8):**

6. **`54.197.47.247` é a saída de produção da própria Bankly na AWS.** O Shodan registra um Check
   Point com `Firewall Host: PRDLNXCHECKPOINTEGRESSBKLY-Member-B` e
   `SmartCenter Host: PRDLNXCHECKPOINTMGMTBKLY` (de set a nov/2026).
   - A injeção de CRLF e o SQLi contra `mtls-api.bancobv.com.br` saíram **de dentro da Bankly**, pelo
     canal mTLS com o BV.
   - A explicação mais provável é **injeção repassada**: o atacante manda o payload a uma API da
     Bankly, que o encaminha sem sanitizar para o parceiro.
   - A alternativa é um host comprometido dentro da Bankly. Em qualquer dos casos é um vetor de
     **cadeia de fornecedores**, o mesmo padrão descrito no Open Ledger.
7. **`82.22.38.99` (HOSTKEY, Milão) tem o mesmo padrão operacional do staging `103.47.145.110`.**
   - Listeners Python BaseHTTP que **ecoam path/método** (`{"ok": true, "path": "/"}`) nas portas
     443, 8131, 8141 e 8291: são receptores de callback dos canários.
   - Diretório aberto na 18077 com um **repositório Helm** (`index.yaml`, `k8sargo-0.2.0.tgz`), sinal
     de interesse em Kubernetes/Argo.
   - O hostname **`banking.fitbank.com.br.82-22-38-99.sslip.io`**, que contém o domínio de outra BaaS
     (FitBank). É técnica típica para **burlar allowlist de domínio** em webhooks e callbacks
     (validação do tipo "a URL contém `fitbank.com.br`").
8. **`216.244.66.195` é o crawler Moz DotBot** (GreyNoise *benign*, "Moz DotBot"). Provável **falso
   positivo**, salvo se o tráfego no incidente não usava o UA DotBot.
9. **`147.161.246.254` é uma saída do Zscaler (Zurique) muito abusada:** AbuseIPDB score 100 com 306
   reports, GreyNoise *malicious*, login e execução de comandos em honeypot SSH. O IP é compartilhado,
   então o **fingerprint TLS/JA4 idêntico ao de `206.72.194.134`** (dado da sua telemetria) é o elo
   real.
10. **Na fase 2, 10 de 13 ASNs estão errados ou imprecisos** (§8.3). `186.208.57.173` **não é Claro
    residencial**: é a rede corporativa da **Unimed São José dos Campos**. A tabela da fase 2 parece
    ter sido montada por uma fonte de enriquecimento pouco confiável. Revalidem os ASNs no RDAP antes
    de qualquer ofício.

---

## 2. Visão geral dos IOCs

| IP | Papel (planilha) | Papel revisado | Principais evidências | Veredito | Conf. |
|---|---|---|---|---|---|
| `78.153.155.134` | C2 primário / injeção | **Console ARTEX** (C2 de agentes LLM) | ThreatFox 2041154 (conf. 100%) e 2048393; VT 8/90 malicioso; AbuseIPDB 85 reports / score 41; Shodan/Censys título ARTEX nas portas 80/8787; lista EU Academy | **Malicioso** | Alta |
| `185.168.208.202` | Cluster C2 / proxy rotativo | **Console ARTEX** (2º nó, mesmo ASN) | ThreatFox 2044977; VT 4/90 malicioso; urlscan `/login` e `/setup` (25–26/11); `usa.vp911.ru` → este IP | **Malicioso** | Alta |
| `103.47.145.110` | Proxy VPN / anonimizador | **Staging do operador** (VPN com IP dedicado/port-forward → máquina do operador) | Censys: diretório aberto nas portas 80/8000/8090, listener na 9999; RDAP `IRT-GZSYSTEMS-HK` (GZ Systems = PureVPN) | **Malicioso** (zero reputação pública) | Média-alta |
| `206.72.194.134` | Invasor perimetral FGT / canário Axis2 | Scanner a partir de hospedagem compartilhada (provável servidor comprometido) | GreyNoise noise=true (visto 26/11); AbuseIPDB 5 reports (fuzzing, T-Pot ~3.700 hits); VT comment de fuzzing | **Malicioso** | Alta |
| `54.224.35.102` | Scanner canário / probes OIDC | Scanner em EC2 AWS, nome em domínio recém-criado | GreyNoise noise=true; AbuseIPDB 1 report (web attack, 26/11); `54-224-35-102.ipv4.nknlabs.io` | **Suspeito** | Média |
| `177.101.41.206` | Proxy residencial BR | Proxy residencial em **CPE comprometido** | AbuseIPDB 19 reports (SMB/445, DoS); VT 3/90; OTX 1 pulse; painel web "Web-Based Configurator" exposto | **Suspeito** (vítima-proxy) | Média |
| `177.105.150.252` | Proxy residencial BR | Proxy residencial | Sem histórico em nenhuma fonte | Sem reputação | — |
| `186.222.146.126` | Proxy residencial BR | Proxy residencial | Sem histórico em nenhuma fonte | Sem reputação | — |
| `179.180.203.18` | Proxy residencial BR | Proxy residencial | Sem histórico em nenhuma fonte | Sem reputação | — |
| `177.9.46.227` | Proxy residencial BR | Proxy residencial | Sem histórico em nenhuma fonte | Sem reputação | — |

> Os IPs residenciais são, quase certamente, **conexões de terceiros inocentes** revendidas como
> proxy (via app/SDK ou roteador comprometido). O valor deles é a correlação com o incidente, não o
> bloqueio. São IPs dinâmicos e o bloqueio expira rápido.

---

## 3. Achados por IOC

### 3.1 `78.153.155.134`: console ARTEX no AS215540

- **ThreatFox:** dois IOCs `botnet_cc`, tag `ARTEX`:
  - `78.153.155.134:80`, confiança 100%, primeiro registro em 2026-11-22 15:02 UTC, tag `jaffacakes118`
    (reporter). [ThreatFox #2041154](https://threatfox.abuse.ch/ioc/2041154/)
  - `78.153.155.134:8787`, confiança 75%, 2026-11-24, ref. offensive.agency.
    [ThreatFox #2048393](https://threatfox.abuse.ch/ioc/2048393/)
- **offensive.agency** (fonte ONYPHE): agente **ARTEX "confirmed"** nas portas 80 e 8787, detectado
  por favicon + título. Visto de 2026-11-22 a 2026-11-24.
  [offensive.agency/host/78.153.155.134](https://www.offensive.agency/host/78.153.155.134)
- **Shodan/Censys:** portas 22 (OpenSSH 9.6p1 Ubuntu), 80 e 8787 (Next.js, título *"ARTEX —
  Autonomous Penetration Testing Console"*). Fingerprints para caça:
  - Shodan `http.favicon.hash:-1898746557`, `http.html_hash:-660235200`
  - Censys favicon `-576220750` / `-423432045`
  - [Shodan](https://www.shodan.io/host/78.153.155.134) · [Censys](https://platform.censys.io/hosts/78.153.155.134)
- **urlscan:** página `/login` do ARTEX em 2026-11-25.
  [urlscan](https://urlscan.io/result/01a21503-27d3-7229-87b3-05bbbc3501d0/)
- **Lista pública de infraestrutura ARTEX:** o IP está na tabela *"Known currently active
  (2026-11-23) ARTEX servers"* do artigo sobre o ataque assistido por IA à **EU Academy da Comissão
  Europeia**. Os outros 9 IPs não aparecem nessa tabela.
  [Threat Landscape](https://threatlandscape.io/blog/european-commission-eu-academy-ai-assisted-cyber-campaign-artex)
- **AbuseIPDB:** 85 reports de 82 usuários, score 41.
  [AbuseIPDB](https://www.abuseipdb.com/check/78.153.155.134)
  - Report de 2026-11-20 vindo do BR: *"Unsolicited HTTP probing of 49 host(s) on port 443;
    credential brute-force (288 failed attempts); ... exposed **Spring Boot Actuator**, administrative
    console, path traversal"*. É exatamente o perfil de automação do ARTEX, contra outra organização
    brasileira.
- **VirusTotal:** 8 malicioso e 3 suspeito (BitDefender, G-Data, Gridinsoft, SOCRadar, AlphaSOC, Criminal
  IP, Lionic, GreyNoise...).
  - Comentários da comunidade com `#ARTEX #c2`.
  - Resolução: `le2c22a1.justinstalledpanel.com`, um domínio wildcard de painel de hospedagem com 50
    pulses no OTX. O Censys vê vários `*.easypanel.host` apontando para o IP, o que sugere deploy em
    Docker via EasyPanel.
  - [VirusTotal](https://www.virustotal.com/gui/ip-address/78.153.155.134)
- **Linha do tempo do host:**
  - Até 2026-11-18 a chave de host SSH era outra (`95:55:c3:...`, OpenSSH 8.9 / Ubuntu 22.04) e a porta
    8080 servia uma app Python com título russo *"Настроение сессии"*.
  - Entre 18 e 24/11 a chave mudou (`a4:44:71:...`, Ubuntu 24.04). Nesse intervalo o servidor foi
    **reconstruído**, e o ARTEX aparece em 22/11.
  - Os reports de força bruta SSH de 2025-12-29 (dezenas de honeypots na UE) **são de antes disso**.
    Podem ser de outro inquilino do IP e **não devem ser atribuídos a este ator**.

### 3.2 `185.168.208.202`: segundo console ARTEX (mesmo ASN)

- **ThreatFox:** `185.168.208.202:8787`, `botnet_cc`, tags `ARTEX` e `offensive-agency`,
  2026-11-23. [ThreatFox #2044977](https://threatfox.abuse.ch/ioc/2044977/)
- **offensive.agency:** ARTEX "confirmed" na porta 8787 em 2026-11-20. Também há nginx com *401
  Authorization Required* na porta 8080.
  [offensive.agency/host/185.168.208.202](https://www.offensive.agency/host/185.168.208.202)
- **urlscan:** 5 scans entre 25 e 26/11, inclusive da página **`/setup`**, o que indica um console
  recém-instalado.
  - [/setup](https://urlscan.io/result/01a21266-0781-748c-9450-8ff971dc5d36/)
  - [/login](https://urlscan.io/result/01a21671-da5a-71e8-9e74-c66c0851829c/)
  - [/](https://urlscan.io/result/01a21241-ad76-740e-8c16-323a8725fa23/)
- **VirusTotal:** 4 malicioso e 2 suspeito.
  - Resolução **`usa.vp911.ru` → 185.168.208.202**. vp911.ru é um serviço russo de VPN/proxy registrado
    na REG.RU, o que bate com a descrição "proxy rotativo" da planilha.
  - O RDAP mostra o maintainer `lir-ru-inetllc-1-MNT`.
  - [VirusTotal](https://www.virustotal.com/gui/ip-address/185.168.208.202)
- **AbuseIPDB:** 1 report (BR, 26/11): *"ARTEX Autonomous Penetration Testing Console."*
  [AbuseIPDB](https://www.abuseipdb.com/check/185.168.208.202)
- O rDNS `149536.ip-ptr.tech` é **compartilhado com 78.153.155.134**. É o padrão genérico de PTR do
  AS215540, então é um elo fraco. O domínio `ip-ptr.tech` aparece em um pulse OTX de *Sneaky 2FA AiTM
  PhaaS*, o que reforça o perfil da rede, não deste ator.

**Contexto do AS215540:**
- Descrito como fachada de bulletproof hosting, com controlador russo no registro corporativo do Reino
  Unido. [Análise Rat5ak/Qurium](https://github.com/Rat5ak/Anatomy-of-a-Reconnaissance-Campaign-Deconstructing-Bullet-Proof-Host---AS401116-AS401120-AS215540)
- Usado para C2 de Remcos (UAC-0050). [Intrinsec, PDF](https://www.intrinsec.com/wp-content/uploads/2025/10/TLP-CLEAR-From-espionage-to-PsyOps-Tracking-operations-and-infrastructure-of-UACs-in-2025-EN.pdf)
- Usado também por Ransomhub e Sliver, e o objeto RIPE referencia `proxy-six-mnt` (PROXY6).
  [ThirdEye](https://thirdeyeintel.com.au/2026/04/04/thirdeye-intelligence-the-blacklist-global-connectivity-solutions-llp/)
  · [Scamalytics](https://scamalytics.com/ip/isp/global-connectivity-solutions-llp)
  · [bgp.tools 185.168.208.0/24](https://bgp.tools/prefix/185.168.208.0/24)
- Contato de abuse: `abuse@globconnex.com`. A resposta deve ser fraca, dado o perfil da rede.

### 3.3 `103.47.145.110`: estação de staging do operador (achado principal)

**Rede.**
- AS199457 SolidCore Hosting. O RDAP mostra `Secure-Internet-HongKong`, abuse `IRT-GZSYSTEMS-HK`
  (GZ Systems é a controladora do PureVPN). Geo NL (Eygelshoven).
- Isso confirma a hipótese da planilha de IP do PureVPN/Gaditek.

**O que o Censys indexou em 2026-11-26** (nada foi acessado diretamente):

| Porta | Serviço | Conteúdo |
|---|---|---|
| 80 | `SimpleHTTP/0.6 Python/3.12.3` | `cap.py`, `erp/`, `log.txt`, `srv.log` |
| 8000 | `SimpleHTTP/0.6 Python/3.12.3` | **home do operador** (índice truncado em 8 KB, ordem alfabética até `b12.py`). Lista abaixo. |
| 8090 | `SimpleHTTP/0.6 Python/3.12.3` | **`ysoserial-all.jar`**, **`listener.log`** |
| 9999 | `BaseHTTP/0.6 Python/3.12.3` | responde `ok` a qualquer caminho, inclusive `/phpinfo`. É um **listener de callback/OOB** típico de canário |

**Conteúdo da porta 8000, agrupado** (os nomes são o que foi indexado; o conteúdo dos arquivos não foi
visto):

- **Proxies residenciais BR com sessão fixa:** `.proxy-br`, `.flashproxy_br`, `.flashproxy_sticky`,
  `.proxyline`, `.nm_sticky`. Isso explica os 5 IPs residenciais da planilha: tráfego roteado por pool
  comercial geolocalizado no Brasil, com sessão "sticky" para manter o IP durante um fluxo de
  login/transação.
- **Credenciais e vazamentos:** `.leakradar`, `.lr-token` (serviço de busca de credenciais vazadas),
  `.intelid`, `.john/` (John the Ripper), `acspray.py` (password spraying), `acct.json`,
  `adm_tok.txt`, `adm_tok_sv.txt`, `adm_login.js`, `.gmjwt`, `ag-token.txt`.
- **Fluxos bancários/fintech:** `ag-ocpix.txt`, `ag-retsaldo.txt`, `ag-recarga.txt`, `ag-conta2.txt`,
  `ag-cadastro.txt`, `ag-criarsol.txt`, `ag-device.txt`, `ag-login.txt`, `ag-loginact.txt`,
  `ag-prestcad.txt`, `ag-simins.txt`, `ag-soldst.txt`, `b107-transf.html`, `b107-neg.html`,
  `antecipa-index.html` (antecipação de recebíveis), `admin-routes.txt`, `admin-home.html`,
  `adm1-des-*.html` / `adm1-prod-*.html` (painéis admin de desenvolvimento e produção), `apidoc/`,
  `apidoc_uuids.py`, `allchunks.js`, `adm_chunks.txt` (extração de bundles JS para mapear APIs).
- **Certificados:** `ac2016.pfx`, `ac_participacoes_2016.pfx`, `acpfx.b64`. Podem ser certificados
  digitais (e-CNPJ/ICP-Brasil ou mTLS) roubados.
- **Apps móveis:** `.gplay-auth.json`, `.gplay-auth-armv7.json`, `apk1.sh`, `apk2.sh`, `apk-x/`,
  `apkpure*.html`, `apkcombo.html` (download de APKs para engenharia reversa).
- **Automação:** `b1.py` … `b108.sh` (scripts numerados), `aisweep.sh`, `agvenv/`, `.duckdb/`.
- **Possíveis nomes de alvos ou clientes:** diretórios como `aprovacapital/`, `axiaam/`,
  `anstartups/`, `alce/`, `armor-wz/`.

**Leitura.**
- Os servidores públicos não costumam ter o home de um usuário exposto. O mais provável é que o
  operador tenha contratado **IP dedicado + port forwarding do PureVPN** e rodado
  `python -m http.server` na própria máquina.
- Se for isso, um **pedido legal ao PureVPN/GZ Systems pode identificar o assinante**.
- O mesmo banner SSH (OpenSSH 9.6p1 Ubuntu-3ubuntu13.20, HASSH `e42184b0…`) aparece nos três hosts
  do operador. As chaves de host são diferentes, então esse elo é **fraco**.

**Reputação pública.**
- Zero em todas as fontes: VT 0/90, AbuseIPDB 0, OTX 0, ThreatFox 0, GreyNoise "não visto
  escaneando".
- Resolução histórica no VT: `fisellu.click`, registrado em 2026-01-09 e hoje apontando para
  `127.0.0.1`.
- **Vocês são, provavelmente, os primeiros a ligar este IP a atividade maliciosa.**

### 3.4 `206.72.194.134`: scanner em hospedagem compartilhada (InterServer)

- Host `plesk6600.is.cc`: Windows Server 2022 com Plesk, IIS, MailEnable, MS-SQL 2019, MariaDB e
  WinRM. Hospeda vários domínios de terceiros: `tzbd.top`, `aleveria.com`, `econogross.me`,
  `advertisation.com`.
  - Um servidor compartilhado que faz varredura costuma estar **comprometido** ou abusado por um
    inquilino.
  - [Shodan](https://www.shodan.io/host/206.72.194.134)
- **GreyNoise:** `noise: true`, visto em 2026-11-26, classificação *unknown*.
  [viz.greynoise.io](https://viz.greynoise.io/ip/206.72.194.134)
- **AbuseIPDB:** 5 reports em 25 e 26/11, score 25.
  [AbuseIPDB](https://www.abuseipdb.com/check/206.72.194.134)
  - Fuzzing de diretórios e painéis.
  - Honeypot T-Pot com ~3.700 hits nas portas 22, 80, 443, 500, **2375/2376 (Docker API)**, 3000,
    4500, **6443 (Kubernetes)**, 8000 e 8080.
  - Um report dos EUA registra `GET /api/webhooks` com **`Host: core.mwbank.com.br`**, ou seja, outra
    instituição financeira brasileira foi sondada pela mesma origem no mesmo período.
- **VT:** 1/90 (Abusix). Comentário da comunidade descreve fuzzing automatizado.
  [VirusTotal](https://www.virustotal.com/gui/ip-address/206.72.194.134)
- Abuse: `abusencc@interserver.net`. Vale reportar, porque a InterServer costuma agir.

### 3.5 `54.224.35.102`: EC2 AWS (scanner canário / OIDC)

- EC2 us-east-1 (Ashburn). GreyNoise `noise: true` em 26/11. AbuseIPDB 1 report (FR, categoria Web
  App Attack, 26/11).
- Resolução no VT: **`54-224-35-102.ipv4.nknlabs.io`**. O domínio `nknlabs.io` foi criado em
  **2026-11-05** (Dynadot) e o alphaMountain o marca como malicioso.
  - O padrão `<ip>.ipv4.<domínio>` é de **DNS wildcard que embute o IP**, como sslip.io/nip.io.
  - A lista pública de infra ARTEX tem vários hosts `*.sslip.io`, então pode ser a mesma prática com
    um domínio próprio. A ligação é **hipótese, confiança baixa**.
- O Datadog registra o user-agent de canário do ARTEX **`artex-i21861-canary`**, entre outros. O papel
  "Scanner Canário" da planilha é compatível com isso: verifiquem o UA nos logs (§6).
- [AbuseIPDB](https://www.abuseipdb.com/check/54.224.35.102) · [GreyNoise](https://viz.greynoise.io/ip/54.224.35.102)
- Abuse: `trustandsafety@support.aws.com`.

### 3.6 IPs residenciais BR

- **`177.101.41.206`** (MICROTELL, Montes Claros/MG):
  - Expõe na porta 80 um painel *".::Welcome to the Web-Based Configurator::."* (CPE/roteador).
  - Tem 19 reports no AbuseIPDB entre jul e ago/2026: varredura SMB/445 *"Possible Ransomware
    Attack"* e *"Web bot: denial-of-service flood"*.
  - VT 3/90 (GreyNoise, MalwareURL, SOCRadar).
  - É um **roteador comprometido** que vira nó de proxy/botnet.
  - [AbuseIPDB](https://www.abuseipdb.com/check/177.101.41.206) · [OTX pulse](https://otx.alienvault.com/pulse/6a2438c113807404fa5183f5)
- **`177.105.150.252`, `186.222.146.126`, `179.180.203.18`, `177.9.46.227`:** nenhum registro em
  VT, AbuseIPDB, OTX, ThreatFox, GreyNoise, Shodan ou Censys. É o perfil esperado de proxy residencial
  "limpo", que é justamente o motivo de o operador pagar por eles.

---

## 4. Contexto: o que é o ARTEX e por que importa

- **O que é.** Framework open-source de pentest autônomo com LLM: backend em Go, console em Next.js e
  PostgreSQL. Um agente planejador distribui tarefas para agentes executores.
  - O repositório original (autor "Autumn-27") saiu do ar em outubro de 2026, mas continua circulando
    em forks (ScopeWeaver, "ARTEX PRO").
  - [Google GTIG/Mandiant](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks)
    · [Exaforce](https://www.exaforce.com/blogs/inside-artex-technical-teardown)
    · [StepSecurity](https://www.stepsecurity.io/blog/artex-ai-pentesting-tool-attackers-leaked-secrets)
- **Quem usa.**
  - UNC7228 / Storm-0940 (nexo China), grupos de extorsão financeiramente motivados e campanhas de
    roubo de credenciais vistas pelos sensores MadPot da AWS.
  - FBI FLASH em 13/11/2026.
  - [AWS](https://aws.amazon.com/blogs/security/amazon-threat-intelligence-observes-threat-actors-running-cybercrime-campaigns-with-artex-ai-agents/)
    · [Infosecurity](https://www.infosecurity-magazine.com/news/chinese-north-korea-artex/)
    · [Industrial Cyber (FBI)](https://industrialcyber.co/industrial-cyber-attacks/fbi-warns-hackers-weaponizing-artex-ai-framework-to-automate-attacks-on-energy-manufacturing-telecom/)
    · [SOCRadar: 916 consoles nos EUA](https://socradar.io/blog/artex-ai-pentest-consoles-us/)
- **Comportamento observável** (Datadog):
  - User-agents `artex-pentest/1.0`, `artex-readonly/1.0`, `artex-audit/1.0`, `artex-verify/1.0`,
    `ARTEX-worker/1.0`, `artex-spawn/1`, `Mozilla/5.0 ARTeX`, `artex-*-canary`.
  - Requisições de calibração de 404: `/zzz-nonexistent-xyz123`, `zzz_nonexistent_abc.txt`.
  - Em nuvem: leitura anônima de S3, `SignUp` em Cognito público, `ListSecrets` /
    `DescribeParameters`, busca de `AKIA`/`password` em CloudWatch.
  - [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/)

**Atribuição.** O caso mistura sinais diferentes:
- Infra russa/bulletproof (AS215540, PROXY6, vp911.ru, app com título em russo antes da reconstrução
  do host).
- Ferramenta de origem chinesa (ARTEX).
- Artefatos inteiramente em português, focados em fluxos de fintech BR, usando proxy residencial BR.

A hipótese mais consistente é um **operador ou grupo de fraude brasileiro, financeiramente motivado,
que aluga infra de prateleira** (bulletproof + VPN + proxy residencial) e usa o ARTEX como
acelerador. **Não há evidência para atribuir a um ator nomeado.**

---

## 4.1 Relatórios públicos de vendors relacionados ao caso

Os relatórios abaixo foram lidos procurando os 10 IPs, os /24, os ASNs e os domínios pivô.
**Nenhum IP aparece literalmente em nenhum deles.** O que existe é sobreposição de TTP e de perfil.
O relatório que mais se aproxima (ZenoX / Open Ledger) não tem a lista de IOCs publicada no material
acessível.

| Relatório | Data | Ator | Relação com este caso |
|---|---|---|---|
| **ZenoX: Operação "Open Ledger"** (via TecMundo/Estadão; cobertura em [Bitnotícias](https://bitnoticias.com.br/noticias/redscanner-ia-ataques-instituicoes-brasileiras-hacker/), [TechTudo](https://www.techtudo.com.br/guia/2026/11/ataque-hacker-expoe-dados-de-15-milhao-de-cartoes-no-brasil-veja-o-que-fazer-edsoftwares.ghtml), [Guaíra News](https://www.guairanews.com/2026/11/13/operacao-open-ledger-roubo-dados-cartoes-1-5-milhao/), [SpaceMoney](https://www.spacemoney.com.br/tecnologia/redscanner-ia-ataques-40-alvos-brasil), [Symplexia](https://news.symplexia.com/pt-br/2026/11/tecnologia-inovacao/tecnologia/operacao-criminosa-atinge-mais-de-40-instituicoes-financeiras-no-brasil/)) | 04/11/2026 | **RedScanner**, associado pela ZenoX a **PLUMP SPIDER** | **Forte sobreposição com `103.47.145.110`**, ver abaixo |
| [CrowdStrike: PLUMP SPIDER](https://www.crowdstrike.com/en-us/adversaries/plump-spider/) | perfil | PLUMP SPIDER = SHADOW-AETHER-064 = BREEZE COMET = CL-CRI-1163 | eCrime brasileiro ativo desde set/2023 contra bancos e fintechs BR. IOCs só sob demanda |
| [ZenoX / CNN Brasil: PLUMP SPIDER, 84 mil contatos](https://www.cnnbrasil.com.br/nacional/sudeste/sp/grupo-de-hackers-brasileiros-usa-84-mil-contatos-e-milhares-de-cartoes-vazados-para-aplicar-golpes/) · [Boca](https://boca.com.br/seguranca/plump-spider-ataques-instituicoes-financeiras) | 25/11/2026 | PLUMP SPIDER | A plataforma do grupo inclui busca de credenciais vazadas por domínio, o que bate com `.leakradar` / `.lr-token` no staging |
| [Google GTIG: BREEZE COMET](https://cloud.google.com/blog/topics/threat-intelligence/financially-motivated-threat-actor-breeze-comet-targets-brazil/) · [BlackTree](https://blacktree.nl/2026/09/01/breeze-comet-brazil-payment-rails-fraud/) | 01/09/2026 | BREEZE COMET (ex-UNC5669) | Pix/STR/boleto, **credenciais mTLS/RSFN**, password spraying, scripts gerados por LLM. Bate com os `.pfx`, `acspray.py` e `ag-ocpix` |
| [Trend Micro: Vibe Hacking (SHADOW-AETHER-064)](https://www.trendmicro.com/en_us/research/26/e/vibe-hacking-two-ai-augmented-campaigns-target-government-and-financial-sectors-in-latin-america.html) · [threat.wiki](https://threat.wiki/ops/shadow-aether-ai-augmented-latam-intrusions/) · [Security Leaders](https://securityleaders.com.br/vibe-hacking-bancos-brasileiros-viram-alvos-de-ataques-automatizados-por-ia-agentica/) | 11/05/2026 | SHADOW-AETHER-064 | Exploração de JBoss (Java), agentes de IA, foco em financeiras BR. C2 em SKN Subnet (CH) e DEDIK (DE), **ASNs diferentes dos deste caso** |
| [CrowdStrike: SLIM SPIDER](https://www.letsmoney.com.br/noticias/crowdstrike-slim-spider-grupo-brasileiro-pix/) · [THN](https://thehackernews.com/2026/09/slim-spider-steals-crypto-custody.html) · [Hazetec](https://www.hazetec.com/briefs/20260908-slim-spider-threat-actor-targets-brazilian-financial-institutions-for-crypto.html) | 09/2026 | SLIM SPIDER (outro cluster BR) | Nuvem de bancos/fintechs, painel "Painel Pix", varredura de APIs. Apenas contexto |
| [Banco Central via Let's Money](https://www.letsmoney.com.br/banco-central/bc-agentes-ia-ataques-ciberneticos-financeiras/) · [Valor](https://valor.globo.com/financas/noticia/2026/11/17/bc-observa-uso-intensivo-de-agentes-de-ia-em-ataques-ciberneticos.ghtml) | 17/11/2026 | — | BC observa "uso intensivo de agentes de IA" contra financeiras desde outubro |
| [Athena Security: Bell e UE](https://athenasecurity.com.br/ataques-com-agentes-de-ia-bell-comissao-europeia/) | 24/11/2026 | ARTEX (CERT-EU) + RedScanner | Junta no mesmo texto o ARTEX (nossos IPs 78.153/185.168) e o RedScanner |
| [ZenoX: FortiBleed](https://zenox.ai/en/fortibleed-anatomy-of-the-fortibleed-campaign-based-on-the-server-that-the-attackers-themselves-left-exposed/) | 20/06/2026 | sem nome | Colheita de credenciais FortiGate a partir de servidor exposto pelo atacante, com agente de IA (CyberStrike). IPs mascarados, sem match. Só contexto para o "Invasor FGT" |

### Por que `103.47.145.110` parece ser a infraestrutura descrita no "Open Ledger"

| ZenoX / Open Ledger (segundo a imprensa) | Observado em `103.47.145.110` (Censys, 26/11) |
|---|---|
| Descoberto por "um servidor dos invasores exposto à internet, sem senha", com "diretórios acessíveis sem proteção" | Python SimpleHTTP servindo o home do operador nas portas 80, 8000 e 8090 |
| Servidor "localizado na Alemanha" | Geo **Eygelshoven (NL)**, cidade colada na fronteira com Aachen (DE). Bases de geo-IP divergem nesse caso |
| Diretório com "credenciais, chaves SSH, dumps e perfis de IA" | `.ssh/`, `acct.json`, `adm_tok.txt`, `.lr-token`, `.gmjwt`, `.pfx`, `aisweep.sh`, `ai44/`, `agvenv/` |
| Alvos: fintechs e **escrituradoras de fundos**; "registros sintéticos para testar plataformas" | `axiaam/`, `aprovacapital/` (nomes com cara de gestora/securitizadora), `antecipa-*` (recebíveis), `ag-cadastro`, `ag-simins`, `ag-criarsol` |
| Cadeia via **fornecedores de tecnologia** | `apidoc/`, `apidoc_uuids.py`, `allchunks.js`, `adm1-des-*` / `adm1-prod-*` (painéis de fornecedor) |
| "Após a resposta a incidentes, voltaram a executar técnica de obtenção de credenciais" | Servidor **ainda exposto e ativo em 26/11**, um mês depois da descoberta de 27/10 |
| Grupo BR financeiramente motivado (PLUMP SPIDER) | Todos os artefatos em português, proxies residenciais BR (`.proxy-br`, `.flashproxy_br`) |

**Avaliação.** A probabilidade de `103.47.145.110` ser infraestrutura do RedScanner / PLUMP SPIDER (o
mesmo servidor ou um sucessor) é **média**. A confirmação depende da lista de 86 IOCs da ZenoX, que não
está pública no material acessível (o TecMundo/Estadão bloqueia leitura automática, e o relatório não
está na listagem de pesquisa de zenox.ai). **Ação:** pedir a lista à ZenoX
([contato](https://zenox.ai/pt/contacts/)) e à CrowdStrike (IOCs de PLUMP SPIDER sob demanda) e
cruzar com os 10 IPs.

**Hipótese de ligação entre os dois eixos.** O ARTEX (78.153 / 185.168) é a ferramenta de agente de
IA; o staging (103.47) é a estação do operador BR. A imprensa descreve o RedScanner usando "agentes de
IA comerciais" e "centenas de subagentes". Um console ARTEX alugado em bulletproof é uma forma
plausível disso. **Não há evidência técnica direta ligando os dois eixos** além da coincidência
temporal e de alvo no seu incidente. Tratem como hipótese.

---

## 5. Correções na planilha (ASN e geolocalização)

Fonte: RDAP do Registro.br, cruzado com ipinfo, Censys e AbuseIPDB. A geolocalização de IP residencial
é aproximada. O **ASN é objetivo**.

| IP | Planilha | Observado |
|---|---|---|
| `177.105.150.252` | AS16735 Algar, Uberlândia/MG | **AS262462 Aranet Play**, Araguaína/TO (`177-105-150-252.aranet.net.br`) |
| `177.101.41.206` | AS16735 Algar, Uberaba/MG | **AS262606 MICROTELL SCM**, Montes Claros/MG (`…clientes.microtellinternet.com.br`) |
| `177.9.46.227` | AS28573 Claro, São Paulo/SP | **AS27699 Telefônica Brasil (Telesp)**, Ribeirão Preto/SP (`177-9-46-227.dsl.telesp.net.br`) |
| `186.222.146.126` | AS28573 Claro, Rio de Janeiro/RJ | AS28573 Claro ✔, geo Imperatriz/MA (`bade927e.virtua.com.br`) |
| `179.180.203.18` | AS18881 Vivo, SP | AS18881 Telefônica ✔, geo Santa Luzia/MG |
| `103.47.145.110` | AS199457 SolidCore (Gaditek/PureVPN) | ✔ AS199457; RDAP HK, abuse `IRT-GZSYSTEMS-HK`; geo NL |

Os pedidos de preservação de logs às operadoras (§6) precisam ir para o ASN correto.

---

## 6. Ações recomendadas

**Imediatas (contenção e verificação de comprometimento)**

1. **Verificar egress.** Procurem conexões **de servidores internos para fora** com destino a
   `103.47.145.110` (principalmente portas **9999** e **8090**), `78.153.155.134:80/8787` e
   `185.168.208.202:8787`, em firewall, proxy e DNS.
   - O listener na 9999 e o `ysoserial` + `listener.log` na 8090 indicam teste de **RCE por
     desserialização Java com callback out-of-band** (compatível com o canário Axis2).
   - **Qualquer callback de dentro para fora significa RCE confirmado.** Nesse caso, isolem o host e
     tratem como incidente crítico.
2. **Bloquear na borda** (FortiGate e WAF), entrada e saída: `78.153.155.134`, `185.168.208.202`,
   `103.47.145.110`, `206.72.194.134`. Considerem bloquear o **AS215540 inteiro**, já que há pouco
   tráfego legítimo esperado dele. Para `54.224.35.102`, apliquem bloqueio temporário com revisão
   (é IP da AWS e pode ser reatribuído).
3. **Não bloquear de forma permanente os IPs residenciais.** Usem os IPs para correlação e para
   *step-up* de autenticação, e tratem proxy residencial BR com sessão fixa como sinal de risco no
   antifraude (device fingerprint + velocidade + ASN residencial com IP "limpo").
4. **Hunting nos logs** (WAF, API gateway, IdP/OIDC, CloudTrail, Axis2/Tomcat):
   - User-agent contendo `artex` (sem diferenciar maiúsculas) e `ARTeX`.
   - Caminhos `/zzz-nonexistent-xyz123` e `zzz_nonexistent_abc.txt`.
   - Corpos com serialização Java (`rO0AB`, `aced0005`) em endpoints Axis2/SOAP.
   - `/actuator/*`, `/.well-known/openid-configuration`, `/api/webhooks`.
   - Rajadas de 404 seguidas de requisições bem-sucedidas a painéis admin.
5. **Checar exposição a partir dos nomes de arquivo do staging:**
   - Rotacionar tokens e credenciais de admin. `adm_tok.txt`, `adm_login.js`, `admin-routes.txt` e
     `adm1-prod-*.html` indicam que o operador mapeou e pode ter obtido acesso a painéis admin. Se
     algum fluxo `ag-*` (Pix/OC, saldo, recarga, transferência, cadastro, antecipação) for de vocês ou
     de clientes da Bankly, considerem o painel comprometido até prova em contrário.
   - Verificar se `ac_participacoes_2016.pfx` / `ac2016.pfx` corresponde a algum certificado
     (e-CNPJ, mTLS de parceiro, Open Finance) da empresa ou de clientes. Se sim, **revogar já**.
   - Cruzar `aprovacapital/`, `axiaam/`, `anstartups/`, `alce/` com a carteira de clientes e parceiros
     BaaS. Se houver correspondência, notificar.
   - Revisar contas que passaram por spraying (`acspray.py`) e credenciais que possam estar no
     LeakRadar.

**Curto prazo (preservação e notificação)**

6. **Preservação de evidência.**
   - O índice do Censys (salvo em `evidencias/raw/103.47.145.110/censys.json`) é a prova atual do
     diretório aberto. Ele pode sumir a qualquer momento.
   - **Baixar os arquivos do servidor do atacante é decisão do jurídico/IR, não da CTI.** Isso é
     contato ativo, pode alertar o operador e envolve dados de terceiros. Se aprovado, façam de
     infraestrutura isolada e não atribuível, com cadeia de custódia.
7. **Pedidos legais e de preservação:**
   - **PureVPN / GZ Systems** (IP dedicado / port forwarding em `103.47.145.110`): é o pedido com
     maior chance de identificar o assinante.
   - Operadoras dos IPs residenciais, usando os ASNs corrigidos do §5, para preservação de logs CGNAT
     com timestamp exato.
8. **Abuse e comunidade:**
   - Notificar `abusencc@interserver.net` (206.72.194.134) e `trustandsafety@support.aws.com`
     (54.224.35.102).
   - Notificar **CERT.br**.
   - Avaliar compartilhar com a outra instituição sondada (`mwbank`) via canal setorial (por exemplo,
     um ISAC/grupo de fraude bancária).
   - **Publicar `103.47.145.110` no ThreatFox/AbuseIPDB só depois da decisão do item 6**, porque a
     publicação pode alertar o operador.
9. **MISP:**
   - Criar o evento com `distribution: 0` e TLP:AMBER.
   - Atributos: os 10 IPs; os domínios `usa.vp911.ru`, `le2c22a1.justinstalledpanel.com`,
     `54-224-35-102.ipv4.nknlabs.io` e `fisellu.click`; os fingerprints de favicon do ARTEX.
   - Tags: `c2`, `artex`, `residential-proxy`, `fraud`.
   - Os IPs não existiam no MISP.

**Detecção contínua**

10. Criar alertas para novos consoles ARTEX no AS215540 e em ASNs bulletproof:
    - Shodan `http.title:"Autonomous Penetration Testing Console"` ou `http.favicon.hash:-1898746557`.
    - Censys favicon `-576220750`.

---

## 7. MITRE ATT&CK (mapeamento do analista, inferido a partir das evidências acima)

| Tática | Técnica | Evidência |
|---|---|---|
| Resource Development | T1583.003 Virtual Private Server | VPS no AS215540 e na InterServer |
| Resource Development | T1588.002 Obtain Capabilities: Tool | ARTEX, ysoserial, John the Ripper |
| Resource Development | T1584.005 Compromise Infrastructure: Botnet | CPE `177.101.41.206` |
| Reconnaissance | T1595.002 / T1595.003 Vulnerability / Wordlist Scanning | fuzzing, Actuator, Axis2, OIDC, Docker/K8s APIs |
| Reconnaissance | T1592 / T1594 Gather Victim Host Info / Search Victim-Owned Websites | `allchunks.js`, `apidoc/`, APKs baixados |
| Initial Access | T1190 Exploit Public-Facing Application | ysoserial + listener OOB, Axis2, FortiGate |
| Initial Access / Persistence | T1078 Valid Accounts | tokens admin, LeakRadar |
| Credential Access | T1110.003 Password Spraying · T1110.002 Password Cracking | `acspray.py`, `.john/` |
| Credential Access | T1552.004 Unsecured Credentials: Private Keys | `.pfx` / `acpfx.b64` |
| Credential Access | T1528 Steal Application Access Token | `adm_tok.txt`, `.gmjwt`, `ag-token.txt` |
| Command and Control | T1071.001 Web Protocols | console ARTEX em HTTP 80/8787 |
| Command and Control | T1090.002 / T1090.003 External / Multi-hop Proxy | VPN + bulletproof + proxy residencial BR (12 IPs) + egress Zscaler |
| Resource Development | T1608.001 Stage Capabilities: Upload Malware | Repositório Helm `k8sargo-0.2.0.tgz` em `82.22.38.99` |
| Resource Development | T1584.004 Compromise Infrastructure: Server | `206.72.194.134` (Plesk), `177.104.180.43` (pfSense), `72.61.135.136` (n8n), `186.208.57.173` (Unimed) |
| Initial Access | T1199 Trusted Relationship | Payload repassado pelo egress da Bankly ao mTLS do BV (`54.197.47.247`) |
| Defense Evasion | T1550.001 Use Alternate Authentication Material: Application Access Token | Bypass de JWT legado no DWR `AutenticacaoJwtCaFacade` |

---

## 8. Fase 2: 13 IPs adicionais

> Coleta passiva, como na fase 1. Só os endereços IP foram enviados às fontes externas. CPF, CNPJ e
> nomes da planilha interna **não** foram consultados em nenhum serviço externo nem são repetidos
> aqui. A referência é à linha da planilha.

### 8.1 Visão geral

| IP | Papel (planilha) | Papel revisado | Principais evidências | Veredito | Conf. |
|---|---|---|---|---|---|
| `54.197.47.247` | Injeção de cabeçalhos mTLS BV | **Egress de produção da Bankly** (relay da injeção) | Shodan porta 264: Check Point `PRDLNXCHECKPOINTEGRESSBKLY-Member-B` / `PRDLNXCHECKPOINTMGMTBKLY`; zero reputação | **Infra própria/parceira usada como relay** | Alta |
| `82.22.38.99` | Sondagem hostil de painel BaaS | **Listener de callback + repositório Helm do operador** | Shodan: BaseHTTP com eco de path em 443/8131/8141/8291, open-dir 18077 (`k8sargo-0.2.0.tgz`), RabbitMQ; Censys: `banking.fitbank.com.br.82-22-38-99.sslip.io` | **Malicioso** | Alta |
| `147.161.246.254` | Bypass de JWT legado (DWR) | Egress Zscaler (ZRH) usado para ataque | AbuseIPDB 306 reports / score 100; GreyNoise *malicious*; honeypot Decoyra com login SSH e comandos (22–25/11); 17 pulses OTX | **Malicioso** (IP compartilhado) | Alta para atividade, baixa para bloqueio amplo |
| `177.104.180.43` | Reconhecimento contínuo do sandbox | Scanner persistente em datacenter BR (EVEO), pfSense exposto | AbuseIPDB 655 reports / 321 usuários (port scan, SSH, RDP, SMB); VT 8/90; 14 pulses OTX | **Malicioso** (provável host comprometido) | Alta |
| `72.61.135.136` | Sondagem canário transacional | VPS Hostinger SP com stack de automação (Coolify, **n8n**, **WAHA** (WhatsApp API), **Qdrant**) de uma empresa de serviços médicos | VT/OTX: ~26 subdomínios; zero reputação | **Suspeito**: provável servidor de terceiro comprometido/abusado | Média-baixa |
| `216.244.66.195` | Reconhecimento de infra | **Moz DotBot** (crawler SEO) | GreyNoise *benign* "Moz DotBot"; AbuseIPDB score 91 só por bad-bot/modsecurity | **Provável falso positivo** | Alta |
| `192.141.120.50` | Proxy residencial transacional | Proxy residencial | VT tag `proxy`; AbuseIPDB 8 reports (scraper, DoS bot, sondagem de painéis) | Suspeito | Média |
| `143.255.233.181` | Proxy residencial transacional | Proxy residencial | VT tag `proxy`; AbuseIPDB 1 report (bad bot, UA iPhone) | Suspeito | Média |
| `168.90.124.152` | Proxy residencial transacional | **CPE/IoT infectado** | VT: comunica com ELF **Mirai/Gafgyt** (41 detecções) | Suspeito (vítima-proxy) | Média |
| `45.165.28.171` | Proxy residencial transacional | Proxy residencial | AbuseIPDB 3 reports "web bot DoS flood" | Suspeito | Média |
| `189.46.100.67` | Proxy residencial transacional | Proxy residencial | VT: arquivo antigo associado (`Setup.EXE`, 2015), pouco relevante | Sem reputação atual | Baixa |
| `177.200.36.110` | Proxy residencial transacional | Proxy residencial | Histórico mínimo (UFW 2025, honeypot 2023) | Sem reputação atual | Baixa |
| `186.208.57.173` | Proxy residencial transacional | **Rede corporativa da Unimed SJC (AS53150, uso "Commercial")** | Sem reputação | **Suspeito**: host corporativo comprometido ou proxyware | Média |

### 8.2 Achados por IOC

**`54.197.47.247`: egress da Bankly como relay da injeção contra o BV**
- O Shodan vê a porta 264/tcp (Check Point FW1 topology) com banner fixo de set a nov/2026:
  `Firewall Host: PRDLNXCHECKPOINTEGRESSBKLY-Member-B` · `SmartCenter Host: PRDLNXCHECKPOINTMGMTBKLY`.
  [Shodan](https://www.shodan.io/host/54.197.47.247)
- As resoluções no VT (`api.closeable.co`, `*.marketing.adobe.com`...) são **resíduo de reuso de IP
  EC2** e não têm relação.
- **Leitura.** O payload (`%0D%0ADocument: ...` e `UNION SELECT`) chegou ao `mtls-api.bancobv.com.br`
  com origem no NAT de produção da Bankly. Ou seja:
  - (a) o atacante injetou o payload em um campo de API da Bankly que é **repassado como header ou
    parâmetro** ao BV (header injection / request smuggling por proxy); ou
  - (b) há um workload comprometido dentro da VPC da Bankly.
- (a) é mais provável, considerando a sondagem em massa do painel e das APIs BaaS. **As duas exigem
  correlacionar com os logs de aplicação da Bankly no mesmo timestamp** para achar a requisição de
  origem (IP, token e conta).
- Isso é coerente com o foco do BREEZE COMET/PLUMP SPIDER em **credenciais e canais mTLS/RSFN** (§4.1).

**`82.22.38.99`: listener de callback e staging (HOSTKEY, Milão)**
- Portas e serviços (Shodan, 19–26/11):
  - `BaseHTTP/0.6 Python/3.10.12` respondendo `{"ok":true}` (443), `{"ok": true, "path": "/"}` (8131),
    `ok` (8141) e `path=/ method=GET` (8291). São **coletores de OOB que registram o caminho**, o
    mesmo desenho do listener 9999 de `103.47.145.110`.
  - Porta 18077 (`SimpleHTTP`, open-dir): `index.yaml` + `k8sargo-0.2.0.tgz`. É um **repositório de
    chart Helm** servido pelo atacante. Possível payload para Argo CD/Helm (supply chain em
    Kubernetes). O conteúdo não foi visto.
  - RabbitMQ 3.9.27 (5672) e EPMD (4369): fila de tarefas, compatível com orquestração de agentes.
  - SSH OpenSSH 8.9p1 Ubuntu 22.04.
  - [Shodan](https://www.shodan.io/host/82.22.38.99) · [Censys](https://platform.censys.io/hosts/82.22.38.99)
- DNS (Censys, 26/11): `82-22-38-99.sslip.io` e **`banking.fitbank.com.br.82-22-38-99.sslip.io`**.
  - O sslip.io resolve qualquer `*.<ip>.sslip.io` para o IP embutido. Colocar `banking.fitbank.com.br`
    no prefixo serve para **enganar validações de allowlist** de URL de webhook ou callback, ou para
    gerar canários com "cara" de domínio bancário legítimo.
  - **Verifiquem se alguma URL de webhook ou callback cadastrada na Bankly contém `sslip.io`, `nip.io`
    ou um IP embutido.**
  - A lista pública de infra ARTEX (§3.1) também tem vários `*.sslip.io`, e `54.224.35.102` usa o
    padrão equivalente `*.ipv4.nknlabs.io`.
- AbuseIPDB 1 report (port scan, 14/11). Sem ThreatFox ou OTX: **ainda não catalogado**.
- O stack (Ubuntu 22.04, Python 3.10.12) coincide com o que `78.153.155.134` rodava antes da
  reconstrução em 18–22/11, mas as **chaves SSH são diferentes**. O elo é fraco.

**`147.161.246.254`: egress Zscaler (Zurique)**
- AbuseIPDB: 306 reports de 170 usuários, score 100 (SSH brute force, web attack, WordPress, SMTP 587),
  até 26/11 23:55. [AbuseIPDB](https://www.abuseipdb.com/check/147.161.246.254)
- GreyNoise: *malicious*, visto em 26/11. [GreyNoise](https://viz.greynoise.io/ip/147.161.246.254)
- VT: *"logged in to an SSH decoy with a guessed password, ran commands in the decoy shell"*
  (Decoyra, 22–25/11). VT crowdsourced registra brute force web e RCE via web em 25/11.
  [VirusTotal](https://www.virustotal.com/gui/ip-address/147.161.246.254)
- **Cuidado:** é um nó de saída do Zscaler Internet Access, compartilhado por muitos clientes
  corporativos. O abuso pode vir de um tenant de trial ou comprometido.
  - Bloquear **o /32** em endpoints sensíveis é aceitável. Bloquear o **AS62044** derruba clientes
    legítimos.
  - O JA4/TLS idêntico ao de `206.72.194.134` sugere que o cliente do atacante **não passa por
    inspeção TLS do Zscaler** (túnel/bypass) e que é **o mesmo cliente ou ferramenta** nos dois
    pontos. Esse é o melhor IOC: **o fingerprint, não o IP**.
- Report de abuse: `poc-abuse@zscaler.com`, com timestamps exatos. O Zscaler identifica o tenant.

**`177.104.180.43`: scanner em datacenter BR (EVEO)**
- Página `pfSense - Login` exposta (80). AbuseIPDB: 655 reports de 321 usuários (jul a out/2026) por
  port scan, RDP (3389), SSH, Redis e SMB. VT 8/90 e comentário T-Pot com *"OpenCTI threat score
  86/100"*. 14 pulses OTX.
  [AbuseIPDB](https://www.abuseipdb.com/check/177.104.180.43) · [VirusTotal](https://www.virustotal.com/gui/ip-address/177.104.180.43)
- Perfil de **firewall ou servidor de cliente da EVEO comprometido**, usado como scanner há meses. A
  sondagem de `bff.open.sandbox.bankly.com.br` (15–24/11) é coerente.
- Abuse: EVEO "Security EVEO Cloud" (RDAP).

**`72.61.135.136`: VPS Hostinger SP (stack n8n/WAHA/Qdrant de terceiro)**
- Hospeda ~26 subdomínios de uma empresa de serviços médicos: `coolify.`, `n8n.`, `waha.`, `qdrant.`,
  `chat.`, `ffmpeg.`, `quiz.` etc. Cert padrão do Traefik.
- A urlscan mostra a política de privacidade da empresa (jun–ago/2026). Zero reputação.
- **Hipótese:** uma instância **n8n** ou outra aplicação exposta desse VPS foi comprometida e passou a
  rodar as sondagens do saldo pré-TED; ou o mesmo operador usa esse VPS.
- Não há evidência pública de malícia. Tratem como **vítima provável**: notificar `abuse@hostinger.com`
  com timestamps e não expor o nome da empresa.
- WAHA (WhatsApp HTTP API) e Qdrant são ferramentas comuns em automação de marketing. A coincidência
  com o uso de WhatsApp pelo PLUMP SPIDER (§4.1) é **fraca**.

**`216.244.66.195`: Moz DotBot (provável falso positivo)**
- GreyNoise *benign*, nome "Moz DotBot". Os 1.205 reports do AbuseIPDB são, na grande maioria, regras
  de bad-bot/modsecurity casando `dotbot` no User-Agent.
- **Se as requisições do incidente vieram com UA `DotBot`, retirem da lista de IOCs.** Se vieram com
  outro UA, alguém está usando a faixa da Wowrack: nesse caso mantenham.

**Proxies residenciais (fase 2)**
- `192.141.120.50` e `143.255.233.181` têm **tag `proxy` no VirusTotal**: são nós conhecidos de rede
  de proxy residencial.
- `168.90.124.152` comunica com um ELF **Mirai/Gafgyt**: um CPE infectado revendido como proxy.
- `186.208.57.173` **não é residencial**: pertence ao bloco corporativo da **Unimed São José dos
  Campos** (AS53150, uso "Commercial"). Um endpoint ou appliance dessa rede está sendo usado como
  saída, por malware, proxyware ou acesso indevido. **Notificar a Unimed SJC** (contato de abuse no
  RDAP).
- `189.46.100.67`, `177.200.36.110` e `45.165.28.171` não têm reputação relevante, o perfil esperado
  de proxy residencial.

### 8.3 Correções de ASN (fase 2), via RDAP Registro.br/ARIN/RIPE

| IP | Planilha | Observado |
|---|---|---|
| `147.161.246.254` | AS62044 Zscaler (CH) | ✔ |
| `54.197.47.247` | AS14618 AWS us-east-1 | ✔ (Ashburn) |
| `177.104.180.43` | AS53107 EVEO | ✔ (São Paulo) |
| `82.22.38.99` | AS57043 HOSTKEY (Holanda) | ✔ ASN; geo **Milão (IT)** |
| `72.61.135.136` | AS47583 Hostinger (LT/US) | ✔ ASN; geo **São Paulo (BR)**, `srv1234333.hstgr.cloud` |
| `216.244.66.195` | AS33070 Wowrack | **AS23033 Wowrack**, Tukwila/WA |
| `192.141.120.50` | AS262444 MVF Network | **AS267466 MVF NETWORK**, Iguaí/BA |
| `177.200.36.110` | AS263720 Linq Telecom | **AS266539 LINQ TELECOMUNICAÇÕES**, Goiânia/GO |
| `168.90.124.152` | AS266624 Nova Fibra | **AS264446 MIDIX FIBRA** / Network Internet Serviços, Paulo Afonso/BA |
| `45.165.28.171` | AS265935 StarWeb Internet | **AS268655 Sérgio Murilo dos Santos ME** (Inforlink CE), Cariré/CE |
| `189.46.100.67` | AS28573 Claro | **AS27699 Telefônica Brasil** (Telesp), Sumaré/SP |
| `143.255.233.181` | AS264057 GigaMais Fibra | **AS28649 Desktop Sigmanet**, Ribeirão Preto/SP |
| `186.208.57.173` | AS28573 Claro | **AS53150 Unimed São José dos Campos**, rede corporativa |

### 8.4 Mapa consolidado dos 23 IPs

| Eixo | IPs | Função |
|---|---|---|
| **A. Console de agentes IA (ARTEX)** | `78.153.155.134`, `185.168.208.202` | Orquestração dos agentes, AS215540 bulletproof |
| **B. Staging e receptores de callback** | `103.47.145.110` (PureVPN), `82.22.38.99` (HOSTKEY) | Diretórios abertos com Python SimpleHTTP; listeners BaseHTTP que ecoam path; ysoserial; Helm chart |
| **C. Scanners e executores em hosting** | `206.72.194.134`, `147.161.246.254`, `177.104.180.43`, `54.224.35.102`, `72.61.135.136` | Fuzzing, bypass de JWT/DWR, sondagem do sandbox e do saldo pré-TED. Vários parecem servidores de terceiros comprometidos |
| **D. Proxies residenciais/corporativos BR** | 5 da fase 1 + 7 da fase 2 | Logins e validações transacionais (titularidade, saldo, chave Pix) com IP "limpo" e sessão fixa |
| **E. Relay pela cadeia de fornecedores** | `54.197.47.247` (egress da Bankly) | Payload repassado ao mTLS do BV |
| Ruído | `216.244.66.195` | Crawler SEO (Moz DotBot) |

**Elos técnicos entre os eixos (do mais forte ao mais fraco):**
1. **JA4/TLS idêntico** entre `147.161.246.254` e `206.72.194.134` no endpoint DWR (sua telemetria).
2. Mesmo **desenho de staging** em B: SimpleHTTP servindo arquivos e BaseHTTP como coletor de OOB.
3. **DNS wildcard com IP embutido** (`*.sslip.io`, `*.ipv4.nknlabs.io`) em B e C, também presente na
   lista pública de infra ARTEX.
4. Ferramental **Java** (ysoserial + DWR + Axis2): a sondagem de `AutenticacaoJwtCaFacade` é DWR
   (Direct Web Remoting), um alvo clássico de desserialização Java.
5. Configs de proxy residencial BR no staging (`.proxy-br`, `.flashproxy_sticky`) explicam o eixo D.

### 8.5 Ações adicionais (fase 2)

1. **Bankly, prioridade máxima.** Puxar os logs de aplicação e de API gateway nos timestamps exatos da
   injeção contra o BV e identificar a requisição de entrada (IP de origem, token, conta, endpoint)
   que gerou a chamada pelo `PRDLNXCHECKPOINTEGRESSBKLY`.
   - Revisar a sanitização de campos que viram header no conector mTLS do BV (CR/LF, `Document`).
   - Coordenar com o BV, que pode ter visto o mesmo payload como vindo da Bankly.
2. **Webhooks e callbacks.** Varrer os cadastros de URL de webhook e callback de clientes por
   `sslip.io`, `nip.io`, `nknlabs.io`, IPs literais e domínios de terceiros usados como prefixo.
   Bloquear resolução para IP embutido e validar o host **após** a resolução (anti-SSRF).
3. **Hunting por fingerprint.** Usar o `TLS_FINGERPRINT_V2 = 60072104e7e56fbe` e o JA4 `…_b26ce05bbdd6`
   como IOC primário em WAF e CDN. Esse fingerprint pega o cliente mesmo quando ele troca de IP.
4. **Bloqueio:**
   - `82.22.38.99` e `177.104.180.43`: bloqueio pleno.
   - `147.161.246.254`: /32 nos endpoints sensíveis.
   - `72.61.135.136`: bloqueio temporário e notificação à Hostinger.
   - `216.244.66.195`: só se o UA não for DotBot.
5. **Notificações:**
   - Unimed SJC (`186.208.57.173`).
   - Zscaler `poc-abuse@zscaler.com` (identificação do tenant).
   - EVEO (`177.104.180.43`), HOSTKEY (`82.22.38.99`) e Hostinger (`72.61.135.136`).
   - FitBank: o domínio deles está sendo usado no hostname canário.
6. **Contas, CPF e CNPJ das linhas de fraude da planilha.** Bloqueio cautelar, revisão de chaves Pix,
   e marcar os dispositivos e IPs de proxy residencial como alto risco no antifraude. Os dados pessoais
   não são repetidos neste relatório.

**Fontes da fase 2:**
- [Shodan 54.197.47.247](https://www.shodan.io/host/54.197.47.247) · [Shodan 82.22.38.99](https://www.shodan.io/host/82.22.38.99)
- [Censys 82.22.38.99](https://platform.censys.io/hosts/82.22.38.99)
- [AbuseIPDB 147.161.246.254](https://www.abuseipdb.com/check/147.161.246.254) · [AbuseIPDB 177.104.180.43](https://www.abuseipdb.com/check/177.104.180.43) · [AbuseIPDB 216.244.66.195](https://www.abuseipdb.com/check/216.244.66.195) · [AbuseIPDB 192.141.120.50](https://www.abuseipdb.com/check/192.141.120.50)
- [GreyNoise 147.161.246.254](https://viz.greynoise.io/ip/147.161.246.254) · [GreyNoise 216.244.66.195](https://viz.greynoise.io/ip/216.244.66.195)
- [VirusTotal 147.161.246.254](https://www.virustotal.com/gui/ip-address/147.161.246.254) · [VirusTotal 177.104.180.43](https://www.virustotal.com/gui/ip-address/177.104.180.43) · [VirusTotal 168.90.124.152](https://www.virustotal.com/gui/ip-address/168.90.124.152) · [VirusTotal 72.61.135.136](https://www.virustotal.com/gui/ip-address/72.61.135.136)
- Contexto de supply chain em Helm/Argo CD: [Trend Micro](https://www.trendaisecurity.com/en/resources-insights/trendai-security-blog/abusing-argo-cd-helm-and-artifact-hub-an-analysis-of-supply-chain-attacks-in-cloud-native-applications)
- Evidências brutas: `evidencias/raw-fase2/<ip>/*.json` e `evidencias/resumo-enriquecimento-fase2.txt`.
- Nenhum dos 13 IPs aparece em ThreatFox, URLhaus, nos relatórios públicos da §4.1 ou em busca aberta
  na web.

---

## 9. Lacunas e limitações

- **Os MCPs do projeto não carregaram nesta sessão.** As mesmas APIs foram consultadas diretamente
  com as chaves do `.env`, com a mesma cobertura.
- **Sem chave:** HIBP, IntelligenceX, Hudson Rock (stealer logs), Vulners, PhishTank. Ficou sem
  consulta de vazamento ou stealer associada a este caso.
- **GreyNoise:** só a API community (sem tags ou atores).
- **Busca de código no GitHub** (repositórios de IOC): não foi feita porque o `GITHUB_TOKEN` do `.env`
  está inválido ("Bad credentials").
- **Relatório original da ZenoX (Open Ledger) e lista de 86 IOCs:** não foi possível acessar. O
  TecMundo/Estadão bloqueia leitura automática e o relatório não aparece em zenox.ai. As imagens
  embutidas nos relatórios da ZenoX também não foram lidas.
- **Passive DNS:** limitado a VT e OTX, sem SecurityTrails.
- **Páginas web que não carregaram:**
  - ThreatFox (desafio anti-bot). Os dados vieram pela API.
  - SOCRadar e Industrial Cyber (HTTP 403).
  - Corpo do blog da AWS.
  - As afirmações sobre FBI e SOCRadar vêm de resumos de busca.
- **O índice do diretório aberto está truncado em 8 KB** (até `b12.py`). Há mais arquivos do que os
  listados, e o conteúdo deles não foi visto.
- As geolocalizações de IP residencial são aproximadas. Os ASNs do §5 vêm do RDAP e são confiáveis.

---

## 10. Fontes

**Por IP (consultas):**
- VirusTotal: [78.153.155.134](https://www.virustotal.com/gui/ip-address/78.153.155.134) · [185.168.208.202](https://www.virustotal.com/gui/ip-address/185.168.208.202) · [206.72.194.134](https://www.virustotal.com/gui/ip-address/206.72.194.134) · [103.47.145.110](https://www.virustotal.com/gui/ip-address/103.47.145.110) · [54.224.35.102](https://www.virustotal.com/gui/ip-address/54.224.35.102) · [177.101.41.206](https://www.virustotal.com/gui/ip-address/177.101.41.206)
- AbuseIPDB: [78.153.155.134](https://www.abuseipdb.com/check/78.153.155.134) · [185.168.208.202](https://www.abuseipdb.com/check/185.168.208.202) · [206.72.194.134](https://www.abuseipdb.com/check/206.72.194.134) · [54.224.35.102](https://www.abuseipdb.com/check/54.224.35.102) · [177.101.41.206](https://www.abuseipdb.com/check/177.101.41.206)
- ThreatFox: [#2041154](https://threatfox.abuse.ch/ioc/2041154/) · [#2048393](https://threatfox.abuse.ch/ioc/2048393/) · [#2044977](https://threatfox.abuse.ch/ioc/2044977/)
- offensive.agency: [78.153.155.134](https://www.offensive.agency/host/78.153.155.134) · [185.168.208.202](https://www.offensive.agency/host/185.168.208.202)
- Censys: [78.153.155.134](https://platform.censys.io/hosts/78.153.155.134) · [103.47.145.110](https://platform.censys.io/hosts/103.47.145.110) · [185.168.208.202](https://platform.censys.io/hosts/185.168.208.202)
- Shodan: [78.153.155.134](https://www.shodan.io/host/78.153.155.134) · [206.72.194.134](https://www.shodan.io/host/206.72.194.134) · [103.47.145.110](https://www.shodan.io/host/103.47.145.110)
- urlscan: [78.153.155.134/login](https://urlscan.io/result/01a21503-27d3-7229-87b3-05bbbc3501d0/) · [185.168.208.202:8787/setup](https://urlscan.io/result/01a21266-0781-748c-9450-8ff971dc5d36/) · [185.168.208.202:8787/login](https://urlscan.io/result/01a21671-da5a-71e8-9e74-c66c0851829c/)
- GreyNoise: [206.72.194.134](https://viz.greynoise.io/ip/206.72.194.134) · [54.224.35.102](https://viz.greynoise.io/ip/54.224.35.102)

**Relatórios e notícias:**
- [Threat Landscape: EU Academy offline, campanha assistida por IA (ARTEX)](https://threatlandscape.io/blog/european-commission-eu-academy-ai-assisted-cyber-campaign-artex)
- [Datadog Security Labs: On the hunt for ARTEX](https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/)
- [Google Cloud / Mandiant / GTIG: ARTEX and Friends](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks)
- [AWS Security Blog: cybercrime campaigns with ARTEX AI agents](https://aws.amazon.com/blogs/security/amazon-threat-intelligence-observes-threat-actors-running-cybercrime-campaigns-with-artex-ai-agents/)
- [Industrial Cyber: FBI warns on ARTEX](https://industrialcyber.co/industrial-cyber-attacks/fbi-warns-hackers-weaponizing-artex-ai-framework-to-automate-attacks-on-energy-manufacturing-telecom/)
- [SOCRadar: 916 exposed ARTEX consoles in the U.S.](https://socradar.io/blog/artex-ai-pentest-consoles-us/)
- [Infosecurity Magazine: Chinese, North Korean hackers adopt ARTEX](https://www.infosecurity-magazine.com/news/chinese-north-korea-artex/)
- [StepSecurity: ARTEX e segredos vazados](https://www.stepsecurity.io/blog/artex-ai-pentesting-tool-attackers-leaked-secrets)
- [Exaforce: Inside ARTEX](https://www.exaforce.com/blogs/inside-artex-technical-teardown)
- [Picus: ARTEX in the wild](https://www.picussecurity.com/resource/blog/artex-in-the-wild-how-threat-actors-weaponize-an-ai-pentesting-agent)
- [Elastic Security Labs: agentic offensive frameworks detection](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex)

**AS215540:**
- [Rat5ak: Bulletproof hosting AS401116/AS401120/AS215540](https://github.com/Rat5ak/Anatomy-of-a-Reconnaissance-Campaign-Deconstructing-Bullet-Proof-Host---AS401116-AS401120-AS215540)
- [Intrinsec: UACs 2025 (PDF)](https://www.intrinsec.com/wp-content/uploads/2025/10/TLP-CLEAR-From-espionage-to-PsyOps-Tracking-operations-and-infrastructure-of-UACs-in-2025-EN.pdf)
- [ThirdEye Blacklist: Global Connectivity Solutions](https://thirdeyeintel.com.au/2026/04/04/thirdeye-intelligence-the-blacklist-global-connectivity-solutions-llp/)
- [Scamalytics: Global Connectivity Solutions LLP](https://scamalytics.com/ip/isp/global-connectivity-solutions-llp)
- [bgp.tools: 185.168.208.0/24](https://bgp.tools/prefix/185.168.208.0/24)
- [WaysCloud ASN intelligence AS215540](https://ip.wayscloud.services/asn-intelligence/215540)

**Evidências brutas:** `evidencias/raw/<ip>/*.json` (respostas das APIs), `evidencias/dominios/`
(pivôs de domínio) e `evidencias/resumo-enriquecimento.txt`.
