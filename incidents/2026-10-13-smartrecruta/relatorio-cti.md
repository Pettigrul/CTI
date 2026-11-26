# Relatório de Threat Intelligence — Plataforma de fraude "SmartRecruta"

**Caso:** golpe do "falso emprego" + enumeração de CPF no fluxo de pré-aprovação de financiamento do Banco BV
**Alvo (infra adversária):** `94.141.97.64` (porta relatada do tool: `8890`)
**Data:** 2026-10-13 · **TLP:AMBER** · **Analista:** CTI (coleta 100% passiva — nenhuma conexão ao alvo)
**Severidade:** ALTA · **Confiança:** Alta (múltiplas fontes passivas concordantes)

> **Método.** Nenhum pacote foi enviado ao alvo. Todo o conteúdo vem de telemetria que
> terceiros já coletaram: VirusTotal, Shodan, Censys, urlscan.io, AbuseIPDB, OTX. Decisão
> deliberada para não alertar o operador nem contaminar o caso.

---

## 1. Resumo executivo

`94.141.97.64` **não hospeda uma única ferramenta** — hospeda uma **plataforma de fraude
multi-painel em português**, com várias marcas de golpe rodando no mesmo servidor. O eixo do
caso é o painel **"SmartRecruta"** (tema de recrutamento — "Coleta & enriquecimento de
candidatos"), que é a fachada do golpe do falso emprego. A mesma caixa serve um painel
"Starlink Brasil Admin" (outra marca de golpe), endpoints de C2 para um **spyware Android**
(MeuSpy) entregue às vítimas como "entrevista-agendada", e — na porta `8890` relatada pelo BV —
a ferramenta de **teste de CPF em massa contra o fluxo de pré-aprovação** do banco.

A cadeia completa: **falso emprego → coleta de dados da vítima + teste de elegibilidade de
crédito no BV → entrega de spyware → interceptação de SMS/OTP → fraude na conta**.

Infra hospedada na **ITGLOBAL.COM NL B.V. (AS208951)**, provedor de VPS. Abuse score 0 em
todas as fontes — **ainda não reportada** por ninguém. BV é provavelmente o primeiro a detectar.

---

## 2. Infraestrutura — e uma contradição de fonte resolvida

| Fonte | ASN / Org | Geo |
|---|---|---|
| VirusTotal | **AS208951 Itglobal.com NL B.v.** | TR |
| Censys | **AS208951 ITGLOBAL.COM NL B.V.** | BR (São Paulo) |
| AbuseIPDB | **ITGLOBAL.COM NL B.V.** (`itglobal.com`) | BR |
| Shodan | **AS208951 ITGLOBAL.COM NL B.V.** | TR (Istanbul) |
| OTX (1ª coleta) | AS42940 "ooo mediaseti" | RU (Samara) |

**Resolução:** 4 de 5 fontes concordam em **AS208951 / ITGLOBAL.COM NL B.V.** — este é o fato.
O OTX é o outlier (dado provavelmente desatualizado de alocação anterior do IP). A **geo varia**
(TR/BR/NL) entre provedores porque é um VPS de hosting; a geolocalização de IP de datacenter
é ruído — o sinal estável é a **organização**, não o país.

- **Contato de abuse (para takedown):** `abuse@itglobal.com` (RIPE handle ARN34-RIPE).
- **Rede:** 94.141.97.0/24 · criada 2023 · **AbuseIPDB: 0 reports** (não reportada ainda).
- **SSL:** `94.141.97.64.sslip.io`, Let's Encrypt (emitido 2026-08-29) — uso de `sslip.io`
  (DNS curinga que mapeia o IP) para obter certificado **sem possuir domínio**.
- **SSH:** OpenSSH 10.0p2 / Ubuntu · HASSH `671c5858369db8e0a60108d866bbf8ec`.
- **JARM:** `27d40d40d00040d00042d43d000000d2e61cae37a985f75ecafb81b33ca523`.

---

## 3. Anatomia da plataforma (portas e painéis)

Fonte: Censys + Shodan (scans em cache de 2026-09-29 a 2026-10-13). **Não é um app — é um cluster.**

| Porta | Serviço | Conteúdo observado | Papel inferido |
|---|---|---|---|
| 22 | OpenSSH 10.0p2 | — | administração |
| 80/443 | nginx 1.28.0 | "Welcome to nginx" (default) | fachada / reverse proxy |
| **5000** | **gunicorn (Python/Flask)** | título **"Entrar · SmartRecruta"**, pt-BR, logo 🎯, *"Coleta & enriquecimento de candidatos"*, *"Acesso restrito · uso interno"*, cookie de sessão Flask | **painel de operador do golpe do falso emprego** |
| **5001** | React | **"PAINEL PROVISÓRIO"**, injeta `agendamento-inject.js` e `transferir-operador-inject.js` | painel de operação (agendamento de "entrevistas", transferência de operador) |
| **5002** | express (Node) | endpoints `/entrevista/ingest` e `/entrevista/resolve?deviceId=` | **C2 / ingest do spyware** (ver §4) |
| 5003 / 8088 | express (Node) | — | serviços auxiliares |
| **5601** | React | **"Starlink Brasil Admin"** (mesmo bundle JS do 5001, re-marcado) | **segunda marca de golpe** no mesmo host |
| 5015 / 5578 / 8878 / 8888 / 8889 | HTTP | não caracterizado | painéis adicionais |
| **8890** | HTTP | *(porta relatada pelo BV)* | **ferramenta de teste de CPF em massa no fluxo do BV** |

Observações-chave:
- **`SmartRecruta` + `Starlink Brasil Admin` no mesmo servidor, mesmo build React** → operação
  que roda **múltiplas marcas de golpe** da mesma infra (fraud-as-a-service ou grupo único
  multi-campanha).
- O painel SmartRecruta é um **app Flask com login de operador** — ou seja, **humanos operam**
  isto, não é só um script. "Coleta & enriquecimento de candidatos" é o eufemismo para colher
  dados de vítima e **enriquecê-los testando elegibilidade de crédito no BV**.

---

## 4. O spyware Android (elo que fecha a cadeia)

Arquivo que comunica com o IP (VirusTotal):

- **`entrevista-agendada.dat`** — APK Android, **24,37 MB**, ofuscado (tags: `checks-gps`,
  `telephony`, `obfuscated`, `reflection`, `apk`).
- SHA-256 `a3963778b3c3b6c6bdb5dc52d043c22b4f7ce59cffb410d847f4ea394fa3ef6d`
- MD5 `d98b00bed0ea9b522888ae08dd909993`
- **Detecção:** 14/63. **Kaspersky: `Monitor.AndroidOS.Meuspy.g`** (MeuSpy — stalkerware/spyware
  brasileiro). Primeira submissão 2026-09-15.
- **C2 (no próprio 94.141.97.64):**
  - `http://94.141.97.64:5002/entrevista/ingest` — exfiltração
  - `http://94.141.97.64:5002/entrevista/resolve?deviceId=f67345ad38a0ba52` — registro de device
- **Distribuição:** `downloads.atual-aplicativos.com.br` → **191.101.131.179** (Tyna Host,
  datacenter BR, AS270353); cert Let's Encrypt para esse host.
- **Assets:** `imagensfivers.com` (atrás de Cloudflare; criado 2024-12-04; WHOIS com privacidade;
  **8 APKs distintos** referenciam este host → cluster de malware da mesma operação).

Capacidades do spyware (por tags/família): **GPS, telefonia/SMS, reflexão**. O vetor
`telephony` é o que importa para o BV: **interceptação de SMS permite capturar OTP** e consumar
a tomada de conta mesmo com 2FA por SMS.

---

## 5. Cadeia de ataque (kill chain)

```mermaid
flowchart TD
    A["Isca: vaga de emprego falsa<br/>(SmartRecruta / Starlink Brasil)"] --> B["Vítima entrega dados<br/>(CPF, nome, telefone)"]
    B --> C["Operador no painel :5000<br/>testa CPF no fluxo de<br/>pré-aprovação do BV :8890"]
    C --> D["Oráculo: quem é pré-aprovado<br/>e por quanto → lista de alvos"]
    B --> E["'Baixe o app da entrevista'<br/>downloads.atual-aplicativos.com.br"]
    E --> F["entrevista-agendada.dat<br/>(spyware MeuSpy)"]
    F --> G["C2 :5002/entrevista/ingest<br/>GPS + SMS + telefonia"]
    G --> H["Intercepta OTP/SMS do BV"]
    D --> I["Fraude direcionada /<br/>tomada de conta"]
    H --> I
    style C fill:#5c1a1a,color:#fff
    style H fill:#5c1a1a,color:#fff
    style I fill:#5c1a1a,color:#fff
```

**OWASP Automated Threats:** OAT-004 (Fingerprinting) + enumeração de identificador válido +
OAT-021 (Denial of Inventory — extração das condições de crédito pré-aprovadas).

---

## 6. IOCs

| IOC | Tipo | Papel | Confiança |
|---|---|---|---|
| `94.141.97.64` | IPv4 | servidor da plataforma de fraude | Alta |
| `94.141.97.64:8890` | serviço | ferramenta de teste de CPF (relatado BV) | Alta |
| `94.141.97.64:5000` | serviço | painel SmartRecruta (operador) | Alta |
| `94.141.97.64:5002` | serviço | C2 do spyware | Alta |
| `94.141.97.64:5601` | serviço | painel "Starlink Brasil Admin" | Alta |
| `94-141-97-64.sslip.io` | hostname | TLS do servidor | Alta |
| `191.101.131.179` | IPv4 | distribuição do APK (Tyna Host BR, AS270353) | Alta |
| `downloads.atual-aplicativos.com.br` | domínio | distribuição do APK | Alta |
| `atual-aplicativos.com.br` | domínio | domínio-pai de distribuição | Média |
| `imagensfivers.com` | domínio | assets do golpe (8 APKs relacionados) | Alta |
| `a3963778b3c3b6c6bdb5dc52d043c22b4f7ce59cffb410d847f4ea394fa3ef6d` | SHA-256 | spyware `entrevista-agendada.dat` (MeuSpy) | Alta |
| `d98b00bed0ea9b522888ae08dd909993` | MD5 | idem | Alta |
| `http://94.141.97.64:5002/entrevista/ingest` | URL | C2 exfiltração | Alta |
| `http://94.141.97.64:5002/entrevista/resolve?deviceId=` | URL | C2 registro de device | Alta |
| `AS208951` (ITGLOBAL.COM NL B.V.) | ASN | hosting da plataforma | Alta |
| JARM `27d40d40d00040d00042d43d000000d2e61cae37a985f75ecafb81b33ca523` | fingerprint | pivô de infra irmã | Média |
| HASSH `671c5858369db8e0a60108d866bbf8ec` | fingerprint SSH | pivô de infra irmã | Média |
| APKs relacionados (imagensfivers): `09135cd5…`, `33b8b891…`, `ffebd473…`, `e61b67c6…`, `76330699…`, `970f51da…`, `aadf1233…`, `f690259e…` | SHA-256 | cluster de malware da operação | Média |

---

## 7. Lacunas e incertezas

- **Como a ferramenta `:8890` chama os motores do BV** não é observável passivamente — exigiria
  acesso ao código do servidor deles ou interação com o alvo (fora de escopo; é papel do time de
  resposta com autorização formal). O que se sabe: é um app Flask operado por humanos logados.
- **Geo do IP** é inconclusiva (TR/BR/NL entre fontes) — irrelevante: a org (ITGLOBAL) é o fato.
- **Contradição OTX vs resto** sobre o ASN: tratada como dado velho do OTX (ver §2).
- **Não submetemos nada** ao urlscan nem ao alvo; a captura urlscan usada é de terceiro
  (2026-10-13).

---

## 8. Ações recomendadas (CTI)

1. **Reportar abuse** a `abuse@itglobal.com` (servidor) e ao provedor de 191.101.131.179 (Tyna
   Host, BR) e ao registrar de `atual-aplicativos.com.br` — pedido de takedown com evidência.
2. **Acionar CSIRT/DFIR do BV** para a parte ativa (análise do tool em :8890 e do APK) sob
   autorização formal — não feito aqui por decisão de escopo.
3. **Registrar no MISP** os IOCs acima (evento `brand-abuse`/`phishing`/`malware`, TLP:AMBER) e
   confirmar a gravação.
4. **Alertar antifraude** com o perfil do golpe (SmartRecruta / falso emprego / MeuSpy) e com a
   lista de CPFs que o fluxo de pré-aprovação viu vindo da infra do atacante (correlação interna).
5. **Pivôs ainda a explorar** (passivos): mesmo JARM/HASSH no Censys/Shodan para achar servidores
   irmãos; os 8 APKs de `imagensfivers.com`; certificados históricos de `imagensfivers.com` (9).
