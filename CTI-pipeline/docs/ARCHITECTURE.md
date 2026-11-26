# Pipeline de CTI — Arquitetura

Contrato de arquitetura do pipeline de CTI. Infra **própria e independente** do ASM.

## Princípio: dois tempos de vida (herdado do ASM)

- **Persistente:** RDS Postgres `db.t4g.micro` (conta AWS nova = free tier novo) + Grafana no homelab.
- **Efêmero:** coletores, normalizador, correlação, IA e ingester. Nascem no gatilho, gravam e somem.

## O que NÃO foi portado do ASM, e por quê

Copiar o ASM trocando as ferramentas seria o erro fácil. A natureza da carga é outra:

| Peça do ASM | Vai para o CTI? | Motivo |
|---|---|---|
| Fan-out Lambda em 17 regiões (~150 IPs) | **Não** | Existe para distribuir o rate-limit **do alvo** por IP de origem. Em CTI o limite é **por chave de API** — espalhar IP não ajuda, e ainda multiplica deploy e custo. |
| NAT Gateway | **Não** | US$ 32/mês. Coletores rodam fora da VPC; só o ingester entra, e alcança o S3 por Gateway Endpoint (grátis). |
| Fargate / imagem grande | **Não** | A carga é HTTP leve + parse. Lambda e o runner do Actions bastam. |
| S3 como buffer + ingester controlado | **Sim** | Mesmo motivo: evita escrita concorrente direto no banco. |
| Dedup por cache antes de pagar a IA | **Sim** | No CTI o hit rate é ainda maior (o mesmo IOC repete todo dia). |
| IA aditiva, nunca portão | **Sim** | Invariante inegociável. Ver abaixo. |
| Dashboard-as-code | **Sim** | `Grafana/gen_intel.py`. |
| `LIMITES.md` | **Sim** | Ver [`LIMITES.md`](LIMITES.md). |

## Fluxo

```
Gatilho (Actions schedule / dispatch)
  │
  ├─ COLETA (runner, config/feeds.yaml é a fonte da verdade)
  │    ioc_reputation  ThreatFox · URLHaus · MalwareBazaar · Feodo · OTX · AbuseIPDB
  │    vuln_intel      CISA KEV · EPSS · NVD (CPE!) · Vulners
  │    brand           dnstwist · crt.sh · Hudson Rock (stealer) · HIBP · IntelX
  │    adversary       MITRE ATT&CK · ransomware.live · RSS de fornecedor
  │    asm_inventory   git clone --depth 1 de bVtron/ASM-recon  → cti.assets
  │
  ├─ DESSCORING (depois da coleta — precisa dos IPs da rodada)
  │    GreyNoise marca fundo-de-internet. NÃO apaga: marca `benigno`.
  │
  ├─ NORMALIZAÇÃO (normalize/harmonize.py — ontologia IntelMQ)
  │    todo feed vira o MESMO evento canônico + dedup_hash semântico
  │
  ├─ S3 (buffer por run_id) → Ingester Lambda in-VPC → RDS cti_db (upsert, nunca delete)
  │
  ├─ CORRELAÇÃO (correlate/asm_join.py — SQL determinístico, com `motivo` legível)
  │    7 regras → cti.correlations → as 6 views de PIR
  │
  ├─ IA (enrich/ai_relevance.py — ADITIVA, tabela separada)
  │    score de relevância + ação sugerida. Falhar aqui não invalida nada.
  │
  └─ ENTREGA  Grafana (cockpit + PIRs) · Discord (novo E relevante) · export STIX/blocklist
```

## As três camadas do modelo de dados

**1. Evento (ontologia IntelMQ).** `cti.events` é append-only com upsert por `dedup_hash`.
O hash cobre só o conteúdo semântico — tipo+valor do observável, classificação e família.
Não cobre tempo nem feed, senão cada coleta criaria um evento novo e `n_sightings` nunca
subiria (dedup de mentira). A taxonomia é **vocabulário fechado** (RSIT): taxonomia livre
vira 300 rótulos sinônimos e nada agrega.

**2. Grafo (STIX-lite, modelo do OpenCTI).** `cti.entities` + `cti.relationships` +
`cti.observable_entity` + ATT&CK. O modelo do OpenCTI sem o runtime do OpenCTI: os tipos
STIX e as relações valem muito; Elastic + Redis + RabbitMQ + GraphQL custariam 8–16 GB de
RAM em repouso e matariam a meta de custo.

**3. Inventário (espelho do ASM).** `cti.assets` / `asset_tech` / `asset_cve_lead` /
`asset_exposure`. **Não é FDW nem replicação** — é import de artefato.

### Por que o ASM entra como fonte, e não como banco

O ASM roda em outra conta AWS, outro RDS. Acoplar os dois (FDW, VPC peering, replicação)
custa operação e cria um ponto de falha novo. Em vez disso, o ASM já publica sozinho um
pacote por alvo em `bVtron/ASM-recon` — e o CTI faz `git clone --depth 1` dele.

- Zero mudança do lado do ASM (ele não sabe que este projeto existe).
- Funciona cross-account e cross-cloud.
- O histórico do git dá o "desde quando" de graça.
- Degrada sozinho: sem o repo, a coleta continua e só a correlação some.

O preço é a defasagem de até ~2 dias ([`LIMITES.md` §3](LIMITES.md)).

### A chave de junção é o CPE

O NVD publica CPE (`cpe:2.3:a:nginx:nginx:1.18.0:...`); o `httpx` do ASM detecta
`"Nginx:1.18.0"`. O `asm_inventory.parse_tech` separa produto e versão justamente para
que os dois se encontrem. Sem isso, "CVE do Confluence" nunca vira "CVE do **meu**
Confluence" — e é essa transformação que justifica o projeto.

## Correlação: determinística primeiro, IA depois

`correlate/asm_join.py` responde **"isto toca um ativo meu?"** — pergunta de fato, que SQL
responde melhor e de forma auditável. Cada linha de `cti.correlations` carrega um `motivo`
em português que o analista confere à mão. Score é soma de sinais explícitos (`SCORES` no
topo do módulo), não modelo.

`enrich/ai_relevance.py` responde **"e daí?"** — pergunta de julgamento, onde o modelo
ajuda de verdade: ele sabe que Confluence exposto com KEV é emergência e que typosquat sem
MX pode esperar.

Inverter a ordem seria o erro: alerta que o analista não pode auditar é ignorado em duas
semanas.

## A INVARIANTE da IA (idêntica à do ASM)

> **A IA só ACRESCENTA — nunca remove, filtra ou esconde.**

Concretamente:

- A anotação mora em `cti.relevance`, **tabela separada**.
- As views de PIR usam **LEFT JOIN** de propósito: linha ausente = "a IA não rodou",
  jamais "não é relevante".
- Nenhum consumidor (Grafana, digest, export) pode usar o score para sumir com item — só
  para **ordenar**.
- Sem `OPENCODE_GO_KEY`, a etapa é pulada e a rodada segue idêntica.
- Orçamento por rodada gasta nos de maior score determinístico; o resto passa **sem
  anotação** e é tentado depois. O item nunca some.

O modelo recebe **só metadado**: CVE, produto, host, motivo. Nunca corpo de página, nunca
credencial de vazamento, nunca conteúdo de paste.

Resiliência herdada do ASM: cadeia de modelos resolvida no gateway (nunca id cravado —
custou #91 e #141 lá), fallback entre famílias distintas, backoff com jitter honrando
`Retry-After`, e aviso alto quando >30% dos vereditos vieram do fallback.

## Cadência e onde cada coisa roda

| Cadência | Fases | Onde | Por quê |
|---|---|---|---|
| 6 h | `ioc_reputation`, `vuln_intel` | Actions | KEV/EPSS mudam algumas vezes ao dia |
| 24 h | `brand`, `adversary`, `asm_inventory` | Actions | typosquat e vítima de ransomware não mudam de hora em hora |
| 7 d | sync do ATT&CK, digest | Actions | bundle de 35 MB; digest é semanal por desenho |
| minutos | (previsto) webhook MISP, CT | EventBridge + Lambda | o cron do Actions é melhor-esforço e atrasa 5–20 min |

## Segurança e sensibilidade

- O banco mapeia ameaça **e** superfície da empresa. RDS privado; Grafana alcança por
  SG travado.
- `ASM_RECON_TOKEN` é PAT fine-grained com **Contents: Read** só no `ASM-recon`.
- Dado de vazamento (stealer/HIBP) é sensível: fica no banco, **nunca** vai para o modelo
  e **nunca** entra no export sem filtro de TLP.
- O campo `tlp` governa o export, não a coleta.

## Custo

Um RDS `t4g.micro` (free tier 12 meses da conta nova) + S3 de buffer com expiração +
Lambda e Actions no free tier + IA com dedup. **~US$ 0–3/mês no ano 1**, ~US$ 12–15/mês
depois (o RDS). O `aws_budgets_budget` do Terraform é o guarda-corpo.
