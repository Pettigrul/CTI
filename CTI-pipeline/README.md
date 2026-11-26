<div align="center">

# Pipeline de CTI

**Cyber Threat Intelligence serverless.** Coleta contínua, normalização canônica,
correlação com o inventário da empresa e dashboard — na mesma filosofia do
[`ASM-pipeline`](../ASM/ASM-pipeline): nasce, coleta, grava e some.

</div>

> **Infra PRÓPRIA e independente.** Conta AWS, RDS, S3, OIDC e Terraform **separados** do ASM.
> O ASM não sabe que este projeto existe — ele entra aqui como **mais uma fonte de coleta**
> (snapshot de inventário), nunca como dependência de banco.

## A ideia em uma frase

Feeds de ameaça chegam o dia inteiro → a pipeline **normaliza, deduplica e correlaciona com
os SEUS ativos** → só o que é **relevante pra sua empresa** vira painel, alerta e digest.
**Custo ~US$ 0–3/mês** (free tier da conta nova).

## O problema que isto resolve

Feed de CTI genérico entrega centenas de milhares de IOCs por dia, e **quase nenhum te
diz respeito**. A inteligência não está em coletar — está em responder:

> *"Essa campanha / esse CVE / esse ator toca alguma tecnologia, IP, domínio ou marca
> que é MINHA?"*

Nenhuma plataforma pronta responde isso, porque nenhuma conhece o seu inventário.
Esta pipeline conhece — porque **importa o inventário do ASM como fonte**.

## O fluxo

```mermaid
flowchart TB
    subgraph GAT["🎯 Gatilhos"]
        F["🕒 rápido · 15 min<br/>(EventBridge → Lambda)"]
        N["🕒 normal · 6 h<br/>(GitHub Actions)"]
        S["🕒 lento · 24 h<br/>(Actions)"]
        M["✋ dispatch<br/>investigar IOC/ator"]
    end

    ORQ["⚙️ run_intel.py<br/>lê config/feeds.yaml (FONTE DA VERDADE)"]

    subgraph COL["📥 COLETA · 1 função por fonte"]
        IOC["IOC/reputação<br/>ThreatFox · URLhaus · OTX<br/>AbuseIPDB · GreyNoise"]
        VUL["Vuln intel<br/>CISA KEV · EPSS · NVD · Vulners"]
        BRD["Marca/vazamento<br/>dnstwist · CT · IntelX · stealer"]
        ADV["Adversário<br/>ATT&CK · ransomware.live · relatórios"]
        ASM["📦 Inventário ASM<br/>snapshot via S3/artefato (cross-account)"]
    end

    NORM["🔧 harmonize.py · ontologia IntelMQ<br/>campo canônico + taxonomia + dedup_hash"]

    subgraph IA["🧠 Camada de IA — ADITIVA"]
        EXT["Extração IOC+TTP<br/>de relatório não-estruturado"]
        REL["Score de RELEVÂNCIA<br/>vs. profile.yaml + cti.assets"]
        DIG["Digest executivo"]
    end

    S3[("🗄️ S3 próprio · buffer por run_id")]
    ING["📥 Ingester Lambda in-VPC"]
    RDS[("🐘 RDS PRÓPRIO · cti_db<br/>t4g.micro, free tier")]
    COR["🔗 correlate/asm_join.py<br/>ameaça × cti.assets"]

    subgraph OUT["📤 Entrega"]
        GRF["📊 Grafana · cockpit + PIRs"]
        ALR["💬 Discord · novo E relevante"]
        EXP["📦 Export · STIX/MISP · blocklist"]
    end

    F --> ORQ
    N --> ORQ
    S --> ORQ
    M --> ORQ
    ORQ --> IOC & VUL & BRD & ADV & ASM
    IOC & VUL & BRD & ADV --> NORM
    ASM --> S3
    NORM --> S3 --> ING --> RDS
    RDS --> EXT --> RDS
    RDS --> COR --> REL --> RDS
    RDS --> GRF
    RDS --> DIG --> ALR
    RDS --> EXP

    classDef trig fill:#0C4A6E,color:#fff
    classDef col fill:#059669,color:#fff
    classDef ai fill:#DB2777,color:#fff,stroke:#F9A8D4,stroke-width:3px
    classDef db fill:#336791,color:#fff
    classDef out fill:#F97316,color:#fff
    classDef cor fill:#7C3AED,color:#fff,stroke:#C4B5FD,stroke-width:3px
    class F,N,S,M trig
    class IOC,VUL,BRD,ADV,ASM col
    class EXT,REL,DIG ai
    class RDS,S3,ING db
    class GRF,ALR,EXP out
    class COR cor
```

**Legenda:** 🟦 gatilho · 🟩 coleta · 🟪 IA (aditiva) · 🟣 **correlação — o valor** ·
🔵 buffer/banco · 🟠 entrega.

## Dois tempos de vida (herdado do ASM)

- **Persistente:** RDS Postgres `db.t4g.micro` (conta nova = free tier novo) + Grafana (homelab).
- **Efêmero:** coletores, normalizador, IA, ingester — nascem no gatilho, gravam e somem.

## O que veio de onde

| Projeto | O que foi adotado |
|---|---|
| **IntelMQ** | A **ontologia de harmonização** — nomes canônicos de campo e `classification.{taxonomy,type,identifier}`. Ver [`src/normalize/harmonize.py`](src/normalize/harmonize.py) |
| **IntelOwl** | O modelo de **plugin**: analyzer / connector / pivot / playbook → vira fase no `feeds.yaml` |
| **OpenCTI** | O **modelo STIX 2.1** (indicator, threat-actor, malware, campaign, attack-pattern, relationship, sighting) em forma **relacional enxuta** |
| **Yeti** | *Analytics* (enriquecimento disparado por tipo de observável) e Yara/Sigma como objeto ligado ao ator |
| **Tenzir** | Pipeline declarativo; Parquet no S3 como camada fria se o volume crescer |

**Os runtimes foram descartados de propósito** (Elastic, RabbitMQ, ArangoDB, Redis, Django,
Celery): 4–8 containers e 8–16 GB de RAM em repouso matariam a meta de custo. O que tem valor
neles é o **modelo de dados**, não o servidor.

## Estrutura

```
config/
  feeds.yaml        FONTE DA VERDADE — 1 bloco por fonte (enabled/cadência/parser/taxonomia)
  profile.yaml      PERFIL DA EMPRESA — setor, marcas, domínios, ASNs, stack. Alimenta a relevância.
  pirs.yaml         Priority Intelligence Requirements — viram painel e regra de alerta
src/
  orchestrator/     run_intel.py (todas as fases) + manifest.py (lê feeds.yaml)
  collect/          sources.py — UMA função por API (padrão do ASM) + asm_inventory.py
  normalize/        harmonize.py — ontologia IntelMQ, dedup_hash, taxonomia
  enrich/           ai_relevance.py (+ ai_models.py, vendorizado do ASM)
                    ai_extract · ai_digest — planejados (F3/F2)
  correlate/        asm_join.py — ⭐ ameaça × cti.assets (7 regras, 6 PIRs)
  ingester/         schema.sql + ingester.py + db.py (S3 → RDS, idempotente)
  graph/ export/    planejados — ver docs/ROADMAP.md (F2/F3)
Grafana/            gen_intel.py (dashboard-as-code, padrão do ASM)
infra/              Terraform PRÓPRIO — conta AWS nova (OIDC, RDS, S3, budget, ingester)
.github/workflows/  intel-fast · intel-normal · intel-slow · digest · deploy · ci
```

## Estado

**F0 — esqueleto completo e verificado ao vivo (2026-09-19).** Coleta, harmonização,
inventário, correlação, IA, ingester, dashboard, Terraform e CI no lugar.

Rodada real, **sem nenhuma chave configurada**: **14.139 eventos** coletados e
harmonizados (CISA KEV 1.716 · EPSS 10.000 · NVD 2.423 · URLHaus 1.425 · Feodo 5).
11 testes passando.

> **0 correlações**, porque `config/profile.yaml` ainda está vazio — e é ele que
> transforma feed em inteligência. Esse é o próximo passo, e é o trabalho principal do
> projeto, não configuração inicial. Ver [`docs/LIMITES.md`](docs/LIMITES.md) §1.

**Retomando o trabalho?** [`docs/ESTADO.md`](docs/ESTADO.md) diz onde paramos,
o que já foi verificado ao vivo e o próximo passo.

Fases e o que está fora de escopo: [`docs/ROADMAP.md`](docs/ROADMAP.md) ·
contrato de arquitetura: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) ·
comandos: [`docs/OPERATIONS.md`](docs/OPERATIONS.md) ·
**o que não acreditar**: [`docs/LIMITES.md`](docs/LIMITES.md).
