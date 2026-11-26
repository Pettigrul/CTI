# Estado do projeto — retomar daqui

> Documento de passagem. Atualizado em **2026-09-19**.
> Quem chegar depois (pessoa ou IA): leia isto primeiro, depois
> [`ARCHITECTURE.md`](ARCHITECTURE.md) e [`LIMITES.md`](LIMITES.md).

## Decisão atual

**Testar tudo num Postgres LOCAL antes de criar qualquer coisa na AWS.**

O `tofu plan` está pronto e validado (18 recursos, 0 destruições), mas **o `apply`
NÃO foi executado — a conta AWS está vazia**. A ordem combinada é: subir um Postgres
local, rodar o ciclo completo (coleta → banco → correlação → dashboard), ver
funcionando, e só então decidir entre RDS na AWS ou Postgres no homelab.

## O que existe

| Item | Estado |
|---|---|
| Repo | `Pettigrul/CTI-pipeline` (privado), branch `main`, 34 arquivos, 6 commits |
| Último commit | `c6ea42d` |
| Conta AWS nova | `139438595393`, usuário IAM `terraform` (AdministratorAccess), `us-east-1` — **VAZIA** |
| Perfil AWS local | `default` em `~/.aws/` aponta para a conta NOVA |
| OpenTofu | 1.12.6, instalado via mise. `init` + `validate` + `fmt` OK |
| Plano salvo | `/tmp/cti.tfplan` (efêmero — refaça o plan ao retomar) |
| Pacote da Lambda | `build/ingester_lambda.zip`, 440 KB (fora do git, refaça com o script) |
| Workflows | `CI` e `Intel Collect` ativos no Actions |
| Secrets do repo | **nenhum configurado ainda** |

### ⚠️ Credencial da conta antiga foi perdida

O perfil `default` foi **sobrescrito**. A chave da conta antiga (`067573916213`,
usuário `Claude` — a do ehtron/ShadowClone, com os `lithops-worker-*` e o bucket
`shadowclone-recon-*`) não está mais em `~/.aws/`. Para mexer naquela conta será
preciso **gerar uma chave nova** no console dela.

Vale reorganizar em perfis nomeados (`cti` e `ehtron`) em vez de usar `default`,
para não repetir o acidente.

## O que já foi verificado AO VIVO (não é suposição)

Rodada real em 2026-09-19, **sem nenhuma chave de API configurada**:

| Fonte | Resultado |
|---|---|
| CISA KEV | 1.716 CVEs |
| EPSS | 10.000 (truncado pelo `cap`) |
| NVD | 2.423 CVEs |
| URLHaus | 1.425 URLs |
| Feodo | 5 IPs de C2 |
| **Total harmonizado** | **14.139 eventos** |
| Hudson Rock (stealer) | 4 de 6 domínios testados têm credencial vazada |
| GreyNoise community | funciona; `71.6.135.131` → `noise, benign, Shodan.io` |

Testes: 11 passando. `check_config.py` limpo. `compileall` limpo.

## Perfil da empresa — preenchido

`config/profile.yaml`:

- **Org:** Banco BV · `Financial Services` · BR · enterprise
- **62 domínios** (do `scope/targets.txt` do ASM)
- **10 marcas** para busca no crt.sh (só distintivas, 4+ caracteres)
- **8 domínios** para o dnstwist (subconjunto, por custo)
- **AS28196** · `177.128.118.0/23` — levantado via LACNIC + RIPEstat, confirmado por
  dois métodos independentes
- **Watchlist:** Grandoreiro, Casbaneiro, Mekotio, Javali, Guildma, Coyote

### Estado das 7 regras de correlação

| Regra | PIR | Estado |
|---|---|---|
| R3 IOC apontando pra nós | PIR-5 | ✅ destravada |
| R4 typosquat | PIR-2 | ✅ |
| R5 vazamento / stealer | PIR-3 | ✅ |
| R6 ransomware no setor | PIR-4 | ✅ |
| R7 ator do setor | PIR-6 | ✅ |
| R1/R2 CVE × tecnologia exposta | PIR-1 | ⏳ dependem do `ASM_RECON_TOKEN` |

## Pendências

1. **Testar com Postgres local** ← próximo passo combinado
2. `ASM_RECON_TOKEN` — PAT fine-grained, resource owner `bVtron`, apenas
   `bVtron/ASM-recon`, **Contents: Read-only**. Destrava R1/R2. Pode ficar *pending*
   até um owner da org aprovar.
3. `third_parties` no `profile.yaml` — processadora de cartão, bureau, folha. Só você sabe.
4. Chaves gratuitas que valem a pena: `ABUSECH_AUTH_KEY` (ThreatFox e MalwareBazaar dão
   401 sem ela), `NVD_API_KEY` (cota 5→50 req/30s), `OTX_API_KEY`, `GREYNOISE_API_KEY`
   (o tier grátis subnotifica — ver [`LIMITES.md` §4](LIMITES.md)).
5. Decidir RDS na AWS × Postgres no homelab (ver custo abaixo).
6. Se for AWS: `tofu apply` e depois cadastrar os secrets do banco no repo.

## Custo — a premissa mudou

**Contas criadas após 15/07/2025 não têm mais o free tier de 12 meses.** Recebem
US$ 100 em créditos (+ até US$ 100 por ativar serviços), e o plano gratuito expira em
**6 meses** ou quando os créditos acabam.

A conta `139438595393` é nova, então:

| | Antes se supunha | Realidade |
|---|---|---|
| RDS `t4g.micro` + 20 GB | US$ 0 por 12 meses | ~US$ 14/mês |
| Total | ~US$ 0–3/mês no ano 1 | **US$ 0 por ~6 meses (crédito), depois ~US$ 15/mês** |

O RDS é o **único** recurso com custo relevante; Lambda, S3 e Actions ficam em centavos
neste volume.

**Alternativa em aberto:** Postgres no homelab. Já existem runners self-hosted
(CT512/518/519, label `revelio`) e o Grafana lá. A coleta de CTI é HTTP leve e não
precisa de IP de nuvem — o ASM precisava da AWS pelo fan-out, o CTI não. Custo: US$ 0,
e a separação em relação ao ASM fica ainda maior (AWS para o ASM, homelab para o CTI).
Muda só o `DB_HOST`.

---

# Como retomar

## Opção escolhida: Postgres local

```bash
cd ~/projetos/CTI/CTI-pipeline

# 1. Banco local descartável
docker run -d --name cti-pg -e POSTGRES_PASSWORD=cti -e POSTGRES_USER=cti \
  -e POSTGRES_DB=cti_db -p 5432:5432 postgres:16

export DB_HOST=localhost DB_PORT=5432 DB_NAME=cti_db DB_USER=cti \
       DB_PASSWORD=cti DB_SSLMODE=disable

pip install pyyaml psycopg2-binary       # dnstwist é opcional

# 2. Ciclo completo (sem AWS, sem chave nenhuma)
python3 src/orchestrator/run_intel.py --cadence 6h --out ./out --ingest --correlate

# 3. Conferir
psql "postgresql://cti:cti@localhost/cti_db" -c "SELECT * FROM cti.v_saude_fontes;"
psql "postgresql://cti:cti@localhost/cti_db" -c "SELECT tipo, count(*) FROM cti.correlations GROUP BY 1;"

# 4. Dashboard
python3 Grafana/gen_intel.py > Grafana/dashboards/Cockpit-Intel.json
# importar no Grafana, datasource Postgres apontando para o banco local
```

**O que esperar:** milhares de eventos, e correlações de R6/R7 (ransomware e ator do
setor). R3/R4/R5 dependem das fontes de marca; R1/R2 só aparecem com o inventário do ASM.

## Se depois escolher a AWS

```bash
bash src/ingester/build_lambda.sh          # OBRIGATÓRIO antes do apply
cd infra && tofu init
tofu plan -out=/tmp/cti.tfplan \
  -var 'github_repo=Pettigrul/CTI-pipeline' \
  -var 'budget_alert_email=pedrinhofelicio@hotmail.com'
tofu apply /tmp/cti.tfplan                 # RDS leva ~10 min
tofu output -raw ci_role_arn               # -> secret AWS_DEPLOY_ROLE_ARN
tofu output -raw db_password               # -> secret DB_PASSWORD
```

## Se escolher o homelab

Nenhum `apply`. Sobe Postgres no CT que preferir, aponta `DB_HOST` para ele e roda o
`Intel Collect` num runner self-hosted (trocar `runs-on: ubuntu-latest` por
`[self-hosted, revelio]` no workflow). O `S3_BUCKET` fica vazio e o buffer não sai do disco.

---

# Armadilhas já encontradas (todas corrigidas — não reintroduzir)

Estão detalhadas em [`LIMITES.md`](LIMITES.md). Resumo do que custou depuração:

1. **Hudson Rock** — `total or totalStealers` é zero-falsy: quando o domínio tem 0
   vazamentos, o `or` pegava o total GLOBAL da base (36.497.778, igual para todos).
   O painel anunciaria "36 milhões de credenciais vazadas". Usar só `total`.
2. **Hudson Rock** — `employees` (funcionário: credencial corporativa, cookie de sessão,
   contorna MFA) e `users` (cliente: fraude no canal) não podem virar um número só;
   somados, o volume de clientes enterra o punhado de funcionários.
3. **GreyNoise** — responde **404 com JSON válido** significando "IP não observado
   varrendo". É veredito, não erro. Daí o `codigos_ok=(404,)`.
4. **ransomware.live** — exige `Accept: application/json` (sem o header, 404) e sinaliza
   rate limit com **404, não 429**; duas chamadas seguidas já derrubam.
5. **crt.sh** — 502 frequente, e lista vazia por 502 é indistinguível de "nada novo".
   Marca com menos de 4 caracteres é recusada: `bv` devolveu 8.439 certs de terceiros.
6. **abuse.ch** — ThreatFox e MalwareBazaar dão 401 sem `ABUSECH_AUTH_KEY`.
7. **Pacote da Lambda** — apagar os `*.dist-info` quebra o pg8000: o `scramp` chama
   `importlib.metadata.version()` no import. Falharia dentro da Lambda, com o RDS já criado.
8. **`ip_ranges`** — nunca colocar faixa de nuvem. `54.82.0.0/16` é da Amazon, não do
   banco; a R3 dispararia em todo IOC de nuvem. CIDR para o que se possui, inventário
   para o que se aluga.
9. **Setor** — tem que ser o rótulo LITERAL da ransomware.live. Errado = PIR-4 vazio em
   silêncio. Os 13 válidos estão comentados no `profile.yaml`.
