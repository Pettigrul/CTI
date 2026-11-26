# Operar — comandos

## Rodar local, sem banco (o jeito de testar)

```bash
pip install pyyaml            # única dependência obrigatória
python3 src/orchestrator/run_intel.py --phase vuln_intel --out ./out --skip-inventory
```

Escreve `out/<fase>.jsonl` (evento canônico) + `out/resumo.json`. Não toca em rede da AWS,
não toca em banco.

## Ver quais fontes estão realmente vivas

```bash
python3 src/collect/selftest_sources.py                 # todas
python3 src/collect/selftest_sources.py --missao brand
python3 src/collect/selftest_sources.py --fonte cisa_kev
```

Sai com código 1 se uma fonte **que não depende de chave** voltar vazia — esse é o sinal
de que uma API mudou. Rode isto antes de acreditar que "anda calmo".

## Importar o inventário do ASM sozinho

```bash
ASM_RECON_TOKEN=ghp_xxx python3 src/collect/asm_inventory.py --out inventario.json
# ou, sobre um clone que você já tenha:
python3 src/collect/asm_inventory.py --mode file --local-dir ~/ASM-recon/targets
```

## Ingester

```bash
DRY_RUN=1 INPUT_DIR=./out python3 src/ingester/ingester.py     # conta, não grava
DB_HOST=... DB_PASSWORD=... INPUT_DIR=./out RUN_ID=teste python3 src/ingester/ingester.py
```

O schema é aplicado a cada execução (idempotente). Rodar duas vezes o mesmo run produz o
mesmo banco.

## Ponta a ponta

```bash
python3 src/orchestrator/run_intel.py --cadence 6h --out ./out --ingest --correlate --ai
```

## Correlação / IA isoladas

```bash
python3 -c "import sys;sys.path[:0]=['src/orchestrator','src/correlate','src/ingester'];\
from manifest import M; import db, asm_join; c=db.conectar(); \
print(asm_join.correlacionar(c.cursor(), M.profile)); c.commit()"

python3 src/enrich/ai_relevance.py
```

## Dashboard

```bash
python3 Grafana/gen_intel.py > Grafana/dashboards/Cockpit-Intel.json
```

Importe o JSON no Grafana. **Edite o script, não o painel** — alteração feita na interface
se perde na próxima geração.

## Infra (conta AWS nova)

```bash
cd infra
terraform init
terraform plan  -var github_repo=SEU/CTI-pipeline -var budget_alert_email=voce@dominio
terraform apply -var github_repo=SEU/CTI-pipeline -var budget_alert_email=voce@dominio
terraform output -raw ci_role_arn      # -> secret AWS_DEPLOY_ROLE_ARN
terraform output -raw db_password      # -> secret DB_PASSWORD
```

## Secrets do repositório

| Secret | Obrigatório | Para quê |
|---|---|---|
| `AWS_DEPLOY_ROLE_ARN` | para gravar | OIDC → AWS |
| `DB_HOST` `DB_NAME` `DB_USER` `DB_PASSWORD` | para gravar | RDS |
| `S3_BUCKET` | opcional | buffer das rodadas |
| `ASM_RECON_TOKEN` | para correlacionar | PAT fine-grained, Contents: Read no `ASM-recon` |
| `ABUSECH_AUTH_KEY` | recomendado | ThreatFox e MalwareBazaar (401 sem ela) |
| `GREYNOISE_API_KEY` | recomendado | desscoring completo ([`LIMITES.md` §4](LIMITES.md)) |
| `NVD_API_KEY` | recomendado | cota 5→50 req/30s |
| `OTX_API_KEY` | opcional | pulses assinados |
| `ABUSEIPDB_API_KEY` `VULNERS_API_KEY` `HIBP_API_KEY` `INTELX_API_KEY` | opcional | fontes extras |
| `OPENCODE_GO_KEY` | opcional | camada de IA (sem ela, pulada) |

**Nenhuma chave é obrigatória para a pipeline funcionar.** Fonte sem chave se desliga
sozinha e a rodada segue.

## Diagnóstico

```sql
-- feed morto é o modo de falha silencioso do CTI
SELECT * FROM cti.v_saude_fontes ORDER BY atraso DESC NULLS FIRST;

-- por que este alerta apareceu? (o motivo é legível de propósito)
SELECT tipo, cti_ref, asset_ref, score, motivo FROM cti.correlations
ORDER BY score DESC LIMIT 20;

-- a IA anotou quanto do que existe?
SELECT count(*) FILTER (WHERE r.id IS NULL) AS sem_anotacao, count(*) AS total
FROM cti.correlations c
LEFT JOIN cti.relevance r ON r.ref_tipo='correlation' AND r.ref_id=c.id::text;
```
