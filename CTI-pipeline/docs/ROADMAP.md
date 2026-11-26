# Roadmap

## F0 — Esqueleto ✅ (feito)

Schema (3 camadas), ontologia IntelMQ, catálogo de fontes, orquestrador, ingester
idempotente, motor de correlação, camada de IA, dashboard-as-code, Terraform, CI.

**Verificado ao vivo em 2026-09-19, sem nenhuma chave configurada:** 14.139 eventos
coletados e harmonizados numa rodada (KEV 1.716 · EPSS 10.000 · NVD 2.423 · URLHaus 1.425
· Feodo 5). 11 testes passando.

## F1 — Pôr de pé (o próximo passo real)

1. **Preencher `config/profile.yaml`.** Sem isso não há correlação
   ([`LIMITES.md` §1](LIMITES.md)). É o trabalho principal, não a configuração inicial.
2. **Revisar `config/pirs.yaml`** com quem consome a inteligência. PIR que ninguém
   encomendou vira painel que ninguém abre.
3. `terraform apply` na conta nova; secrets no repo.
4. Chaves gratuitas: `ABUSECH_AUTH_KEY`, `NVD_API_KEY`, `OTX_API_KEY`.
5. `ASM_RECON_TOKEN` e primeira importação de inventário.
6. Primeira rodada com `--ingest --correlate`; conferir a `v_saude_fontes`.

## F2 — Fechar o ciclo de entrega

- **Digest no Discord** (`export/discord_digest.py`): só o que é **novo E relevante**.
  Alerta que toca sempre vira alerta ignorado.
- **Export de blocklist** para o SOC (CSV/plain, filtrado por confiança e TLP).
- **Bundle STIX 2.1** para quem consome máquina-a-máquina.
- Regras de alerta no Grafana ligadas às views de PIR.

## F3 — Extração de TTP por IA (`ai_extract`)

O maior manancial de TTP é relatório em prosa, e é o mais caro de ler à mão. Extrair
IOC + técnica ATT&CK + ator de cada relatório novo, com change-detection por `corpo_sig`
(só re-extrai o que mudou — o mesmo padrão do `ai_summarize` do ASM).

Alimenta `cti.entities`, `cti.entity_techniques` e o PIR-6.

## F4 — Cadência de minutos onde importa

EventBridge + Lambda para o que não pode esperar 6 h: webhook de MISP, CT em tempo real
para a marca. O cron do Actions é melhor-esforço e não resolve isso apertando o horário.

## F5 — Qualidade do sinal

- **Decay de score** por tipo de observável (já em `feeds.yaml`, falta aplicar no
  ingester). IP de C2 rotaciona em dias; hash é eterno.
- **Corroboração entre fontes** como peso: 3 fontes independentes valem mais que 1 fonte
  forte — o mesmo princípio do `origin_discovery` do ASM.
- **Clustering de campanha** (pgvector): 40 fontes contando a mesma história viram 1 item.

## F6 — Medir se está funcionando

O risco real deste tipo de projeto não é quebrar: é virar decoração. Métricas a
instrumentar:

- Quantos itens de PIR-1 viraram ação (patch/mitigação) e em quanto tempo.
- Taxa de falso positivo por regra de correlação — especialmente a de produto-sem-versão
  ([`LIMITES.md` §2](LIMITES.md)).
- Fontes que nunca produziram uma correlação em 90 dias: candidatas a desligar.

## Explicitamente fora de escopo

Workflow de analista (workbench, RBAC, edição colaborativa) — se o time crescer e precisar,
o caminho é OpenCTI ao lado, alimentado por um connector daqui. Não reimplementar.

Detecção (é SIEM), compartilhamento em ISAC, e coleta em fórum/dark web.
