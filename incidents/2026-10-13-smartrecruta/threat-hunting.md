# Threat Hunting — detecção e contenção (Banco BV)

**Caso:** SmartRecruta / falso emprego / enumeração de CPF · **TLP:AMBER** · 2026-10-13
**Escopo:** detecção e bloqueio **dentro da telemetria e dos ativos do BV**. Nada toca o alvo.

> Responde "como ele se comunica com o BV" pelo lado de dentro: que rastro esse abuso deixa nos
> SEUS sistemas e como cortá-lo. A engenharia reversa do cliente do atacante é do CSIRT com
> autorização formal — não está aqui.

---

## Hipóteses de caça

1. **Enumeração:** um/poucos agentes externos submetem muitos CPFs distintos ao endpoint de
   simulação/pré-aprovação em cadência robótica, colhendo o veredito (elegível? valor?).
2. **Tomada de conta pós-spyware:** acessos a conta de clientes cujo device foi infectado pelo
   MeuSpy, com OTP por SMS interceptado — login de device/IP novo seguido de transação.

---

## Onde caçar

- Logs do endpoint de **simulação/pré-aprovação de financiamento** (API gateway, WAF, app).
- Logs de **autenticação/sessão** do canal que expõe a simulação e do internet/mobile banking.
- **NetFlow/WAF de borda** para origem dos acessos.
- Telemetria de **device** (mobile) — indicadores de app malicioso lado cliente, se houver MTD.

---

## Sinais de detecção — enumeração (ordenados por força)

| # | Sinal | Por que delata |
|---|---|---|
| 1 | muitos **CPFs distintos** por origem/sessão/token numa janela curta | humano consulta ~o próprio CPF; o tool varre muitos |
| 2 | alta **taxa de "miss"** (CPF válido no DV mas sem retorno útil) | enumeração testa faixas; cliente real "acerta" o próprio |
| 3 | **cadência robótica** (baixa variância de inter-arrival) | CV de intervalo separa automação de humano |
| 4 | **origem em ASN de hosting** e não residencial/mobile BR (ex.: AS208951 ITGLOBAL, AS270353 Tyna Host) | o cliente real do BV não vem de VPS |
| 5 | **pula etapas** do funil — vai direto ao cálculo, sem a jornada de navegação | o tool chama só o motor |
| 6 | **User-Agent / fingerprint TLS (JA3) / ordem de headers** anômalos ou idênticos em volume | cliente scriptado ≠ app/web oficial |
| 7 | ausência de cookies/JS/telemetria de browser esperados | automação pula o cliente web |

## Sinais de detecção — tomada de conta (pós-spyware)

| # | Sinal |
|---|---|
| 8 | login bem-sucedido + **OTP SMS validado** a partir de **device/IP novo**, pouco após cadastro do número em "vaga de emprego" |
| 9 | janela curta entre entrega de OTP e uso, com **app em foreground atípico** (se houver sinal de device) |
| 10 | transações imediatamente após troca de device/credencial em contas cujo CPF apareceu na enumeração (correlação com §IOC) |

---

## Consultas de caça (pseudo — adapte ao seu SIEM)

```sql
-- 1. Enumeração por origem (CPFs distintos por IP em janela de 5 min)
events where endpoint = 'simulacao_financiamento'
  | stats dcount(cpf) as cpfs_unicos, count() as reqs by src_ip, bin(_time,5m)
  | where cpfs_unicos > <LIMIAR_p99_legitimo>
  | sort -cpfs_unicos

-- 2. Taxa de "miss" alta (assinatura de varredura)
events where endpoint = 'simulacao_financiamento'
  | stats count() as total, sum(resultado='sem_vinculo') as misses by src_ip
  | eval taxa_miss = misses/total
  | where total > <N> and taxa_miss > 0.6

-- 3. Cadência robótica (jitter baixo)
events ... | streamstats range(_time) as gap by src_ip, session
  | stats stdev(gap) as jitter, count() as n by src_ip
  | where n > <N> and jitter < <LIMIAR_HUMANO>

-- 4. Origem em ASN de hosting (enriquecer src_ip com ASN)
events where endpoint = 'simulacao_financiamento' and src_asn in (208951, 270353, ...)
```

---

## Contenção / bloqueio (defensivo, no ativo do BV)

- **Rate-limit por CPF-distinto-por-origem**, não por total de requisições — é o limiar que
  dói no atacante sem punir o cliente.
- **Velocity check** no endpoint: X CPFs distintos / janela por IP, ASN, device-id, token.
- **Greylist de ASN de hosting** no canal de cliente final (VPS não origina simulação de PF
  em volume).
- **CAPTCHA / step-up adaptativo** disparado pelos sinais 1–3, não para todos.
- **CPFs canário (honeytokens):** CPFs sintéticos que cliente real nunca consultaria — qualquer
  consulta a eles = abuso de alta confiança → alerta imediato + atribuição de origem/sessão.
- **Reduzir o oráculo:** o endpoint não deveria revelar "pré-aprovado R$ X" vs "não elegível"
  de forma observável antes de autenticação forte. É isso que torna a enumeração lucrativa.
  Discutir com o produto reduzir o sinal retornado pré-auth.
- **2FA:** priorizar fator que o MeuSpy não intercepta (push autenticado no app, não SMS) para
  contas expostas — o spyware tem capacidade de telefonia/SMS.
- **Bloqueio de IOCs** (IPs/domínios da §6 do relatório CTI) nos controles de borda e
  antifraude; empurrar o hash do APK para o MTD/EDR mobile se houver.

---

## Correlação com o pipeline interno de CTI

- Os IOCs encaixam no **PIR-5** ("algum IOC observado aponta para infraestrutura nossa") — a
  origem da enumeração é o próprio IOC apontando para o fluxo do BV.
- Registrar `94.141.97.64`, `191.101.131.179`, domínios e hash em `cti.events`/MISP e deixar a
  correlação R3 (`ioc_x_meu_ip`) cruzar com acessos observados ao endpoint.
