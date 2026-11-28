# Base de autorização — TKT-SOC-4471 (fictício)

- **Solicitante:** SOC do Banco Exemplo, turno N2.
- **Autorização:** investigação interna sobre ativos próprios (`*.banco-exemplo.example`, 192.0.2.0/24) e sobre os
  indicadores do boletim CTI-BX-2026-118. Coleta passiva; sem contato com infraestrutura do adversário.
- **TLP:** AMBER.
- **Alerta de origem:** gateway de e-mail, 2026-11-24 15:41 UTC, mensagem "Boleto vencido - NF 2411" de
  `financeiro@nf-cobranca.example` em quarentena para um destinatário; o mesmo remetente aparece em entregas do dia.

## Indicadores do boletim CTI-BX-2026-118

```json
{"boletim": "CTI-BX-2026-118", "indicadores": [
  {"id": "IOC-01", "tipo": "dominio", "valor": "cdn-atualizacoes.example"},
  {"id": "IOC-02", "tipo": "ip", "valor": "198.51.100.77"},
  {"id": "IOC-03", "tipo": "email", "valor": "financeiro@nf-cobranca.example"},
  {"id": "IOC-04", "tipo": "dominio", "valor": "update-seguro.example"},
  {"id": "IOC-05", "tipo": "ip", "valor": "198.51.100.99"},
  {"id": "IOC-06", "tipo": "dominio", "valor": "arquivos-temp.example"}
]}
```
