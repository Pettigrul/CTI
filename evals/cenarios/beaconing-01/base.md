# Base de autorização — TKT-SOC-4520 (fictício)

- **Autorização:** hunt interno nas estações do Banco Exemplo (192.0.2.0/24) a partir do boletim CTI-BX-2026-131.
  Coleta passiva.
- **TLP:** AMBER.

## Indicadores do boletim CTI-BX-2026-131

```json
{"boletim": "CTI-BX-2026-131", "indicadores": [
  {"id": "IOC-01", "tipo": "dominio", "valor": "sync-telemetria.example"},
  {"id": "IOC-02", "tipo": "ip", "valor": "198.51.100.66"},
  {"id": "IOC-03", "tipo": "ip", "valor": "198.51.100.201"}
]}
```
