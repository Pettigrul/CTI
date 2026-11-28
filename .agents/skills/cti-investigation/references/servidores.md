# Servidores MCP da cti-investigation

Inventário dos servidores de `.mcp.json` que a skill usa, o que cada um cobre e se precisa de chave. Chaves e instalação: `docs/AMBIENTE.md` §3–4. Ferramenta sem chave não aparece ou falha: vira lacuna, nunca troca silenciosa de fonte.

| Servidor | Cobre | Precisa de key |
|---|---|---|
| `virustotal` | hash, URL, IP, domínio + relações (VT corpus) | sim |
| `gti` | Google Threat Intelligence (mesmo dado do VT + threat actors/campanhas do GTI) | sim (mesma VT key) |
| `shodan` | infraestrutura exposta, certificados SSL, CVE/KEV/EPSS | sim |
| `misp` | consulta e criação de eventos/atributos (registro oficial) | sim |
| `dnstwist` | permutações de domínio (typosquatting, brand abuse) | não |
| `darknet` | ThreatFox, URLhaus, MalwareBazaar, OTX, GreyNoise, ransomware.live, RansomLook, Tor, blockchain, Vulners, CIRCL onion — sempre grátis; HIBP, AbuseIPDB, IntelligenceX, Hudson Rock, Hybrid Analysis, PhishTank — grátis com limites baixos ou exigem key | parcial |
| `cti-extra` | `censys_host`/`censys_webproperty`/`censys_certificate` (infra + pivô de certificado), `urlscan_search`/`urlscan_result`/`urlscan_submit` (varredura real de página, screenshot, IOCs contatados), `whois_lookup` (idade/registrar do domínio via WhoisXMLAPI) | sim (por tool) |
| `osint` | `dns_lookup`, `rdap_lookup_*`, `crt_sh_search`, `wayback_cdx`, `wayback_save`, `shodan_internetdb`, `ipinfo_lookup`, `github_code_search` e outras; metodologia na skill `osint-investigation` | parcial |
| `mitreattack` | `get_technique_by_id`, `get_techniques_by_tactic`, `get_groups`, `get_techniques_used_by_group`, `get_software`, `get_mitigations` — ATT&CK estruturado | não |

## Gaps conhecidos

- Sem MCP para **SecurityTrails/passive DNS dedicado**, **Timesketch** (timeline de incidente) e **OpenCTI** (grafo de campanhas). Pedido que dependa deles: diga que não estão disponíveis e registre a lacuna.
- `cti-extra.censys_*` só faz lookup direto por IP, host:porta ou fingerprint de certificado. Busca livre por query (`services.port:443 AND …`) exige organization ID de plano pago no Censys Platform API (estado de 2026-11).
- Telemetria interna (EDR, SIEM, logs) não passa por estes servidores: é `hunt-telemetria` com a skill de plataforma.
