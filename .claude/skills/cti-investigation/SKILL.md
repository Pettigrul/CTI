---
name: cti-investigation
description: Investigação de threat intelligence (CTI) usando MCPs de VirusTotal/GTI, Shodan, Censys, urlscan.io, WhoisXMLAPI, MISP, dnstwist, MITRE ATT&CK e darknet-mcp-server (ThreatFox, MalwareBazaar, OTX, HIBP, GreyNoise, AbuseIPDB, ransomware.live, stealer logs, Tor). Use para: enriquecer um IOC (domínio, IP, hash, URL, e-mail), investigar phishing e typosquatting/brand abuse contra um domínio próprio, checar exposição em vazamentos e stealer logs, rastrear ransomware/threat actors, correlacionar achados no MISP e gerar um relatório de intel estruturado. Aciona em pedidos como "investiga esse IOC", "isso é phishing da nossa marca", "esse domínio é suspeito", "checa esse hash/IP no VT e Shodan", "cria evento no MISP com esses IOCs".
---

# CTI Investigation

Orquestra os MCP servers configurados em `.mcp.json` para investigações de threat intelligence. Cada seção abaixo é um fluxo por tipo de alvo — siga a ordem sugerida (dados grátis/rápidos primeiro, dados pagos/lentos por último) e pare cedo se já houver evidência suficiente para veredito.

## Antes de começar

- **Escopo e autorização.** Só investigue domínios/IPs/orgs que o usuário tem autorização para analisar (ativos próprios, ou IOC recebido de um alerta/caso). Nunca trate isso como pretexto para reconhecimento ofensivo de terceiros sem relação com o caso.
- **Não envie amostras internas/sensíveis para sandboxes públicos** (VirusTotal, Hybrid Analysis) sem confirmar com o usuário — um hash enviado publicamente pode alertar o operador da campanha de que foi detectado.
- **Verifique o MISP primeiro.** Antes de gastar cota de API externa, busque se o IOC já foi visto (`search_by_tags`, `get_event_by_id`, ou peça para buscar por valor/creator). Evita trabalho duplicado e traz contexto histórico do caso.
- **Ferramentas sem API key configurada** (Shodan, MISP, GTI, e as pagas do darknet-mcp-server) simplesmente não aparecem/falham — nesse caso pule a etapa e sinalize no relatório final quais fontes não foram consultadas por falta de credencial, em vez de inventar dado.

## Mapa de ferramentas por servidor

| Servidor | Cobre | Precisa de key |
|---|---|---|
| `virustotal` | hash, URL, IP, domínio + relações (VT corpus) | sim |
| `gti` | Google Threat Intelligence (mesmo dado do VT + threat actors/campanhas do GTI) | sim (mesma VT key) |
| `shodan` | infraestrutura exposta, certificados SSL, CVE/KEV/EPSS | sim |
| `misp` | consulta e criação de eventos/atributos (fonte de verdade do caso) | sim |
| `dnstwist` | permutações de domínio (typosquatting, brand abuse) | não |
| `darknet` | ThreatFox, URLhaus, MalwareBazaar, OTX, GreyNoise, ransomware.live, RansomLook, Tor, blockchain, Vulners, CIRCL onion — sempre grátis; HIBP, AbuseIPDB, IntelligenceX, Hudson Rock, Hybrid Analysis, PhishTank — grátis com limites baixos ou exigem key | parcial |
| `cti-extra` | `censys_host`/`censys_webproperty`/`censys_certificate` (infra + pivot de certificado), `urlscan_search`/`urlscan_result`/`urlscan_submit` (varredura real de página, screenshot, IOCs contatados), `whois_lookup` (idade/registrar do domínio via WhoisXMLAPI) | sim (por tool) |
| `osint` | `dns_lookup`, `rdap_lookup_*`, `crt_sh_search`, `wayback_cdx`, `wayback_save`, `shodan_internetdb`, `ipinfo_lookup`, `github_code_search` e outras; metodologia na skill `osint-investigation` | parcial |
| `mitreattack` | `get_technique_by_id`, `get_techniques_by_tactic`, `get_groups`, `get_techniques_used_by_group`, `get_software`, `get_mitigations` — MITRE ATT&CK estruturado (técnicas, táticas, grupos, mitigações) | não |

## Fluxo: Domínio

1. `misp.search_by_tags` / busca por valor — já existe evento sobre esse domínio?
2. `virustotal.get_domain_report` (ou `gti` equivalente) — DNS, WHOIS, SSL, subdomínios, relações (`related_threat_actors`, `communicating_files`).
3. `cti-extra.whois_lookup` — data de registro/idade do domínio (registrado há poucos dias é sinal forte); complementa o WHOIS do VT quando ele vem incompleto.
4. `shodan.get_domain_info` + `shodan.get_ssl_info` — subdomínios expostos, serviços, certificado.
5. `darknet.otx_domain`, `darknet.threatfoxSearch`, `darknet.urlhausLookup`, `darknet.stealer_domain`, `darknet.breachList` — reputação e exposição.
6. Se o domínio é candidato a lookalike de marca própria, entre no fluxo **Brand protection / typosquatting** abaixo.
7. Avalie e registre no MISP (ver "Registro no MISP").

## Fluxo: IP

1. `misp` — busca prévia.
2. `virustotal.get_ip_report` / `gti` — geolocalização, reputação, resoluções históricas.
3. `shodan.get_host_info` — serviços, portas, banners expostos.
4. `cti-extra.censys_host` — segunda fonte de infraestrutura (ASN, serviços, WHOIS de rede); `cti-extra.censys_webproperty {host: ip, port}` se quiser o certificado TLS completo de uma porta específica para pivotar por fingerprint.
5. `darknet.greynoise_ip` — é scanner de internet em massa ou tráfego direcionado?
6. `darknet.abuseipdb_check` (se key configurada) — histórico de abuso.
7. `darknet.otx_ip`, `darknet.pulsedive_indicator` — pulses/risco adicional.
8. Distinga ruído de scanning (GreyNoise "benign"/"known scanner") de infraestrutura realmente relevante ao caso antes de escalar.

## Fluxo: Hash de arquivo

1. `misp` — busca prévia.
2. `virustotal.get_file_report` + `virustotal.get_file_behaviour_summary` — detecção, comportamento consolidado de sandbox, MITRE ATT&CK.
3. `darknet.bazaarHash` (MalwareBazaar), `darknet.threatfoxSearch`, `darknet.otx_hash` — família de malware, campanha.
4. Se `HYBRID_API_KEY` configurada: `darknet.malware_search` / `malware_overview` (Hybrid Analysis) — só depois de confirmar com o usuário que pode submeter/consultar publicamente.
5. Extraia IOCs de rede do behaviour summary (domínios/IPs de C2) e reentre nos fluxos de Domínio/IP acima.
6. Para cada técnica MITRE ATT&CK citada pelo VT/GTI (ex: `T1055`), `mitreattack.get_technique_by_id` traz nome/descrição/tática — melhor que citar só o código no relatório.

## Fluxo: URL

1. `virustotal.get_url_report` — relatório cacheado; só escaneia em cache miss.
2. `cti-extra.urlscan_search {query: "domain:<domínio>"}` — alguém já escaneou essa URL/domínio? Traz screenshot, IP, servidor, veredito, sem gastar cota de submissão nova.
3. Se não achou nada relevante e a URL ainda está ativa, `cti-extra.urlscan_submit {url, visibility: "private"}` (mantenha `private` — não exponha o alvo publicamente) e depois `cti-extra.urlscan_result {scan_uuid}` para pegar domínios/IPs contatados e o veredito.
4. `darknet.urlhausLookup`, `darknet.phishing_check` (PhishTank).
5. Se a URL usa um domínio parecido com marca própria, trate como suspeita de phishing e siga também o fluxo de **Brand protection**.

## Fluxo: E-mail / exposição de credenciais

1. `darknet.breachSearch` (HIBP, requer `HIBP_API_KEY`) — vazamentos que expõem essa conta.
2. `darknet.breachPastes` — presença em pastes públicos.
3. `darknet.stealer_email` (Hudson Rock, requer `HUDSONROCK_API_KEY`) — credenciais roubadas por infostealer associadas ao e-mail.
4. `darknet.intelx_search` (se `INTELX_API_KEY`) — busca ampla em conteúdo de dark web/leak.
5. Para exposição em massa de domínio corporativo, prefira `darknet.breachList {domain}` e `darknet.stealer_domain {domain}` em vez de iterar e-mail por e-mail.

## Fluxo: Brand protection / typosquatting (prioridade alta para banco)

Este é o fluxo mais valioso para proteção de marca (phishing bancário, apps falsos, domínios clonados):

1. `dnstwist.fuzz_domain {domain: "seudominio.com.br", registered_only: true, mxcheck: true}` — gera permutações e filtra só as registradas.
2. Para cada domínio registrado retornado:
   - `cti-extra.whois_lookup` — idade do domínio; registrado há dias/semanas é o sinal mais forte de campanha ativa.
   - `virustotal.get_domain_report` — WHOIS/SSL/subdomínios.
   - `darknet.urlhausLookup` e `darknet.phishing_check` — já está servindo malware/phishing ativo?
   - `shodan.get_ssl_info` ou `cti-extra.censys_webproperty` — certificado emitido recentemente costuma indicar infraestrutura nova de phishing; se achar o mesmo `fingerprint_sha256` em `cti-extra.censys_certificate` associado a outros hosts, é reaproveitamento de infra do mesmo operador.
   - `cti-extra.urlscan_search` (ou `urlscan_submit` com `visibility: "private"`) — screenshot da página é a evidência mais forte para levar num pedido de takedown.
3. Cruze com o MISP (`search_by_tags: ["brand-abuse"]` ou tag equivalente do caso) para não reabrir domínio já tratado.
4. Classifique cada achado: `benigno` (ex: domínio defensivo do próprio banco, paródia sem uso malicioso) vs `suspeito` (registrado recentemente + MX ativo, sem uso claro ainda) vs `confirmado` (serve phishing/malware).
5. Rode isso periodicamente (semanal/mensal) sobre a lista de domínios institucionais do banco — não só quando há um alerta.

## Fluxo: Threat actor / campanha

1. `virustotal.search_vt {query: "<nome ou IOC>"}` para achar `collection` relacionada (`threat-actor--...`, `malware-family--...`).
2. `virustotal.get_collection {id, relationships: ["domains","ip_addresses","files","urls"]}` — puxa os IOCs do ator/campanha.
3. `darknet.otx_search_pulses {keyword}` — pulses da comunidade sobre o mesmo ator.
4. `misp.search_by_tags` — o que já foi correlacionado localmente sobre esse ator.
5. `mitreattack.get_groups` (para achar o nome exato usado pelo MITRE, ex: "APT29") + `mitreattack.get_techniques_used_by_group` — TTPs conhecidos do grupo, e `mitreattack.get_techniques_mitigated_by_mitigation` pra sugerir mitigação concreta no relatório.
6. `darknet.ransomwareGroup` / `ransomwareGroupVictims` se for um grupo de ransomware.

## Fluxo: Dorking e OSINT

- Exposição de ativo próprio na web indexada: skill `dork-exposure-audit`.
- Hipótese de abuso de marca, kit, app falso, citação de IOC, ator ou malware em fontes abertas: skill `dork-threat-hunt`. Volte a esta skill para enriquecer cada candidato.
- Pessoa, username, telefone, empresa, foto, cripto ou relatório com análise estruturada: skill `osint-investigation`.

## Registro no MISP

Depois de validar um achado (não durante triagem preliminar — evite poluir o MISP com ruído):

- Crie ou atualize um evento (`create_event` conforme exposto pelo `misp` MCP) com `info` descritivo, `distribution` conforme política interna (padrão: `0` = só sua organização), `threat_level_id` e `analysis` adequados ao estágio.
- Adicione os IOCs como atributos (`add_attribute`), com tags mínimas: `tlp:` apropriado, e uma tag de categoria (`brand-abuse`, `phishing`, `malware`, `c2`, `ransomware`, conforme o caso).
- Se o achado for um par domínio+IP (típico de brand-protection/phishing), prefira `create_object {event_id, domain, ip}` — cria um objeto `domain-ip` estruturado em vez de dois atributos soltos, mais fácil de correlacionar depois.
- Referencie a fonte de cada IOC no comentário do atributo (ex: `"threatfox, primeira vez visto 2026-03-01"`), para rastreabilidade.
- `publish_event` só quando o achado estiver pronto pra ser visível fora do seu evento local — publicar dispara distribuição conforme a `distribution` configurada.
- **Sempre confirme a gravação** — depois de `add_attribute`/`create_object`, rode `get_event_by_id` ou `search_by_attribute` pra confirmar que o IOC realmente está no evento antes de reportar ao usuário que foi registrado. (Isso não é só cautela genérica: já existiu um bug no `misp-mcp` vendorizado aqui em que `add_attribute` reportava sucesso sem persistir nada — corrigido, mas o hábito de confirmar vale a pena manter.)

## Relatório final

Entregue um resumo estruturado, não um despejo de JSON bruto:

1. **Resumo executivo** — 2-4 frases, veredito e severidade.
2. **IOCs analisados** — tabela: IOC | tipo | fontes consultadas | veredito | confiança.
3. **Achados relevantes** — o que cada fonte trouxe de novo (evite repetir "VirusTotal: 0/90" se não for informativo).
4. **Lacunas** — quais fontes não puderam ser consultadas (sem key) e o que isso significa para a confiança do veredito.
5. **Ações recomendadas** — takedown, bloqueio, reset de senha, escalar para SOC/CSIRT, registrar no MISP, etc.

## Gaps conhecidos (fora do escopo desta skill por enquanto)

Sem MCP configurado ainda para: **SecurityTrails/passive DNS dedicado**, **Timesketch** (timeline de incidente) e **OpenCTI** (knowledge graph de campanhas). Se o usuário pedir algo que dependa dessas fontes, diga explicitamente que não estão disponíveis neste ambiente em vez de tentar substituir silenciosamente por outra fonte.

Note também que `cti-extra.censys_*` só cobre lookup direto por IP/host:porta/fingerprint de certificado — não há busca livre por query (`services.port:443 AND ...`) porque isso exige organization ID de plano pago no Censys Platform API.
