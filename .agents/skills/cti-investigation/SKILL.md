---
name: cti-investigation
description: "Enriquecimento de IOC e intel externa pelos MCPs: VirusTotal/GTI, Shodan, Censys, urlscan, WhoisXML, MISP, dnstwist, ATT&CK e darknet (ThreatFox, OTX, HIBP, GreyNoise, ransomware.live). Use para avaliar domínio, IP, hash, URL ou e-mail, typosquatting e abuso de marca, vazamento e stealer log, perfilar ator e gravar no MISP. Não use para telemetria interna: use hunt-telemetria; pessoa ou empresa: osint-investigation; dorks: dork-threat-hunt."
---

# CTI Investigation

Orquestra os MCP servers de `.mcp.json` (inventário e chaves em [references/servidores.md](references/servidores.md)) para enriquecer indicadores e perfilar ameaças. Cada fluxo abaixo vai do dado grátis e rápido ao pago e lento; pare cedo quando houver evidência para o veredito. O julgamento (ACH, atribuição, confiança) segue `ciclo-investigativo`.

## Armadilhas

- **"VT 0/90, então é limpo"** → detecção ausente em indicador novo ou direcionado é a regra, não exceção → leia idade do domínio, certificado, relações e urlscan antes do veredito; zero detecções é Não verificado, não benigno.
- **IP de scanner escalado como ataque** → GreyNoise marca `benign` ou `known scanner` para varredura em massa → distinga ruído de internet de infraestrutura direcionada antes de abrir linha ou pedir bloqueio.
- **O operador da campanha percebe a investigação** → hash interno enviado a sandbox público, ou `urlscan_submit` com visibilidade pública → só consulte hash por valor; submissão pública e upload pedem confirmação do usuário; `urlscan_submit` sempre com `visibility: "private"`.
- **Atributo "gravado" que não está no MISP** → o `misp-mcp` vendorizado já reportou sucesso sem persistir → confirme toda gravação com `get_event_by_id` ou `search_by_attribute` antes de dizer que registrou.
- **Fonte sem chave some do relatório** → a tool não aparece ou falha e o fluxo segue com outra → cada fonte não consultada vira `lacuna` no caso e linha em **Lacunas** do relatório.
- **Censys "não achou" numa busca por query** → o plano só faz lookup direto (IP, host:porta, fingerprint) → pivote por certificado com `censys_certificate`; a busca livre é lacuna.

## Comece por

```bash
python3 scripts/cases.py proximo <caso>                 # linha, hipóteses e orçamento de enriquecimento
python3 scripts/cases.py relacionados <caso>            # o indicador já apareceu em outro caso?
scripts/kbctl capacidade C6                             # suficiência da avaliação de indicador
```

Depois, MISP primeiro: o indicador já foi visto (`search_by_tags`, `search_by_attribute`, `get_event_by_id`)? Evita gastar cota e traz o contexto histórico.

## Árvore de decisão

- **Domínio** → fluxo Domínio; se parecer marca própria, também Brand protection.
- **IP** → fluxo IP.
- **Hash** → fluxo Hash; os IOCs de rede extraídos reentram em Domínio e IP.
- **URL** → fluxo URL.
- **E-mail ou domínio corporativo em vazamento** → fluxo E-mail / exposição.
- **Ator, campanha ou família** → fluxo Threat actor (C9); para transformar o perfil em hunt, `hunt-campanha`.
- **Phishing, kit ou menção em fonte aberta indexada** → `dork-threat-hunt`, voltando aqui para enriquecer cada candidato.
- **Pessoa, username, telefone, empresa, foto, cripto** → `osint-investigation`.

## Procedimento

**Escopo.** Só investigue o que cabe na base do caso (ativo próprio ou IOC de alerta ou caso). Pivô para alvo novo fora dela pede confirmação, registrada como `decisao{tipo_decisao: pivo-fora-da-base}`.

**Registro.** Salve cada resposta de MCP em arquivo e registre: `python3 scripts/cases.py evidencia <caso> --fonte <servidor> --consulta "<tool e argumento>" --arquivo <resposta.json> --classe externo --resumo "<o que trouxe>"`. Fonte sem chave, falha ou cota: `python3 scripts/cases.py add <caso> lacuna --json …`. Veredito por indicador: `python3 scripts/cases.py add <caso> afirmacao --json …` com `confianca` e `sustentada_por` nos `E-`. Indicadores também em `iocs.csv`.

### Fluxo: Domínio

1. `misp` — já existe evento sobre esse domínio?
2. `virustotal.get_domain_report` (ou `gti`) — DNS, WHOIS, SSL, subdomínios, relações (`related_threat_actors`, `communicating_files`).
3. `cti-extra.whois_lookup` — idade do domínio (registrado há poucos dias é sinal forte); complementa o WHOIS do VT quando ele vem incompleto.
4. `shodan.get_domain_info` + `shodan.get_ssl_info` — subdomínios expostos, serviços, certificado.
5. `darknet.otx_domain`, `darknet.threatfoxSearch`, `darknet.urlhausLookup`, `darknet.stealer_domain`, `darknet.breachList` — reputação e exposição.
6. Candidato a lookalike de marca própria: fluxo Brand protection.

Concluído quando o domínio tiver veredito graduado com as fontes consultadas e as ausentes como lacuna.

### Fluxo: IP

1. `misp` — busca prévia.
2. `virustotal.get_ip_report` / `gti` — geolocalização, reputação, resoluções históricas.
3. `shodan.get_host_info` — serviços, portas, banners.
4. `cti-extra.censys_host` — segunda fonte de infraestrutura (ASN, serviços, WHOIS de rede); `cti-extra.censys_webproperty {host: ip, port}` para o certificado TLS de uma porta e pivô por fingerprint.
5. `darknet.greynoise_ip` — scanner em massa ou tráfego direcionado?
6. `darknet.abuseipdb_check` (com key) — histórico de abuso.
7. `darknet.otx_ip`, `darknet.pulsedive_indicator` — pulses e risco.

Concluído quando o IP estiver classificado como ruído de internet, infraestrutura relevante ou indeterminado, com evidência.

### Fluxo: Hash de arquivo

1. `misp` — busca prévia.
2. `virustotal.get_file_report` + `virustotal.get_file_behaviour_summary` — detecção, comportamento de sandbox, ATT&CK.
3. `darknet.bazaarHash`, `darknet.threatfoxSearch`, `darknet.otx_hash` — família e campanha.
4. Com `HYBRID_API_KEY`: `darknet.malware_search` / `malware_overview`, só depois de o usuário confirmar a consulta pública.
5. Extraia os IOCs de rede (C2) do behaviour summary e reentre em Domínio e IP.
6. Para cada técnica citada pelo VT/GTI, `mitreattack.get_technique_by_id` traz nome, descrição e tática.

Concluído quando houver família ou "desconhecido", técnicas nomeadas e IOCs de rede encaminhados.

### Fluxo: URL

1. `virustotal.get_url_report` — relatório em cache; só escaneia em cache miss.
2. `cti-extra.urlscan_search {query: "domain:<domínio>"}` — varredura anterior com screenshot, IP, servidor e veredito, sem gastar submissão.
3. Sem resultado e URL ativa: `cti-extra.urlscan_submit {url, visibility: "private"}` e `cti-extra.urlscan_result {scan_uuid}` para domínios e IPs contatados.
4. `darknet.urlhausLookup`, `darknet.phishing_check` (PhishTank).
5. Domínio parecido com marca própria: também Brand protection.

Concluído quando a URL tiver veredito e, se ativa, screenshot registrado como evidência.

### Fluxo: E-mail / exposição de credenciais

1. `darknet.breachSearch` (HIBP, requer `HIBP_API_KEY`) — vazamentos da conta.
2. `darknet.breachPastes` — pastes públicos.
3. `darknet.stealer_email` (Hudson Rock, requer `HUDSONROCK_API_KEY`) — credencial roubada por infostealer.
4. `darknet.intelx_search` (com `INTELX_API_KEY`) — dark web e leaks.
5. Exposição em massa do domínio corporativo: `darknet.breachList {domain}` e `darknet.stealer_domain {domain}`, em vez de iterar e-mail por e-mail.

Concluído quando cada conta ou domínio tiver exposição listada com data e fonte; credencial ativa vai a handover (reset) e a `hunt-telemetria` (uso da credencial).

### Fluxo: Brand protection / typosquatting

O fluxo de maior valor para um banco (phishing bancário, apps falsos, domínios clonados):

1. `dnstwist.fuzz_domain {domain: "seudominio.com.br", registered_only: true, mxcheck: true}` — só as permutações registradas.
2. Para cada domínio registrado:
   - `cti-extra.whois_lookup` — idade; dias ou semanas é o sinal mais forte de campanha ativa.
   - `virustotal.get_domain_report` — WHOIS, SSL, subdomínios.
   - `darknet.urlhausLookup` e `darknet.phishing_check` — já serve malware ou phishing?
   - `shodan.get_ssl_info` ou `cti-extra.censys_webproperty` — certificado recente indica infraestrutura nova; o mesmo `fingerprint_sha256` em `cti-extra.censys_certificate` noutros hosts é reaproveitamento do mesmo operador.
   - `cti-extra.urlscan_search` (ou `urlscan_submit` privado) — o screenshot é a evidência mais forte para takedown.
3. Cruze com o MISP (`search_by_tags: ["brand-abuse"]` ou a tag do caso) para não reabrir domínio já tratado.
4. Classifique: `benigno` (domínio defensivo do próprio banco, paródia sem uso), `suspeito` (recente com MX ativo, sem uso claro), `confirmado` (serve phishing ou malware).
5. Rode periodicamente sobre a lista de domínios institucionais, não só com alerta.

Concluído quando cada permutação registrada tiver classe e evidência; os confirmados vão a handover de takedown.

### Fluxo: Threat actor / campanha

1. `virustotal.search_vt {query: "<nome ou IOC>"}` — `collection` relacionada (`threat-actor--…`, `malware-family--…`).
2. `virustotal.get_collection {id, relationships: ["domains","ip_addresses","files","urls"]}` — IOCs do ator ou campanha.
3. `darknet.otx_search_pulses {keyword}` — pulses da comunidade.
4. `misp.search_by_tags` — o que já foi correlacionado localmente.
5. `mitreattack.get_groups` (nome exato no ATT&CK) + `mitreattack.get_techniques_used_by_group`; `mitreattack.get_techniques_mitigated_by_mitigation` para mitigação concreta. Perfil curado de família brasileira: `scripts/kbctl ameaca <nome>`.
6. `darknet.ransomwareGroup` / `ransomwareGroupVictims` para grupo de ransomware.

Concluído quando o perfil tiver TTPs, infraestrutura e vítimas com fonte por item; a atribuição a ator segue `ciclo-investigativo` (ACH, duas fontes independentes).

### Registro no MISP

Só achado validado (não triagem preliminar):

- Crie ou atualize um evento (`create_event`) com `info` descritivo, `distribution` conforme a política (padrão `0`, só a organização), `threat_level_id` e `analysis` do estágio.
- Atributos (`add_attribute`) com tags mínimas: `tlp:` e uma categoria (`brand-abuse`, `phishing`, `malware`, `c2`, `ransomware`).
- Par domínio+IP: `create_object {event_id, domain, ip}` (objeto `domain-ip`) em vez de dois atributos soltos.
- Fonte de cada IOC no comentário do atributo (ex.: `"threatfox, primeira vez visto 2026-03-01"`).
- `publish_event` só quando o achado puder ser visto fora do evento local; criar e publicar pedem aprovação.
- Confirme com `get_event_by_id` ou `search_by_attribute` e registre a confirmação como evidência.

## Interpretação

- **Zero resultados numa fonte:** ausência naquela base, não benignidade; diga qual base e quando.
- **Contagem baixa de detecções:** indicador novo ou direcionado; pese idade, certificado e relações.
- **Ruído:** scanner em massa (GreyNoise), CDN e hospedagem compartilhada multiplicam relações sem ligação com o caso.
- **Truncado ou cota:** resposta parcial vira lacuna nomeada com o que faltou.

## Suficiência e parada

Cada indicador com veredito graduado (Confirmado, Provável, Não verificado), as fontes consultadas como `E-` e as não consultadas como lacuna; o orçamento de enriquecimento pago da linha é o do `proximo`. Relatório pelo `python3 scripts/cases.py relatorio <caso>` (`--publico misp` para o pacote do MISP), no formato de `templates/case/relatorio.md`: resumo executivo, IOCs (IOC, tipo, fontes, veredito, confiança), achados por fonte, lacunas e ações recomendadas.

## Ponteiros

- Servidores, chaves e gaps: [references/servidores.md](references/servidores.md), quando uma tool faltar ou falhar.
- Exposição de ativo próprio na web indexada: `dork-exposure-audit`; abuso de marca e kits em fonte aberta: `dork-threat-hunt`.
- Intel que deve virar hunt na telemetria: `hunt-campanha`; golpe que termina no app do cliente: `fraude-canal-cliente`.
