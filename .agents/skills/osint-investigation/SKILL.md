---
name: osint-investigation
description: Metodologia OSINT da base osint-agent-skills. Use para investigar pessoa, username, e-mail, telefone, empresa, foto/geolocalização ou cripto; para pivôs e histórico de domínio/IP (RDAP, crt.sh, Wayback); para planejar coleta, avaliar fontes, fazer análise estruturada (ACH) ou escrever relatório de inteligência. Enriquecimento de IOC fica em cti-investigation.
---

# Investigação OSINT

A base está em `vendor/osint-agent-skills/` (clone de terceiros, sem alterações locais). Aplique a metodologia dela dentro deste harness, mantendo o idioma do usuário e as regras do projeto. `system-prompt.md` define uma persona para agentes dedicados: use-o como referência de método.

## 1. Planeje

Preencha `case.md` do caso (`cases/<id>/`, ver `AGENTS.md`) com sujeito, pergunta, escopo, base legal e pivôs autorizados, usando `templates/investigation-plan/scope-definition.md` da base como checklist. Concluído quando a pergunta couber em uma frase e o escopo estiver claro; se não estiver, faça uma única pergunta ao usuário.

Antes de investigar uma pessoa, leia `ethics/privacy-guidelines.md` e `ethics/code-of-conduct.md`. Peça aprovação humana para reconhecimento facial, conteúdo de breach além da confirmação de presença, fontes da dark web e pivôs para terceiros não materiais. Recuse perseguição, assédio, doxxing e investigação de menores, conforme esses documentos.

## 2. Abra só o que o caso pede

| Caso | Leia em `vendor/osint-agent-skills/knowledge/` |
|---|---|
| Domínio | `domains/domain-investigation.md`, `pivot-playbooks/domain-to-infrastructure.md` |
| IP | `domains/ip-investigation.md`, `pivot-playbooks/ip-to-attribution.md` |
| Pessoa | `domains/person-investigation.md` |
| E-mail | `pivot-playbooks/email-to-username.md`, `techniques/email-pivoting.md` |
| Username | `pivot-playbooks/username-to-identity.md`, `techniques/username-enumeration.md` |
| Telefone | `domains/phone-investigation.md`, `pivot-playbooks/phone-to-person.md` |
| Empresa | `domains/company-investigation.md` |
| Rede social | `domains/social-media.md` |
| Foto ou local | `pivot-playbooks/photo-to-location.md`, `domains/geoint.md`, `techniques/reverse-image-search.md` |
| Metadados | `techniques/metadata-extraction.md`, `pivot-playbooks/metadata-to-attribution.md` |
| Cripto | `domains/cryptocurrency.md`, `pivot-playbooks/crypto-to-fiat.md` |
| Breach e dark web | `domains/breach-data.md`, `domains/dark-web.md`, `pivot-playbooks/breach-to-credentials.md` |
| Ator | `domains/threat-actors.md`, `methodologies/mitre-attack-mapping.md` |
| Atribuição | `methodologies/structured-analytic-techniques.md`, `methodologies/target-triangulation.md` |
| Avaliar fontes | `methodologies/source-verification.md` |

Para dorking, use `google-dorking` no lugar de `techniques/google-dorks.md`, que mantém operadores e parâmetros obsoletos.

## 3. Colete com o MCP certo

Use o servidor `osint` para o que o harness não cobria: `dns_lookup`, `rdap_lookup_domain`, `rdap_lookup_ip`, `crt_sh_search`, `wayback_cdx`, `wayback_save`, `shodan_internetdb`, `ipinfo_lookup`, `github_user_lookup`, `github_code_search`, `gravatar_lookup`, `nominatim_geocode`, `mastodon_user_lookup`, `blockchain_address_lookup` e `verify_output_integrity`.

Comportamento observado em 2026-11-07:

- `rdap_lookup_*` responde 302 sem seguir o redirecionamento, então o dado não vem na resposta. Para registro de domínio, use `cti-extra.whois_lookup`.
- `crt_sh_search` retornou 502. O crt.sh oscila: tente de novo mais tarde e, se persistir, declare a lacuna e use `virustotal.get_domain_report` ou `shodan.get_domain_info` para subdomínios.
- `bgpview_asn` falhou porque `api.bgpview.io` não resolve no DNS. Para ASN, use `ipinfo_lookup` ou `cti-extra.censys_host`.

Para reputação, malware, Shodan completo e VirusTotal, prefira `virustotal`, `gti`, `shodan`, `darknet` e `cti-extra`, conforme `cti-investigation`. Comece pelas fontes gratuitas. Peça aprovação antes de gastar cota paga e informe qualquer tool que falhar ou não tiver chave, sem substituí-la em silêncio. CLIs de `tools/cli-tools.yaml` (sherlock, holehe) só estão disponíveis se instaladas: verifique antes de citá-las no plano.

## 4. Registre e conclua

- Registre cada coleta em `cases/<id>/evidence-log.md` (mesmo formato do `dorkctl`; ver `templates/case/`). O campo `output_hash` das tools `osint` serve de integridade.
- Rotule cada afirmação com a confiança do harness (**Confirmado**, **Provável**, **Não verificado**) e a base epistêmica (ADR 0002). Os rótulos do vendor se traduzem assim: Confirmed → Confirmado; Probable → Provável; Unverified → Não verificado; Inferred → base *inferência*, no máximo Provável; Speculative → base *hipótese*, sempre Não verificado. Sem fonte, a afirmação sai do relatório.
- **Override local da regra 8 de `ethics/anti-hallucination.md`.** Para o vendor, "an empty result is a finding". Aqui vale o `AGENTS.md`: resultado vazio é **ausência de evidência**, e só vira "não observado" quando a cobertura foi verificada (a fonte registraria o dado, a população e a janela foram consultadas). Continue separando falha de ferramenta de resultado vazio, como manda o vendor.
- Atribuição a ator exige ACH, checagem de premissas e advogado do diabo, com ao menos duas fontes independentes.
- Entregue com o modelo adequado de `templates/reports/`. Com dois ou mais achados ligados, inclua o grafo de `templates/graphs/mermaid-graph.md`.

Concluído quando a pergunta tiver resposta rotulada e as limitações estiverem listadas.
