---
name: osint-investigation
description: "Metodologia OSINT da base osint-agent-skills. Use para investigar pessoa, username, e-mail, telefone, empresa, foto e geolocalização ou cripto, para pivôs e histórico de domínio e IP (RDAP, crt.sh, Wayback) e para planejar a coleta e avaliar fontes. Não use para enriquecer IOC: use cti-investigation; para ACH, atribuição e julgamento: ciclo-investigativo."
---

# Investigação OSINT

A base está em `vendor/osint-agent-skills/` (clone de terceiros, sem alterações locais). Aplique a metodologia dela dentro deste harness, no idioma do usuário e com as regras do projeto. `system-prompt.md` define uma persona para agentes dedicados: use-o como referência de método. O julgamento (ACH, premissas, contestação, atribuição) segue `ciclo-investigativo`.

## Armadilhas

- **"Resultado vazio é um achado"** → regra 8 de `ethics/anti-hallucination.md` do vendor → aqui vale o `AGENTS.md`: vazio é ausência de evidência, e só vira "não observado" com cobertura verificada (override local, ver Interpretação).
- **Dados de registro de domínio não vêm** → `rdap_lookup_*` responde 302 sem seguir o redirecionamento (observado em 2026-11-07) → use `cti-extra.whois_lookup`.
- **Subdomínios somem do relatório** → `crt_sh_search` oscila e retornou 502 (2026-11-07) → tente de novo mais tarde; se persistir, registre a lacuna e use `virustotal.get_domain_report` ou `shodan.get_domain_info`.
- **ASN sem resposta** → `bgpview_asn` falha porque `api.bgpview.io` não resolve (2026-11-07) → use `ipinfo_lookup` ou `cti-extra.censys_host`.
- **Dork do vendor não retorna nada útil** → `techniques/google-dorks.md` mantém operadores e parâmetros obsoletos → use a skill `google-dorking`.
- **Pivô para terceiro sem relação com a pergunta** → a investigação de pessoa se espalha por conveniência → pivô para terceiro não material, reconhecimento facial, conteúdo de breach além da presença e dark web pedem aprovação humana, registrada como decisão.

## Comece por

Preencha o `case.md` (sujeito, pergunta, escopo, base legal, pivôs autorizados) com `templates/investigation-plan/scope-definition.md` da base como checklist. Concluído quando a pergunta couber em uma frase e o escopo estiver claro; se não estiver, faça uma única pergunta ao usuário.

Antes de investigar uma pessoa, leia `ethics/privacy-guidelines.md` e `ethics/code-of-conduct.md`. Recuse perseguição, assédio, doxxing e investigação de menores, conforme esses documentos.

```bash
python3 scripts/cases.py proximo <caso>
```

## Árvore de decisão

Abra só o que o caso pede, em `vendor/osint-agent-skills/knowledge/`:

| Caso | Leia |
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
| Atribuição | `methodologies/structured-analytic-techniques.md`, `methodologies/target-triangulation.md`, com o método da `ciclo-investigativo` |
| Avaliar fontes | `methodologies/source-verification.md` |

## Procedimento

1. **Colete com o MCP certo.** O servidor `osint` cobre `dns_lookup`, `rdap_lookup_domain`, `rdap_lookup_ip`, `crt_sh_search`, `wayback_cdx`, `wayback_save`, `shodan_internetdb`, `ipinfo_lookup`, `github_user_lookup`, `github_code_search`, `gravatar_lookup`, `nominatim_geocode`, `mastodon_user_lookup`, `blockchain_address_lookup` e `verify_output_integrity`. Reputação, malware, Shodan completo e VirusTotal ficam com `virustotal`, `gti`, `shodan`, `darknet` e `cti-extra`, como em `cti-investigation`. Comece pelas fontes gratuitas; peça aprovação antes de gastar cota paga. CLIs de `tools/cli-tools.yaml` (sherlock, holehe) só se instaladas: verifique antes de citá-las no plano.
   Concluído quando cada pivô do plano tiver sido consultado ou registrado como lacuna (tool que falhou, sem chave ou não instalada), sem substituição silenciosa.
2. **Registre no ledger.** Salve cada resposta em arquivo e registre: `python3 scripts/cases.py evidencia <caso> --fonte osint/<tool> --consulta "<argumento>" --arquivo <resposta.json> --classe externo --resumo "<o que trouxe>"`; o `output_hash` das tools `osint` vai em `--json '{"output_hash": "…"}'` como integridade. Falha ou vazio: `python3 scripts/cases.py add <caso> lacuna --json …`.
   Concluído quando toda coleta citada tiver `E-` e toda falha tiver `G-`.
3. **Afirme com rótulo.** Cada afirmação por `python3 scripts/cases.py add <caso> afirmacao --json …`, com confiança do harness e base epistêmica (ADR 0002). Tradução dos rótulos do vendor: Confirmed → Confirmado; Probable → Provável; Unverified → Não verificado; Inferred → base *inferência*, no máximo Provável; Speculative → base *hipótese*, sempre Não verificado. Sem fonte, a afirmação sai do relatório.
   Concluído quando cada afirmação apontar para `E-` ou link e tiver rótulo.
4. **Entregue.** `python3 scripts/cases.py relatorio <caso>`, com o modelo adequado de `templates/reports/` da base; com dois ou mais achados ligados, inclua o grafo de `templates/graphs/mermaid-graph.md`.
   Concluído quando a pergunta tiver resposta rotulada e as limitações estiverem listadas.

## Interpretação

- **Zero (override local da regra 8 do vendor):** para o vendor, "an empty result is a finding". Aqui, resultado vazio é **ausência de evidência**, e só vira "não observado" quando a cobertura foi verificada (a fonte registraria o dado, a população e a janela foram consultadas). Continue separando falha de ferramenta de resultado vazio, como manda o vendor.
- **Homônimos:** nome, username ou foto iguais não identificam a mesma pessoa; a ligação pede dois atributos independentes (e-mail, telefone, foto, histórico).
- **Fonte única:** um perfil ou um paste sozinho sustenta no máximo Provável.

## Suficiência e parada

Pare quando a pergunta tiver resposta rotulada, cada pivô do plano tiver evidência ou lacuna, e as limitações (fontes que falharam, aprovação negada) estiverem nomeadas. Atribuição a ator exige ACH, checagem de premissas e contestação, com ao menos duas fontes independentes, pela `ciclo-investigativo`.

## Ponteiros

- Enriquecimento de domínio, IP, hash e URL: `cti-investigation`.
- Dorks e operadores atuais: `google-dorking`; caça em fonte aberta: `dork-threat-hunt`.
- Julgamento, ACH e atribuição: `ciclo-investigativo`.
