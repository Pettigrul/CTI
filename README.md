# CTI Environment

Ambiente de threat intelligence para Claude Code: uma **skill** (`.claude/skills/cti-investigation/SKILL.md`)
que orquestra um conjunto de **MCP servers** (`.mcp.json`) para investigar IOCs, phishing/typosquatting de
marca, exposição em vazamentos e correlacionar tudo no MISP.

Baseado nas referências em [`refs.txt`](refs.txt). Documentação completa (arquitetura,
ciclo de vida de uma investigação, troubleshooting, e a explicação de escopo
local-vs-global do Claude Code) em [`docs/AMBIENTE.md`](docs/AMBIENTE.md).

## Estrutura

```
.
├── .mcp.json                          # MCP servers do projeto (lido automaticamente pelo Claude Code)
├── .env.example                       # template de credenciais — copie para .env
├── .env                               # credenciais reais (gitignored, nunca commitar)
├── scripts/setup.sh                   # clona/builda os MCP servers sem pacote npx/uvx
├── vendor/                            # clones locais (shodan-mcp-server, misp-mcp, cti-extra-mcp)
├── docs/AMBIENTE.md                   # documentação completa do ambiente e do fluxo
└── .claude/skills/cti-investigation/
    └── SKILL.md                       # fluxo de investigação por tipo de IOC
```

## Skills de OSINT e Google dorking

| Skill | Use para |
|---|---|
| `google-dorking` | Operadores, catálogo limpo de `Dorks/`, CLI `dorkctl` (plan, run, triage) |
| `dork-exposure-audit` | Auditar o que o Google indexou de domínios autorizados |
| `dork-threat-hunt` | Caçar abuso de marca, kits, apps falsos, IOCs, atores e malware |
| `osint-investigation` | Aplicar a metodologia de `osint-agent-skills/` a investigações OSINT |

Execução automática de dorks exige `SERPER_API_KEY` ou `SERPAPI_API_KEY`; sem chave, a skill gera links para busca manual. Casos ficam em `research/dork-cases/` (sensível, permissão 700).

## MCP servers configurados

| Servidor | Fonte | Instalação |
|---|---|---|
| `virustotal` | [BurtTheCoder/mcp-virustotal](https://github.com/BurtTheCoder/mcp-virustotal) | `npx` (automático) |
| `gti` | Google Threat Intelligence, [google/mcp-security](https://github.com/google/mcp-security) | `uvx` (automático, usa a mesma VT key) |
| `shodan` | [Cyreslab-AI/shodan-mcp-server](https://github.com/cyreslab-ai/shodan-mcp-server) | `scripts/setup.sh` (clone + build) |
| `misp` | [Eacus/misp-mcp](https://github.com/Eacus/misp-mcp) | `scripts/setup.sh` (clone) — **com patch local**, ver [docs/AMBIENTE.md](docs/AMBIENTE.md#6-troubleshooting--casos-reais-já-resolvidos-neste-projeto) |
| `dnstwist` | [w0h1v/mcp-dnstwist](https://github.com/w0h1v/mcp-dnstwist) | `npm i -g mcp-dnstwist` (requer Docker) |
| `darknet` | [badchars/darknet-mcp-server](https://github.com/badchars/darknet-mcp-server) — 66 tools / 16 fontes (ThreatFox, MalwareBazaar, OTX, HIBP, GreyNoise, AbuseIPDB, ransomware.live, RansomLook, Tor, blockchain, Vulners, PhishTank, Hudson Rock, Hybrid Analysis, IntelligenceX) | `npx` (automático) |
| `cti-extra` | Custom, `vendor/cti-extra-mcp/server.py` — Censys (Platform API v3), urlscan.io, WhoisXMLAPI | testado e pronto, roda via `uv run` direto (sem `setup.sh`) |
| `osint` | Clone local `osint-agent-skills/` ([frangelbarrera/osint-agent-skills](https://github.com/frangelbarrera/osint-agent-skills)) — 24 tools de DNS, RDAP, crt.sh, Wayback e outras | `node`, sem dependências |
| `mitreattack` | [Montimage/mitre-mcp](https://github.com/Montimage/mitre-mcp) — MITRE ATT&CK estruturado (técnicas, táticas, grupos, mitigações), sem API key | `uvx` (automático) |

## Setup

```bash
cd /home/pettigrul/projetos/CTI
cp .env.example .env   # se ainda não tiver um .env preenchido
bash scripts/setup.sh  # clona/builda shodan-mcp-server e misp-mcp, instala gti_mcp via uv
```

Preencha no `.env`:
- `VIRUSTOTAL_API_KEY`, `SHODAN_API_KEY` — já conectados.
- `MISP_URL` / `MISP_KEY` — sua instância MISP (também precisa ir em `vendor/misp-mcp/server/.env`, é o que o server realmente lê).
- Chaves do `darknet-mcp-server` são todas opcionais — sem nenhuma, já funciona GreyNoise, ThreatFox, URLhaus, MalwareBazaar, OTX, ransomware.live, RansomLook, blockchain, Tor, Vulners, PhishTank.
- `dnstwist` não usa API key, mas precisa de Docker rodando.
- `CENSYS_API_KEY`, `URLSCAN_API_KEY`, `WHOISXMLAPI_KEY` — alimentam o `cti-extra`, já testadas contra as APIs reais (ver `vendor/cti-extra-mcp/server.py`). Não precisam de `setup.sh`, só do `uv` instalado.

Depois:
```bash
set -a; source .env; set +a
```
e abra o Claude Code nesta pasta — ele carrega `.mcp.json` automaticamente. Rode `/mcp` para conferir quais servidores subiram.

## Como usar

Peça investigações em linguagem natural — a skill `cti-investigation` decide qual sequência de ferramentas
rodar dependendo do tipo de alvo (domínio, IP, hash, URL, e-mail, ou uma varredura de typosquatting de marca).
Exemplos:

- "Investiga o domínio pagbank-seguro.com, parece phishing"
- "Roda uma varredura de typosquatting em nossobanco.com.br"
- "Esse hash é malware? `<sha256>`"
- "Esse e-mail apareceu em algum vazamento?"
- "Cria um evento no MISP com os IOCs dessa campanha"

Detalhes do fluxo exato (ordem de chamadas, quando gravar no MISP, formato do relatório) estão em
[`SKILL.md`](.claude/skills/cti-investigation/SKILL.md).

## Gaps conhecidos / roadmap

Ainda sem cobertura: **Timesketch** (timeline de incidente) e **case management** (ver TheHive abaixo).
Censys, urlscan.io e MITRE ATT&CK deixaram de ser gap. Note que o Censys só usa endpoints de asset lookup
direto (host/webproperty/certificate) — busca livre (`/search/query`) exige organization ID de plano pago
e não está implementada.

Avaliados e não integrados ainda (ver pesquisa completa no histórico do projeto):

- **TheHive + Cortex** ([TheHiveMCP](https://github.com/StrangeBeeCorp/TheHiveMCP), oficial) — case
  management com SLA/atribuição de analista, complementar ao MISP (que só correlaciona IOC). Exige subir
  infra própria (como fizemos com `misp-docker`) — decisão pendente com o usuário.
- **OpenCTI** — agora tem MCP nativo embutido; se um dia subirmos OpenCTI, usar o nativo em vez de wrapper
  de terceiro. Infra pesada (Elastic+Redis+RabbitMQ+Minio).
- **DomainTools MCP** (oficial, GA) — resolveria passive DNS com fonte mais robusta que SecurityTrails, mas
  é assinatura paga enterprise.
- **[malware-analysis-claude-skills](https://github.com/gl0bal01/malware-analysis-claude-skills)** — skills
  de análise dinâmica de malware offline (REMnux/FlareVM), complementaria o fluxo de hash.
- **[cve-mcp-server](https://github.com/mukul975/cve-mcp-server)** — sobrepõe bastante com Shodan/VT já
  configurados; só valeria pelo EPSS/KEV consolidado que faltam.

## Segurança

- `.env` está no `.gitignore` — nunca commitar chaves reais.
- Se este diretório for versionado no futuro (`git init`), rode `git status` antes do primeiro commit e
  confira que `.env` não está sendo adicionado.
- Qualquer chave colada em uma sessão de chat deve ser considerada potencialmente exposta em logs — para
  chaves com alto raio de impacto (ex: token de GitHub com escopos amplos), considere rotacionar.
