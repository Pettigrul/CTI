# CTI — harness de threat intelligence e threat hunting

Ambiente para agentes (Claude Code, Codex, pi e agy) investigarem IOCs, phishing e typosquatting de marca, exposição em vazamentos e infraestrutura adversária. Os achados ficam no ledger de cada caso, são correlacionados entre casos e entregues como relatório com evidência.

- **Instruções do agente:** [`AGENTS.md`](AGENTS.md) (o `CLAUDE.md` importa esse arquivo)
- **Arquitetura, MCPs, variáveis, troubleshooting:** [`docs/AMBIENTE.md`](docs/AMBIENTE.md)
- **Casos:** [`cases/INDEX.md`](cases/INDEX.md)

## Estrutura

```
.
├── AGENTS.md / CLAUDE.md        instruções do agente: rotina, fluxo de caso, regras de engajamento
├── .agents/skills/              skills (fonte única); .claude/skills -> ../.agents/skills
├── .mcp.json                    FONTE ÚNICA dos MCP servers (só ${VAR}, sem segredo)
├── scripts/policy.json          FONTE ÚNICA dos guardrails de MCP
├── .claude/settings.json        Claude Code: permissions (geradas) + hooks
├── .codex/config.example.toml   Codex (gerado; o config.toml real é local)
├── .pi/                         pi: mcp.json (gerado) + extensions/cti-guardrails.ts
├── .agents/plugins/cti/         agy: plugin de workspace (mcp_config.json gerado + hooks.json)
├── .env.example                 modelo das credenciais (o .env real é local)
├── cases/                       um diretório por caso: AAAA-MM-DD-slug/
├── templates/case/              case.md, evidence-log.md, iocs.csv, relatorio.md
├── scripts/                     cases.py · motorctl · fonte · detctl · kbctl · avaliar.py · doctor.sh · with-env.sh · sync-agents.py · guard.py
├── knowledge/                   curado/ (vocabulário, técnicas, mapas, cartões) · catalogo/ (ATT&CK, OSINT) · dorks-corpus/
├── evals/                       cenários sintéticos com gabarito e demo.sh
├── tests/                       suíte do harness (rodada pelo doctor)
├── vendor/                      MCPs e bases de terceiros
└── docs/AMBIENTE.md             arquitetura, MCPs, variáveis, troubleshooting
```

Fora do git: `.env`, `.claude/settings.local.json`, `.codex/config.toml`, `refs/` (clones de referência locais).

## Setup

```bash
cp .env.example .env                              # preencha as chaves
cp .codex/config.example.toml .codex/config.toml  # se usar Codex
bash scripts/setup.sh                             # builda o shodan-mcp e instala gti-mcp e dnstwist
bash scripts/doctor.sh                            # tem que terminar em "doctor: OK"
scripts/with-env.sh claude                        # ou: codex | pi | agy
```

Na primeira sessão do pi e do agy, aceite a confiança no projeto (o pi ignora `.pi/` sem ela). `/mcp` mostra os servidores ativos nos quatro agentes. O suporte de cada agente está em [`docs/AMBIENTE.md` §8](docs/AMBIENTE.md#8-agentes-suportados).

Para mudar um MCP ou um guardrail, edite `.mcp.json` ou `scripts/policy.json` e rode `python3 scripts/sync-agents.py`.

## Uso

Peça em linguagem natural. O agente abre ou retoma um caso e escolhe a skill:

- "Investiga o domínio pagbank-seguro.com, parece phishing"
- "Roda uma varredura de typosquatting em nossobanco.com.br"
- "Audita o que o Google indexou de empresa.com.br"
- "Retoma o caso 2026-11-26-artex-ips"

| Skill | Para |
|---|---|
| `cti-investigation` | Enriquecer IOC, brand protection, ator ou campanha, exportar indicadores validados |
| `dork-exposure-audit` | Exposição de ativos próprios na web indexada |
| `dork-threat-hunt` | Phishing, kits, apps falsos, IOC ou ator em fontes abertas |
| `google-dorking` | Operadores, catálogo de 19 mil dorks, CLI `dorkctl` |
| `osint-investigation` | Pessoa, username, empresa, foto, cripto, análise estruturada |

## Verificação

`bash scripts/doctor.sh` confere:

- ferramentas instaladas
- segredos fora do git e nenhuma chave do `.env` em arquivo versionável
- symlink e frontmatter das skills
- caminhos do `.mcp.json`
- estrutura dos casos (`cases.py check`)
- os 40 testes do `dorkctl` e os cenários da extensão do pi
- configs dos agentes em dia com as fontes, gate do urlscan e `agy plugin validate`

Rode antes de dar por pronta qualquer mudança no harness.
