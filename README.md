# CTI — harness de threat intelligence e threat hunting

Ambiente para agentes (Claude Code e Codex) investigarem IOCs, phishing e typosquatting de marca, exposição em vazamentos e infraestrutura adversária. Os achados são correlacionados no MISP e entregues como relatório com evidência.

- **Instruções do agente:** [`AGENTS.md`](AGENTS.md) (o `CLAUDE.md` importa esse arquivo)
- **Arquitetura, MCPs, variáveis, troubleshooting:** [`docs/AMBIENTE.md`](docs/AMBIENTE.md)
- **Gaps e decisões do harness:** [`docs/ROADMAP.md`](docs/ROADMAP.md)
- **Casos:** [`cases/INDEX.md`](cases/INDEX.md)

## Estrutura

```
.
├── AGENTS.md / CLAUDE.md        instruções do agente: rotina, fluxo de caso, regras de engajamento
├── .agents/skills/              skills (fonte única); .claude/skills -> ../.agents/skills
├── .mcp.json                    MCP servers do Claude Code (só ${VAR}, sem segredo)
├── .claude/settings.json        guardrails versionados: permissões do MISP/urlscan e hooks
├── .claude/hooks/               SessionStart (casos abertos) e PreToolUse (urlscan privado)
├── .codex/config.example.toml   modelo do config do Codex (o real é local)
├── .env.example                 modelo das credenciais (o .env real é local)
├── cases/                       um diretório por caso: AAAA-MM-DD-slug/
├── templates/case/              case.md, evidence-log.md, iocs.csv, relatorio.md
├── scripts/                     setup.sh · doctor.sh · cases.py · with-env.sh
├── knowledge/dorks-corpus/      corpus bruto que gera o catálogo do google-dorking
├── vendor/                      MCPs e bases de terceiros (misp-mcp com patch local)
└── docs/                        AMBIENTE.md · ROADMAP.md · references.md · research/
```

Fora do git: `.env`, `.claude/settings.local.json`, `.codex/config.toml`, `refs/` (clones de referência de 3,4 GB, listados em `docs/references.md`).

## Setup

```bash
cp .env.example .env                              # preencha as chaves
cp .codex/config.example.toml .codex/config.toml  # se usar Codex
bash scripts/setup.sh                             # clona e builda shodan-mcp e misp-mcp
bash scripts/doctor.sh                            # tem que terminar em "doctor: OK"
scripts/with-env.sh claude                        # ou: scripts/with-env.sh codex
```

No Claude Code, `/mcp` mostra os servidores ativos.

## Uso

Peça em linguagem natural. O agente abre ou retoma um caso e escolhe a skill:

- "Investiga o domínio pagbank-seguro.com, parece phishing"
- "Roda uma varredura de typosquatting em nossobanco.com.br"
- "Audita o que o Google indexou de empresa.com.br"
- "Retoma o caso 2026-11-26-artex-ips"

| Skill | Para |
|---|---|
| `cti-investigation` | Enriquecer IOC, brand protection, ator ou campanha, registro no MISP |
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
- os 40 testes do `dorkctl`

Rode antes de dar por pronta qualquer mudança no harness.
