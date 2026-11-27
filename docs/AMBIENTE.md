# Ambiente CTI — documentação completa

Este documento explica **como as peças se encaixam** (arquitetura, ciclo de vida de uma
investigação, cada MCP server, variáveis de ambiente) e **por que o projeto foi montado
do jeito que foi** (escopo local ao projeto, não global). Para o passo a passo de setup,
veja [`README.md`](../README.md). Para o *runbook* de investigação (o que chamar em que
ordem), veja [`SKILL.md`](../.agents/skills/cti-investigation/SKILL.md).

## 1. Visão geral

```
                         ┌─────────────────────────────┐
                         │   Claude Code (este projeto) │
                         └──────────────┬───────────────┘
                                        │ lê ao abrir a pasta
              ┌─────────────────────────┼─────────────────────────┐
              ▼                                                   ▼
   .agents/skills/cti-investigation/                        .mcp.json
        SKILL.md (instruções)                    (lista de MCP servers do projeto)
              │                                                   │
              │ quando o pedido do usuário bate                   │ Claude Code sobe um
              │ com a descrição da skill                          │ processo por servidor
              ▼                                                   ▼
   instruções carregadas no contexto      virustotal · gti · shodan · misp · dnstwist
   (qual tool chamar, em que ordem,       cti-extra (custom) · darknet (66 tools/16 fontes)
   quando gravar no MISP, como reportar)              │
              │                                       │ cada um fala MCP (JSON-RPC)
              └──────────────┬────────────────────────┘   via stdio com o Claude Code
                              ▼
                 Claude chama mcp__<server>__<tool>
                              │
                              ▼
              servidor MCP faz a chamada HTTP real
              (VirusTotal, Shodan, Censys, urlscan.io,
               WhoisXMLAPI, ThreatFox, HIBP, MISP, ...)
                              │
                              ▼
              resposta volta, Claude correlaciona os
              achados de várias fontes e sintetiza
                              │
                              ▼
              relatório estruturado para o usuário +
              (opcional) grava IOCs como evento no MISP
```

Duas peças fazem o trabalho, com papéis diferentes:

- **MCP servers** = as *mãos* — cada um sabe falar com uma API externa específica e
  expõe isso como "tools" que o Claude pode chamar (`mcp__virustotal__get_domain_report`,
  `mcp__cti-extra__whois_lookup`, etc). Sem instrução nenhuma sobre *quando* usar cada
  tool — só a capacidade de executá-la.
- **Skill** (`SKILL.md`) = o *cérebro do procedimento* — texto que ensina em que ordem
  chamar as tools pra cada tipo de investigação, quando parar, quando gravar no MISP, e
  como formatar o relatório final. Só é carregada quando o pedido do usuário bate com a
  `description` do frontmatter da skill.

## 2. Ciclo de vida de uma investigação (exemplo concreto)

Pedido: *"investiga esse domínio, parece phishing: pagbank-seguro.com.br"*

1. Claude Code compara o pedido com as descrições de skills disponíveis. A descrição de
   `cti-investigation` menciona "phishing", "domínio suspeito" → a skill é carregada.
2. A skill diz: comece pelo MISP (já foi visto?), depois VT/GTI, depois WHOIS, Shodan,
   fontes do `darknet`, e se parecer lookalike de marca, entre no fluxo de brand
   protection (`dnstwist` + Censys + urlscan).
3. Claude vai chamando as tools na ordem sugerida — `mcp__misp__search_by_tags`,
   `mcp__virustotal__get_domain_report`, `mcp__cti-extra__whois_lookup`,
   `mcp__dnstwist__fuzz_domain` (se for candidato a typosquat), etc.
4. Cada tool retorna JSON; Claude extrai o que importa (não despeja o JSON bruto).
5. Se o achado for confirmado, Claude oferece registrar no MISP (cria evento + atributos
   com tags e fonte de cada IOC).
6. Entrega o relatório: resumo executivo, tabela de IOCs, achados, lacunas (fontes sem
   key configurada), ações recomendadas.

## 3. Inventário de MCP servers

| Servidor | O que faz | Como roda | Precisa de |
|---|---|---|---|
| `virustotal` | Relatórios de hash/URL/IP/domínio + relações (VT corpus) | `npx -y @burtthecoder/mcp-virustotal` | `VIRUSTOTAL_API_KEY` |
| `gti` | Google Threat Intelligence — mesmos dados + threat actors/campanhas do GTI | `uvx gti_mcp` | `VT_APIKEY` (mesma chave do VT) |
| `shodan` | Infra exposta, portas, banners, CVE/KEV/EPSS | `node vendor/shodan-mcp-server/build/index.js` (clonado por `setup.sh`) | `SHODAN_API_KEY` |
| `misp` | Consulta/criação de eventos e atributos — fonte de verdade do caso | `uv --directory vendor/misp-mcp/server/ run --python 3.12 server.py` | `MISP_URL`, `MISP_KEY` (lidas de `vendor/misp-mcp/server/.env`) |
| `dnstwist` | Permutações de domínio (typosquatting/brand abuse) | `mcp-dnstwist` (binário global via npm) | Docker rodando + seu usuário no grupo `docker` |
| `cti-extra` | Censys (host/webproperty/certificate), urlscan.io (search/result/submit), WhoisXMLAPI | `uv --directory vendor/cti-extra-mcp run server.py` — custom, escrito pra este projeto | `CENSYS_API_KEY`, `URLSCAN_API_KEY`, `WHOISXMLAPI_KEY` |
| `mitreattack` | MITRE ATT&CK estruturado (técnicas/táticas/grupos/mitigações) — [Montimage/mitre-mcp](https://github.com/Montimage/mitre-mcp) | `uvx --with "mcp<2" mitre-mcp` | Nenhuma — baixa e cacheia os bundles STIX oficiais do MITRE no primeiro uso |
| `darknet` | 66 tools / 16 fontes: ThreatFox, URLhaus, MalwareBazaar, OTX, GreyNoise, AbuseIPDB, HIBP, ransomware.live, RansomLook, Tor, blockchain, Vulners, PhishTank, Hudson Rock, Hybrid Analysis, IntelligenceX | `npx -y darknet-mcp-server` | Nenhuma obrigatória — cada fonte paga é opcional e degrada com aviso claro |
| `osint` | 24 tools: DNS, RDAP, crt.sh, Wayback, InternetDB, ipinfo, GitHub — [frangelbarrera/osint-agent-skills](https://github.com/frangelbarrera/osint-agent-skills) | `node vendor/osint-agent-skills/tools/mcp-server.js` | Nenhuma obrigatória (lê `SHODAN_KEY`, `VT_API_KEY` etc., mapeadas no `.mcp.json`) |

Teste manual de um servidor (útil quando `/mcp` mostra falha de conexão): rode o mesmo
`command`/`args` do `.mcp.json` diretamente no shell com as env vars exportadas. Se ele
morrer sozinho ou lançar exceção antes de "ficar esperando", o erro aparece no stderr.

## 4. Variáveis de ambiente

| Variável | Consumida por | Onde configurar |
|---|---|---|
| `VIRUSTOTAL_API_KEY` | `virustotal`, `gti` (como `VT_APIKEY`) | `.env` do projeto |
| `SHODAN_API_KEY`, `SHODAN_MCP_DIR` | `shodan` | `.env` do projeto |
| `MISP_URL`, `MISP_KEY`, `MISP_VERIFYCERT` | `misp` | **`vendor/misp-mcp/server/.env`** (o server lê daqui via `pydantic-settings`, não do `.env` do projeto — `scripts/setup.sh` já cria os dois em sincronia) |
| `CENSYS_API_KEY`, `URLSCAN_API_KEY`, `WHOISXMLAPI_KEY` | `cti-extra` | `.env` do projeto |
| `HIBP_API_KEY`, `INTELX_API_KEY`, `OTX_API_KEY`, `ABUSEIPDB_API_KEY`, `ABUSECH_AUTH_KEY`, `PULSEDIVE_API_KEY`, `HUDSONROCK_API_KEY`, `VULNERS_API_KEY`, `HYBRID_API_KEY`, `PHISHTANK_API_KEY`, `TOR_SOCKS_HOST`, `TOR_SOCKS_PORT` | `darknet` | `.env` do projeto — todas opcionais |
| `GITHUB_TOKEN`, `BEVIGIL_API_KEY`, `BUILTWITH_API_KEY`, `DNSDUMPSTER_API_KEY`, `FOFA_API_KEY`, `FULLHUNT_API_KEY`, `NETLAS_API_KEY`, `REDHUNTLABS_API_KEY`, `THREATBOOK_API_KEY`, `ZOOMEYE_API_KEY` | ninguém ainda | guardadas no `.env` para uma futura integração (ex: subfinder-style subdomain enum) — não fazem nada hoje |

`.mcp.json` nunca contém segredo nenhum — só `${VAR}`, que o Claude Code expande a
partir do ambiente do processo no momento em que sobe cada MCP server. Por isso é
seguro versionar o `.mcp.json` mesmo com o time
inteiro usando o mesmo arquivo.

## 5. Segurança

- Ficam fora do git (`.gitignore`): `.env*` (exceto `.env.example`), `**/.env`,
  `**/.secrets/`, `.claude/settings.local.json` e `.codex/config.toml`. O modelo sem
  segredos do Codex é `.codex/config.example.toml`.
- **Incidente de 2026-11-27:** o commit `d2e22b0` (já no GitHub) contém chaves reais
  nesses arquivos. Eles deixaram de ser rastreados, mas o histórico não foi reescrito.
  Rotacione as chaves (item H-1 de `docs/ROADMAP.md`).
- `scripts/doctor.sh` falha se um arquivo de segredo voltar a ser rastreado ou se o
  valor de alguma chave do `.env` aparecer em arquivo versionável (inclusive `cases/`).
- Guardrails de MCP: fonte única em `scripts/policy.json`, decididos por `scripts/guard.py`
  e aplicados em cada agente (ver §8). Tools destrutivas e de usuário do MISP são negadas.
  Escrita no MISP/GTI, `urlscan_submit`, Tor ativo, `wayback_save` e `scan_network_range`
  pedem aprovação. `urlscan_submit` com `visibility` diferente de `"private"` é bloqueado,
  porque uma submissão pública alertaria o operador da campanha.

## 6. Troubleshooting — casos reais já resolvidos neste projeto

**`misp` aparecia como "Connection closed"** — o `uv.lock` do `misp-mcp` trava
`pydantic-core==2.33.1`, que não tem wheel pré-compilada para Python 3.14 (o padrão
deste sistema); a build via Rust/maturin falhava e o processo morria antes de abrir o
stdio. Corrigido fixando o servidor em `--python 3.12` no `.mcp.json`. Se isso voltar a
acontecer com uma versão de Python ainda mais nova no futuro, o sintoma é o mesmo:
rode o comando do servidor manualmente no shell e veja se o erro é uma falha de build
(`maturin`/`cargo`) — se for, force uma versão de Python mais antiga com `--python`.

**`dnstwist` aparecia como "Connection closed"** — usuário foi adicionado ao grupo
`docker` (`getent group docker` já mostrava isso), mas a sessão de terminal atual foi
aberta *antes* dessa mudança, então `groups` ainda não refletia — `docker image pull`
falhava com "permission denied" e o processo saía. **Correção definitiva: feche e reabra
o terminal (ou faça logout/login) antes de abrir o Claude Code de novo** — não tem como
consertar isso de dentro da sessão atual, é um estado do SO, não do projeto.

**`mitre-mcp` (`mitreattack`) falharia do mesmo jeito que o `misp` se rodado com
`uvx mitre-mcp` puro** — o pacote não trava a versão do `mcp` no PyPI, então `uvx`
resolve a mais recente (`mcp` 2.x), que renomeou `FastMCP` para `MCPServer` e quebra o
import (`ModuleNotFoundError: No module named 'mcp.server.fastmcp'`). É o mesmo bug de
fundo do `misp`, causa diferente: lá era um lock travando uma versão *velha* demais pro
Python novo; aqui é a ausência de lock deixando resolver uma versão *nova* demais do
SDK. Corrigido fixando `uvx --with "mcp<2" mitre-mcp` no `.mcp.json`. **Regra geral daqui
pra frente:** qualquer MCP server Python novo que for adicionado, teste primeiro com
`uvx <pacote>` puro — se der esse erro de `fastmcp`/`MCPServer`, adicione
`--with "mcp<2"`.

**`misp` conectava e as ferramentas de leitura funcionavam, mas as de escrita mentiam
sobre o resultado** — achado ao verificar de ponta a ponta (não só "conecta", mas
"realmente grava"), rodando um cliente MCP de verdade contra o server (handshake +
`list_tools` + `call_tool`), como o Claude Code faria:

- `create_event` só montava um `MISPEvent()` em memória e devolvia o JSON dele — **nunca
  chamava `misp.add_event()`**. Resultado: "criava" um evento que não existia no MISP
  (confirmado batendo direto na API MISP depois — zero eventos).
- `add_attribute`, `create_object`, `publish_event`, `delete_attribute` tinham o mesmo
  padrão: carregavam o evento, mutavam um objeto `MISPEvent` local
  (`me.add_attribute(...)`, `me.publish()`, `attr.delete()`), e devolviam esse resultado
  local — sem chamar a API pra persistir. Um `add_attribute` "bem-sucedido" não aparecia
  em `get_event_by_id` nem em `search_by_attribute` logo depois.
- `delete_event`, `delete_object`, `delete_tag` iam na API de verdade, mas **ignoravam a
  resposta e sempre diziam "Deleted..."**, mesmo quando a API retornava erro
  (`{'saved': False, ...}`).
- `get_event_by_uuid` passava `metadata=True` pro `PyMISP.get_event()`, kwarg que essa
  versão do PyMISP (2.5.10) não aceita — `TypeError` toda vez que era chamado.

**Isso é um bug do próprio `misp-mcp` upstream, não da nossa configuração.** Corrigido
localmente em `vendor/misp-mcp/server/server.py` (comentários `# fix local:` marcam
exatamente onde) trocando as chamadas locais por métodos da API do PyMISP que realmente
persistem (`misp.add_event`, `misp.add_attribute`, `misp.add_object`, `misp.publish`,
`misp.delete_attribute`) e checando o `result` antes de reportar sucesso. Testado de
ponta a ponta depois do patch: criar evento → adicionar atributo → criar objeto
`domain-ip` → publicar → confirmar via `get_event_by_id`/`search_by_attribute` que tudo
realmente estava lá → deletar (limpeza). **Como `vendor/` é um clone git, um futuro
`git pull` no `misp-mcp` vai sobrescrever esse patch** — se isso acontecer, reaplique
usando este documento como referência, ou abra um PR pro upstream
([Eacus/misp-mcp](https://github.com/Eacus/misp-mcp)) com o fix.

Se outro servidor aparecer como falho, o procedimento de diagnóstico é sempre o mesmo:
pegue o `command` + `args` exatos do `.mcp.json`, exporte as env vars do `.env`, e rode
manualmente no shell — o erro real aparece no stderr em vez de ser resumido como
"Connection closed".

## 7. Escopos de configuração do Claude Code — local vs. global

Isso é a parte que vale entender bem, porque muda como você deveria montar *todo*
projeto daqui pra frente, não só este.

### Onde cada coisa pode morar

| Tipo | Escopo global (`~/.claude/`) | Escopo de projeto (`<projeto>/.claude/` ou `<projeto>/`) |
|---|---|---|
| Instruções (`CLAUDE.md`) | `~/.claude/CLAUDE.md` — carregado em **toda sessão, em qualquer pasta** | `<projeto>/CLAUDE.md` (commitado, time inteiro) ou `CLAUDE.local.md` (pessoal, gitignored) |
| Skills | `~/.claude/skills/<nome>/SKILL.md` — disponível em **todo projeto** | `<projeto>/.claude/skills/<nome>/SKILL.md` — só quando você está *dentro* dessa pasta |
| Agents | `~/.claude/agents/<nome>.md` — todo projeto | `<projeto>/.claude/agents/<nome>.md` — só nesse projeto |
| MCP servers | `claude mcp add --scope user ...` → vai pro seu `~/.claude.json`, disponível em tudo | `claude mcp add --scope project ...` → escreve em `<projeto>/.mcp.json` (o que fizemos aqui) — só nesse projeto, e é commitável/compartilhável com o time |
| MCP servers (pessoal, não-compartilhado) | — | `claude mcp add --scope local ...` (é o **default** se você não passar `--scope`) — fica salvo por fora do `.mcp.json`, não é commitado, específico dessa máquina+esse projeto |

Confirmado direto no `claude mcp add --help` deste ambiente: `-s, --scope <scope>`
aceita `local` (default), `user`, `project`.

Quando existe `.mcp.json` num repo que você não escreveu (ex: deu `git clone` em algo),
o Claude Code **não conecta automaticamente** — mostra como "⏸ Pending approval" até
você aprovar explicitamente (`claude mcp list` mostra isso). É uma trava de segurança:
ninguém consegue fazer seu Claude Code rodar um MCP server arbitrário só por você clonar
o repo deles.

### Por que **não** jogar tudo em `~/.claude/` (raiz/global)

O hábito de instalar tudo na raiz funciona, mas ele **soma** — cada skill e cada MCP
server global fica ativo em **toda sessão, em todo projeto**, mesmo os que não têm nada
a ver com aquilo. Efeitos concretos:

1. **Ruído de contexto.** Se `cti-investigation` fosse global, ela entraria em
   consideração toda vez que você mencionar "domínio" ou "phishing" em qualquer projeto
   — inclusive numa conversa sobre configuração de DNS de um app comum, sem relação com
   CTI.
2. **Custo de inicialização.** Todo MCP server global sobe (ou tenta subir) em **toda**
   sessão do Claude Code, em qualquer pasta. Sete processos (VT, GTI, Shodan, MISP,
   dnstwist, cti-extra, darknet) rodando quando você só queria editar um script Python
   não relacionado é desperdício de tempo de startup e, em alguns casos, de cota de API
   (alguns servers fazem uma chamada de validação da key ao subir).
3. **Superfície de segredo desnecessariamente ampla.** Sua `MISP_KEY` e as chaves de
   Censys/Shodan/etc só fazem sentido existir no ambiente de processos CTI. Se elas
   vivessem no seu `~/.claude.json` global, qualquer sessão do Claude Code — em
   qualquer repo, inclusive um projeto de terceiros que você só está explorando —
   teria esses servidores disponíveis e ativos.
4. **Não viaja com o projeto.** Um `.mcp.json` + `.claude/skills/` no projeto pode ser
   commitado e ir junto quando outra pessoa do time clona o repo — ela abre a pasta e já
   tem o mesmo ambiente CTI, sem precisar replicar configuração manual em `~/.claude/`.
   Configuração global nunca viaja — é presa à sua máquina.
5. **Blast radius de uma skill autônoma.** Skills e agents às vezes tomam ações (network
   calls, escrita em arquivo, chamadas a serviços externos). Uma skill projetada para
   contexto de CTI (ex: submeter uma URL pro urlscan.io) rodando sem querer dentro de um
   projeto onde isso não faz sentido é o tipo de coisa que escopo evita de origem.

### Quando global **faz** sentido

Nem tudo deveria ser project-scoped — a regra prática é: **"isso é sobre mim/como eu
trabalho, ou é sobre este projeto especificamente?"**

- `~/.claude/CLAUDE.md` — bom lugar pra preferências pessoais que valem em qualquer
  projeto (ex: "sempre responda em português", "prefiro commits pequenos").
- MCP server genuinamente pessoal e universal (ex: um MCP de calendário ou de notas
  suas) — faz sentido em `--scope user`.
- Skills realmente genéricas de fluxo de trabalho (ex: uma skill de "como eu gosto que
  PRs sejam descritas") — global é razoável.

Já qualquer coisa amarrada a um domínio de trabalho específico — CTI, um stack de um
cliente, credenciais de um sistema particular — deveria ser `project` (se o time todo
usa) ou `local` (se é só seu, nesse projeto, e você não quer commitar).

### Recomendação prática para você

Dado o costume de instalar tudo na raiz: vale uma auditoria do que está hoje em
`~/.claude/skills/`, `~/.claude/agents/` e no `mcpServers` do `~/.claude.json` — qualquer
coisa ali que só faz sentido pra um projeto específico (não pra "todo trabalho que você
faz") é candidata a virar `project`-scoped, do jeito que fizemos aqui. Se quiser, eu
faço essa auditoria com você depois.

## 8. Agentes suportados

Todos leem `AGENTS.md` e as skills de `.agents/skills/`. Inicie qualquer um com
`scripts/with-env.sh <agente>`: ele carrega o `.env` e `scripts/env-aliases.sh`
(nomes que alguns MCPs esperam, como `VT_APIKEY`, e valores padrão). O pi não expande
`${VAR:-padrão}` (passa o texto literal) e não conecta o servidor cujo `${VAR}` em `env` ou `headers`
está vazio; os outros servidores conectam. O agy não expande nenhum `${VAR}` do ambiente, só
`${PLUGIN_ROOT}` e `${PLUGIN_DATA}`, e o servidor stdio herda o ambiente inteiro. Por isso as configs
deles não passam chaves: os servidores herdam o ambiente do agente.

**Onde cada regra mora** (decisão [#29](https://github.com/Pettigrul/CTI/issues/29), ADR 0005): o `deny`
vem da config nativa de cada runtime, nunca só do hook; o `urlscan_submit` só aceita `private` no
próprio servidor; o hook (`guard.py`) é reforço e pedido de aprovação, e **falha fechado** em erro de
entrada ou de política. O Claude Code roda o hook em todo `mcp__.*` com `onFailure: "block"`. O Codex e o
agy ignoram falha de hook, por isso não dependem dele para negar.

| Agente | Instruções | MCP (gerado) | Guardrails | Início de sessão |
|---|---|---|---|---|
| Claude Code | `CLAUDE.md` → `@AGENTS.md` | `.mcp.json` (fonte) | `permissions` em `.claude/settings.json` + hook PreToolUse `guard.py` | hook SessionStart |
| Codex | `AGENTS.md` | `.codex/config.example.toml` → copie para `.codex/config.toml` | `disabled_tools` (deny) + `approval_mode = "prompt"` nas tools de `ask` | — (o agente roda `cases.py status`) |
| pi | `AGENTS.md` | `.pi/mcp.json` (tools negadas ficam `hidden`) | `.pi/extensions/cti-guardrails.ts` → `guard.py`; bloqueia `.env` | extensão injeta `cases.py status` |
| agy | `AGENTS.md` | `.agents/plugins/cti/mcp_config.json` (tools negadas em `disabledTools`) | `.agents/plugins/cti/hooks.json` → `${PLUGIN_ROOT}/../../../scripts/guard.py --format agy` | hook SessionStart |

Projetos precisam de confiança explícita: no pi, abra `pi` na raiz e aceite o trust (sem isso,
`.pi/` é ignorado); no agy, confie no workspace na primeira sessão. Para mudar servidores ou
guardrails, edite `.mcp.json` / `scripts/policy.json` e rode `python3 scripts/sync-agents.py`.
`doctor.sh` falha se algum arquivo gerado estiver desatualizado.
