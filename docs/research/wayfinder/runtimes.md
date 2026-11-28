# Capacidades dos 4 runtimes: subagentes, paralelismo, hooks e credenciais

Ticket de pesquisa do mapa `wayfinder` (#1): issue #4, slug `runtimes`. Data: 2026-11-27. Versões instaladas e lidas: Claude Code 2.1.332, Codex CLI 0.172.0 (tag `rust-v0.172.0`, commit `3d86e43b`), pi (`@earendil-works/pi-coding-agent`) 1.4.0, agy (`antigravity-cli`) 1.5.17.

Método: só leitura estática. Fontes: documentação oficial, código-fonte do Codex na tag, pacote npm do pi instalado e `strings` do binário do agy. Nenhum runtime foi executado e nenhum hook foi testado em sessão real. Não houve consulta a ambiente real nem leitura de `.env` ou de arquivos de chave.

## Pergunta

Claude Code, Codex, pi e agy suportam:

- subagente com contexto isolado;
- execução paralela;
- hook equivalente ao PreToolUse, com falha fechada;
- restrição de Bash, WebFetch e WebSearch;
- credenciais por servidor MCP?

Para cada runtime, o que é nativo, o que é contornável (processo separado, wrapper) e o que não existe.

## Já coberto pela pesquisa anterior

Os itens abaixo já estão na pesquisa anterior. Aqui só são citados, e as correções estão em Achados.

- **Claude Code** (`th-harness-evolution/topics/T8-security-governance.md`, R11-11):
  - precedência deny → ask → allow, e "PreToolUse hook decisions don't bypass permission rules";
  - regra de Bash contornável por caminho ou por `sh -c`, e WebFetch negado não impede `curl`;
  - o sandbox cobre só o shell, e MCP e hooks rodam fora dele;
  - `sandbox.credentials` e `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB`;
  - `onFailure: "block"`;
  - hooks também rodam em subagentes.
- **Codex** (T8 R11-12): `enabled_tools`/`disabled_tools`, `approval_mode`, `sandbox_mode`, `shell_environment_policy` e hooks PreToolUse sob `features.hooks`.
- **Lacunas do harness** (T8 §1.3):
  - L-1: Bash, WebFetch e WebSearch ficam fora do gate nos 4 agentes;
  - L-2: o hook do Claude falha aberto, porque `sync-agents.py` não declara `onFailure`;
  - L-3: `with-env.sh` exporta o `.env` inteiro;
  - L-9: o Codex não tem "ask" por tool, e a semântica de `approve` não estava documentada.
- **Matriz de portabilidade** (`08-agents-skills.md` §4): subagente isolado "não verificado" no Codex, no pi e no agy; o hook do Codex marcado como "não". Este documento substitui essa linha.
- **Questões abertas:** Q-15 (revisor isolado), Q-16 (gate de Bash e Web) e Q-17 (credenciais por servidor), em `05-open-questions.md`.

## Achados

### Resumo

| Capacidade | Claude Code | Codex 0.172 | pi 1.4 | agy 1.5.17 |
|---|---|---|---|---|
| Subagente com contexto isolado | nativo; tools, MCP, hooks e modo por agente | nativo; **sem** tools, MCP ou sandbox próprios | não nativo; extensão de exemplo com processo `pi` filho | nativo; tools, MCP e política de comando por agente |
| Execução paralela | nativa (20 simultâneos) | nativa (6 threads no V1) | tool calls paralelas nativas; subagentes via exemplo (4 simultâneos) | nativa |
| PreToolUse cobre shell e MCP | sim, inclusive `WebFetch` e `WebSearch` | shell, `apply_patch` e MCP; **não** `web_search` | todas as tools, inclusive MCP | `run_command`, `mcp_tool`, `read_url_content`, `search_web`… |
| Falha do hook | aberta por padrão; **fechada com `onFailure: "block"`** | **aberta, sem opção** | **fechada** (exceção bloqueia) | **aberta** ("failing open") |
| Restrição de Bash e Web | regras + sandbox de rede | execpolicy `.rules` + sandbox + `web_search = "disabled"` | só `--tools` e extensão; sem web nativa; sem sandbox | `permissions` (`command`, `read_url`) + sandbox |
| MCP stdio herda o ambiente inteiro | sim, salvo `CLAUDE_CODE_MCP_ALLOWLIST_ENV=1` | **não**: base mínima + `env_vars` | sim, sempre | sim |
| `${VAR}` na config de MCP | sim, também `${VAR:-padrão}` | não (`env_vars` repassa nomes) | só `${VAR}` em `env`/`headers` | não (só `${PLUGIN_ROOT}`, `${PLUGIN_DATA}`) |

### Claude Code

**Subagente isolado (nativo).**
- `[DOC]` "Each subagent starts with a fresh, isolated context window. It doesn't see your conversation history". A exceção é o *fork*, que herda a conversa. Fonte: https://code.claude.com/docs/en/sub-agents
- `[DOC]` O frontmatter de `.claude/agents/<nome>.md` aceita:
  - `tools` (allowlist) e `disallowedTools`, inclusive servidor inteiro como `mcp__github__*`;
  - `mcpServers`, que define servidores inline só para aquele subagente;
  - `permissionMode`, `hooks` (só enquanto o subagente roda), `omitClaudeMd` e `isolation: worktree`.

  "For security reasons, plugin subagents don't support the `hooks`, `mcpServers`, or `permissionMode` frontmatter fields." Fonte: a mesma.
- `[DOC]` `permissionMode` do pai prevalece: em `bypassPermissions`, `acceptEdits` ou auto mode, o subagente roda no mesmo modo. Fonte: a mesma.
- `[DOC]` Um servidor MCP inline de um agente em `.claude/agents/` só carrega depois do trust da pasta ("Before v2.1.238, Claude Code loaded these servers without checking trust"). Fonte: a mesma, §"Trust required for inline MCP servers".
- `[DOC]` Processo separado: `claude -p` com `--agents`, `--allowedTools`/`--disallowedTools` e `--strict-mcp-config`. Em `-p`, os servidores de projeto carregam sem pedir aprovação. Fonte: https://code.claude.com/docs/en/mcp

**Paralelismo (nativo).**
- `[DOC]` "Background subagents run concurrently". O limite é 20 simultâneos (`CLAUDE_CODE_MAX_CONCURRENT_SUBAGENTS`). O aninhamento vai até 3 níveis (`CLAUDE_CODE_MAX_SUBAGENT_SPAWN_DEPTH`; `1` desliga). Fontes: sub-agents e https://code.claude.com/docs/en/env-vars
- `[DOC]` Um subagente em background mantém Bash, WebFetch, WebSearch e todas as tools MCP. A aprovação de tool que precisa de permissão sobe para a sessão principal. Fonte: sub-agents, §"Tools, permissions, and results of background subagents".

**Hook PreToolUse (nativo, fail-open por padrão, fail-closed opcional).**
- `[DOC]` O PreToolUse casa com "built-in tools such as `Bash`, … `Agent`, `Workflow`, `WebFetch`, `WebSearch` … and any MCP tool names". Fonte: https://code.claude.com/docs/en/hooks
- `[DOC]` "On most events, when a hook fails or times out, Claude Code still carries out the action. A policy hook with a wrong path or a crashing script then lets everything through. To block the action instead, set `"onFailure": "block"`". Isso exige v2.1.295+ (a versão instalada é 2.1.332). Contam como falha:
  - exit diferente de 0 e de 2;
  - timeout (o padrão é 600 s);
  - JSON inválido;
  - script que não inicia.

  Fonte: a mesma, §"Block the action when a hook fails". Confirma L-2 e a solução de T8 §1.4.
- `[DOC]` Decisões: `allow`, `deny`, `ask` e `defer`. `defer` só existe em `-p`. `updatedInput` reescreve a entrada, e as regras de permissão são avaliadas sobre a entrada reescrita. Fonte: a mesma.
- `[DOC]` Hooks de settings, managed e plugins "also run inside subagents". Fonte: a mesma.

**Restrição de Bash e Web.** Já coberta por R11-11. Delta:
- `[DOC]` `WebFetch(domain:…)` também alimenta a allowlist de rede do sandbox; o `deny` simples `WebFetch` não alimenta. Fonte: https://code.claude.com/docs/en/permissions
- `[DOC]` `Agent(nome)` controla quais subagentes podem ser usados. Fonte: a mesma.

**Credenciais por servidor MCP.**
- `[DOC]` `.mcp.json` expande `${VAR}` e `${VAR:-padrão}` em `command`, `args`, `env`, `url` e `headers`. Uma variável ausente fica como texto literal e gera um aviso. Fonte: https://code.claude.com/docs/en/mcp
- `[DOC]` **Achado novo:** `CLAUDE_CODE_MCP_ALLOWLIST_ENV=1` faz o Claude Code "spawn stdio MCP servers with only a safe baseline environment plus the server's configured `env`, instead of inheriting your shell environment". Fonte: https://code.claude.com/docs/en/env-vars
- `[INFERÊNCIA]` A frase da doc implica que, sem essa variável, o servidor stdio herda o ambiente inteiro. Com ela, o `env` que o `.mcp.json` do harness já declara por servidor passa a ser o único canal de chave. Isso resolve L-3 para os MCPs no Claude Code sem wrapper.
- `[DOC]` `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1` remove credenciais (por nome ou forma do valor) do ambiente de "Bash commands, hooks, and stdio MCP servers". `GITHUB_TOKEN` e as variáveis de proxy ficam. Fonte: env-vars, §"What the subprocess environment scrub removes".
- `[INFERÊNCIA]` Cuidado: o scrub também removeria as chaves que os MCPs precisam receber pelo `env`. Para o harness, o par certo parece ser `MCP_ALLOWLIST_ENV` para os MCPs mais `sandbox.credentials` para o Bash. Isso precisa de teste.

### Codex CLI 0.172

Links de código: P = `https://github.com/openai/codex/blob/3d86e43b075adeba2193ec5c22ac92f55afd82e6/codex-rs/`.

**Subagente isolado (nativo, mas herda a autoridade do pai).**
- `[FATO]` As tools são `spawn_agent`, `send_input`, `wait_agent`, `resume_agent` e `close_agent`. Com `fork_turns="none"` (V2), o filho começa sem o contexto do pai: "will not pass any surrounding context". Fonte: P`core/src/tools/handlers/multi_agents_spec.rs`
- `[FATO]` Os papéis ficam em `[agents.<nome>]` ou em `<config>/agents/*.toml`. Eles mudam só instruções, modelo, personalidade e service tier, e podem desligar features (`shell_tool`, `apps`, `plugins`…). O código diz: "Roles may customize the child or reduce its capabilities, but never replace the parent session's authority." Fonte: P`core/src/agent/role.rs#L1-L4`
- `[FATO]` O filho herda do pai `approval_policy`, o perfil de sandbox e o cwd. Fonte: P`core/src/agent/child_config.rs#L115-L218`
- `[DOC]` "Other session settings, including `sandbox_mode`, `approval_policy`, `model_provider`, and `mcp_servers`, don't override the parent configuration when placed in a custom agent file". Também: "they don't create a separate read-only sandbox". Fonte: https://learn.chatgpt.com/docs/agent-configuration/subagents.md
- `[INFERÊNCIA]` Um subagente com MCP ou sandbox próprios não existe. O contorno é um processo separado.
- `[FATO]` Opções do processo separado `codex exec`:
  - `-s/--sandbox`, `-c chave=valor` e `-p/--profile`;
  - `--json`, `--output-schema FILE` e `-o`;
  - `--ephemeral` e `--ignore-user-config`.

  O padrão é `approval_policy=never`. Fontes: P`exec/src/cli.rs#L38-L100` e P`exec/src/lib.rs#L645`

**Paralelismo (nativo).**
- `[FATO]` O limite padrão é 6 threads (`DEFAULT_AGENT_MAX_THREADS`, V1) ou 4 (V2). `max_depth` vale 1. O `multi_agent` está *Deprecated* e ligado por padrão; o `multi_agent_v2` está *Stable* e desligado. Fontes: P`core/src/config/mod.rs#L279-L289` e P`features/src/lib.rs#L1712-L1722`
- `[FATO]` Uma tool MCP só roda em paralelo se tiver `readOnlyHint` ou se o servidor declarar `supports_parallel_tool_calls = true`. Fonte: P`core/src/tools/handlers/mcp.rs#L187-L195`

**Hook PreToolUse (nativo e estável, fail-open sem opção).** Isto corrige `08` §4 ("não").
- `[FATO]` `features.hooks` está `Stage::Stable` e `default_enabled: true`. Fonte: P`features/src/lib.rs#L1578-L1582`
- `[DOC]` Locais dos hooks: `/etc/codex/hooks.json`, `$CODEX_HOME/hooks.json`, `.codex/hooks.json` (projeto confiável) ou `[hooks]` inline no `config.toml`. Fonte: https://learn.chatgpt.com/docs/hooks
- `[FATO]` O hook intercepta:
  - o shell, sob o nome `Bash`;
  - `apply_patch` (aliases `Write`/`Edit`);
  - as tools MCP (`mcp__<srv>__<tool>`);
  - `spawn_agent` (alias `Agent`).

  Para bloquear: exit 2 com motivo no stderr, ou `permissionDecision: "deny"` em JSON. Fontes: P`core/src/tools/hook_names.rs` e P`hooks/src/events/pre_tool_use.rs#L180-L290`
- `[DOC]` Fica de fora: "Hosted tools, such as `WebSearch`". Fonte: https://learn.chatgpt.com/docs/hooks
- `[FATO]` + `[DOC]` Fail-open. Contam como falha que não bloqueia (`should_block` fica falso):
  - erro, timeout ou exit diferente de 0 e de 2;
  - exit 2 sem stderr;
  - JSON inválido.

  A doc diz: "A `PreToolUse` error, timeout, or malformed response can let the tool run". O agente pesquisador não achou opção de fail-closed no código. Fonte: P`hooks/src/events/pre_tool_use.rs#L205-L285`
- `[FATO]` Um hook de projeto só carrega depois de confiado com `/hooks`. Um hook não confiado ou modificado é pulado sem aviso de bloqueio, o que é outro fail-open. O hash cobre a declaração (evento, matcher, comando), não o conteúdo do script. Fonte: P`hooks/src/engine/discovery.rs#L928-L1028`
- `[DOC]` Os hooks rodam em subagentes, com `agent_id` e `agent_type` no payload. Fonte: https://learn.chatgpt.com/docs/hooks

**Restrição de shell e web.**
- `[FATO]` `web_search` aceita `disabled`, `cached` (padrão), `indexed` ou `live`. A busca é uma tool hospedada pela OpenAI (`search`, `open_page`, `find_in_page`), e `disabled` a remove. Não existe tool local de web fetch. Fontes: P`protocol/src/config_types.rs#L376` e P`core/src/tools/hosted_spec.rs#L14-L19`
- `[FATO]` Regras execpolicy em Starlark (`<config>/rules/*.rules`): `prefix_rule(pattern, decision=allow|prompt|forbidden)`. Valem só para o shell. Fonte: P`execpolicy/README.md`
- `[FATO]` Para rede por domínio existe `[permissions.<perfil>.network]`, mas a feature `network_proxy` é *Experimental*. Fonte: P`config/src/permissions_toml.rs#L256-L360`
- `[FATO]` + `[INFERÊNCIA]` Os servidores MCP stdio rodam fora do sandbox do Codex, então `network_access=false` não os limita. Fontes: P`rmcp-client/src/stdio_server_launcher.rs#L472` e a ajuda do `--trust` em P`exec/src/cli.rs#L58`

**`approval_mode` (fecha L-9).**
- `[FATO]` Os quatro valores estão implementados:
  - `auto` decide pelas anotações da tool;
  - `prompt` sempre pede;
  - `writes` pede quando a tool não é readOnly;
  - `approve` **nunca pede** e passa por cima até de `approval_policy=never`.

  Fonte: P`core/src/mcp_tool_call.rs#L2908-L2919` (conferido no clone).
- `[INFERÊNCIA]` O `approval_mode = "approve"` que `sync-agents.py` gera para `misp.search_by_attribute` é **pré-aprovação**. Era o que T8 supunha como `[HIPÓTESE]`.
- `[FATO]` `approval_policy` não governa chamada MCP; quem governa é `approval_mode`. Com `never`, uma tool que exigiria aprovação é negada. Fonte: P`core/src/mcp_tool_call.rs#L1923-L1931`
- `[INFERÊNCIA]` O "ask" por tool existe no Codex (`approval_mode = "prompt"`). A afirmação "Codex não tem 'ask' por tool" em `docs/AMBIENTE.md` §8 está defasada.

**Credenciais por servidor MCP (nativo e já isolado).**
- `[FATO]` O processo do servidor stdio nasce com `env_clear()`. Ele recebe só:
  1. `DEFAULT_ENV_VARS` (HOME, LOGNAME, PATH, SHELL, USER, LANG, LC_ALL, TERM, TMPDIR, TZ…);
  2. os nomes listados em `env_vars`;
  3. as variáveis de CA;
  4. `env` literal.

  Depois disso, remove os tokens da própria OpenAI. Fontes: P`utils/pty/src/child_command.rs#L97-L101` e P`rmcp-client/src/utils.rs#L16-L58` (conferidos no clone).
- `[FATO]` Não há expansão `${VAR}` em `args` ou `env`. Para HTTP há `bearer_token_env_var` e `env_http_headers`. Fonte: P`rmcp-client/src/utils.rs#L101-L160`
- `[INFERÊNCIA]` Para os MCPs, L-3 já está fechada no Codex: `.codex/config.example.toml` usa `env_vars` por servidor. O resíduo está no shell: `[shell_environment_policy.set]` põe 11 chaves no ambiente de todo comando, e o `dorkctl` precisa só de `SERPER_API_KEY`.

### pi 1.4.0

PKG = pacote `@earendil-works/pi-coding-agent` instalado. O repositório oficial é github.com/earendil-works/pi.

**Subagente isolado (não nativo, contornável).**
- `[DOC]` "Pi ships with powerful defaults but skips features like sub-agents and plan mode." Fonte: `PKG/README.md:19` (conferido).
- `[FATO]` A extensão de exemplo `examples/extensions/subagent/index.ts`:
  - abre um processo `pi --mode json -p --no-session` com `--tools <lista>` e `--append-system-prompt`, o que dá contexto isolado (linhas 298-305);
  - chama `spawn` sem `env`, então o filho herda o ambiente inteiro (linha 344);
  - lê os agentes de `~/.pi/agent/agents`; agentes de projeto (`.pi/agents`) exigem confirmação.
- `[DOC]` O SDK `createAgentSession()` cria sessões no mesmo processo. Fonte: `PKG/docs/sdk.md`
- `[INFERÊNCIA]` + `[DOC]` Em `-p`, um projeto sem trust salvo (`~/.pi/agent/trust.json`) e sem `--approve` pula `.pi/extensions` e `.pi/mcp.json` (`PKG/docs/security.md:37-82`). Então o filho do exemplo pode rodar **sem guardrail, mas com bash**.

**Paralelismo.**
- `[FATO]` As tool calls paralelas são o padrão (`toolExecution ?? "parallel"`). Fontes: `pi-agent-core/dist/agent.js:147` e `PKG/docs/extensions.md:236`
- `[FATO]` O exemplo de subagente tem os modos single, parallel e chain, com `MAX_PARALLEL_TASKS = 8` e `MAX_CONCURRENCY = 4`. Fonte: `subagent/index.ts:34-35`

**Hook `tool_call` (nativo, fail-closed).**
- `[DOC]` "A `tool_call` handler failure blocks the tool as a fail-safe". Fonte: `PKG/docs/extensions.md:375` (conferido).
- `[FATO]` O hook cobre todas as tools, inclusive MCP e as chamadas aninhadas de codemode. Fontes: `PKG/docs/mcp.md:252` e `dist/core/agent-session.js:404`
- `[FATO]` Não há timeout em volta do handler, então um handler travado trava a tool em vez de liberá-la. Fonte: `dist/core/extensions/runner.js:962`
- `[FATO]` `pi.exec` não rejeita e devolve `killed:true` no timeout. A extensão do harness continua negando nesse caso, porque o `JSON.parse` falha. Fonte: `dist/core/exec.js:42-71`
- `[INFERÊNCIA]` Em `.pi/extensions/cti-guardrails.ts`, `bash` e `grep` não passam pelo guard. Um `cat .env` via bash não é bloqueado; só `read`, `edit` e `write` são. É o L-1, confirmado.

**Restrição de bash e web.**
- `[DOC]` Built-ins: `read`, `bash`, `edit`, `write`, `grep`, `find` e `ls`. Não há web fetch nem web search nativos. Restrição por `--tools`, `--exclude-tools` (alcança MCP), `--no-builtin-tools`, `--no-mcp` e `defaultTools` em settings. Fonte: `PKG/docs/cli.md:119-156`
- `[DOC]` Não há sistema de permissão nem sandbox nativo ("lack of a built-in sandbox"). Existem exemplos `permission-gate.ts` e `sandbox` (`@anthropic-ai/sandbox-runtime`, bubblewrap, só para o bash). Para isolar o processo inteiro, contêiner. Fontes: `PKG/docs/security.md:3,99` (conferido) e `PKG/docs/containerization.md`

**Credenciais por servidor MCP.**
- `[DOC]` Um servidor stdio aceita `command`, `args`, `env` e `cwd`. `${VAR}` ou `!comando` só são expandidos em `env` e `headers`; em `args`, só `~`. Fontes: `PKG/docs/mcp.md:62,81` e `dist/extensions/mcp/runtime.js:56-66`
- `[FATO]` O servidor stdio herda **todo** o `process.env` (`{ ...process.env, ...this.options.env }`). O transporte tem `inheritEnv: false`, mas a config de MCP do pi não o expõe. Fonte: `pi-mcp/dist/transports/stdio.js:75` (conferido). O grep por `inheritEnv` em `dist/extensions` e `docs` não encontrou nada.
- `[FATO]` **Correção de `docs/AMBIENTE.md` §8 e `sync-agents.py:48`.** `${VAR:-padrão}` não casa com o padrão de nome e é passado como texto literal, sem derrubar nada. O que recusa conectar o servidor é um `${VAR}` em `env`/`headers` com a variável vazia ou ausente; os demais servidores conectam. Fonte: `dist/core/resolve-config-value.js:9,44-50,72,199-217`

### agy 1.5.17

**Subagente isolado (nativo).**
- `[DOC]` `invoke_subagent` cria uma "concurrent session" que "does not inherit the parent's existing conversation history". Detalhes:
  - subagentes prontos: `research`, `browser` e `self`;
  - workspace `inherit`, `branch` (worktree) ou `share`;
  - aninhamento até 10 níveis.

  Fonte: https://antigravity.google/docs/subagents.md
- `[DOC]` Agentes custom ficam em `.agents/agents/<nome>.md` ou `<plugin>/agents/`. O frontmatter aceita `tools` (allowlist), `mcpServers`, `commandExecutionPolicy` (off/auto/eager/sandbox; o padrão é `sandbox`), `model` e `skills`. O subagente herda do pai os prefixos de comando permitidos, os escopos de leitura e escrita e o sandbox. Fonte: a mesma.
- `[DOC]` Um nome de tool errado em `tools` "may cause the subagent process to hang". Fonte: a mesma.
- `[DOC]` Modo headless: `agy -p` com `--output-format json|stream-json` e `--agent`. Uma ação que precisa de aprovação é "soft-denied: the run continues, exits `0`". Fonte: https://antigravity.google/docs/cli/headless.md
- `[EXTERNO]` As issues #76 e #318 de `google-antigravity/antigravity-cli` relatam `-p` sem stdout ou travado fora de TTY. Não foi verificado se valem na 1.5.17.

**Paralelismo (nativo).**
- `[DOC]` "A parent agent can invoke multiple subagents concurrently". Fonte: subagents.md
- `[FATO]` Segundo o changelog embutido no binário, `run_workflow` "fans work out to many subagents in parallel or in stages".

**Hook PreToolUse (nativo, fail-open).**
- `[DOC]` Eventos: SessionStart, PreToolUse, PostToolUse, PreInvocation, PostInvocation e Stop. O matcher é regex. Fonte: https://antigravity.google/docs/hooks.md
- `[DOC]` Decisões: `allow`, `deny`, `ask`, `force_ask` e `deny_unless_prior_grant`, mais `overwrite` (reescreve args). Fonte: a mesma.
- `[DOC]` Tools com nome que o matcher alcança: `run_command`, `read_url_content`, `search_web`, `view_file`, `write_to_file`, `invoke_subagent`… Fonte: a mesma.
- `[FATO]` O nome `mcp_tool` vem de `CORTEX_STEP_TYPE_MCP_TOOL`, e os args `ServerName`/`ToolName` batem com `guard.py:agy_identify`. Fonte: `strings /usr/bin/agy`
- `[DOC]` Falha: "Any non-zero exit code is logged as a hook execution error and ignored (failing open)". Fonte: https://antigravity.google/docs/build-plugins.md (conferido por `curl` e no binário).
- `[INFERÊNCIA]` O guard do harness responde sempre com exit 0 e JSON, então a decisão é respeitada quando o script roda. Mas um crash do Python, um caminho quebrado ou um timeout (padrão 30 s) liberam a tool.
- `[INFERÊNCIA]` `read_resource` e `list_resources` são outros tipos de passo e não casam com `mcp_tool`, então ler um recurso MCP escapa do guard.
- `[HIPÓTESE]` Os hooks de plugin rodam com cwd no diretório do `hooks.json` (`../../../scripts/guard.py`). Se o agy copiar o plugin do workspace para `~/.gemini/config/plugins/`, esse caminho quebra e o guard falha aberto. Não foi verificado.
- `[HIPÓTESE]` Não está documentado se os hooks disparam dentro de subagentes. Os indícios são indiretos: `hooks:` no frontmatter de agente, segundo o changelog.

**Restrição de terminal e web (nativa).**
- `[DOC]` As regras ficam em `permissions.{allow,ask,deny}` (Deny > Ask > Allow), em `~/.gemini/antigravity-cli/settings.json`. Alvos:
  - `command(prefixo|regex:…)`;
  - `read_url(domínio)`;
  - `execute_url(domínio)` (navegador);
  - `read_file`, `write_file` e `mcp(server/tool)`.

  `search_web` não tem regra própria; só o matcher de hook o alcança. Fonte: https://antigravity.google/docs/permissions.md
- `[DOC]` No Linux, o sandbox usa namespaces e roda sem rede por padrão. Os domínios de `read_url` viram a allowlist de saída. O sandbox cobre só o shell. Fonte: https://antigravity.google/docs/sandbox.md
- Pendente: não foi verificado se existe arquivo de permissões no nível do workspace.

**Credenciais por servidor MCP.**
- `[DOC]` Cada servidor tem `env` próprio, além de `headers`, `oauth` e `enabledTools`/`disabledTools`. `${X}` só é expandido se estiver declarado em `mcpServers.<srv>.variables`; nesse caso o plugin fica desabilitado até o usuário preencher um formulário. Fonte: https://antigravity.google/docs/mcp.md
- `[FATO]` A skill de migração embutida no binário diz: "Plugin MCP configs do **not** expand OS environment variables", e um `"X": "${X}"` é redundante porque "the server inherits `X` from the environment". Fonte: `strings /usr/bin/agy` (conferido).
- `[INFERÊNCIA]` **Correção de `docs/AMBIENTE.md` §8:** o agy não expande nenhum `${VAR}` do ambiente, não só a forma `${VAR:-padrão}`. O servidor stdio herda o ambiente inteiro (afirmado na skill embutida, não na doc web).

## Implicações para os tickets dependentes

Estas notas não decidem; dizem o que cada decisão passa a poder assumir.

**"Arquitetura de agentes: especialização, paralelismo, autocrítica e validação independente"**

- Um revisor ou validador com contexto limpo é nativo em Claude Code, Codex e agy. No pi, só por extensão ou processo `pi -p`.
- Um revisor **com menos autoridade** que o pai (sem rede, sem MCP de escrita) é nativo em Claude Code (`tools`, `disallowedTools`, `mcpServers`) e em agy (`tools`, `mcpServers`, `commandExecutionPolicy`). No Codex, o subagente nunca tem menos MCP nem sandbox mais estreito que o pai; seria preciso `codex exec` com `-s read-only` e `-c` (ou `--profile`). No pi, depende de `--tools` no processo filho.
- O paralelismo existe nos quatro, com tetos diferentes (Claude 20, Codex 6 ou 4, pi 4 no exemplo, agy sem teto documentado).
- Uma quarentena "lê e não age" é implementável de forma portável como processo separado sem tools. A forma nativa só existe em Claude Code e agy.
- `[INFERÊNCIA]` O único denominador comum é o processo separado chamado por CLI (`claude -p`, `codex exec`, `pi -p`, `agy -p`), com saída em JSON. Ele traz custos próprios:
  - trust e config de projeto podem não carregar no filho (pi, agy);
  - o filho herda o ambiente inteiro, salvo no Codex;
  - aprovações viram negação silenciosa em headless (agy; Codex com `never`).

**"Em que camada mora cada regra"**

- Um hook que falha fechado só existe em Claude Code (com `onFailure: "block"`, configurável pelo `sync-agents.py`) e no pi. No Codex e no agy, o hook falha aberto e não há opção para mudar isso. Uma regra que precisa valer sempre não pode morar só no hook nesses dois runtimes; o candidato natural é a tool (o próprio MCP ou o `cases.py check`).
- Cobertura do hook sobre a web:
  - o Codex não intercepta `web_search` e só a desliga por config (`web_search = "disabled"`);
  - o agy intercepta `search_web`, mas não tem regra de permissão para ela;
  - o pi não tem web nativa;
  - o Claude intercepta `WebFetch` e `WebSearch`.
- Credencial por servidor:
  - no Codex, já resolvida (`env_vars`);
  - no Claude Code, resolvível com `CLAUDE_CODE_MCP_ALLOWLIST_ENV=1`;
  - no pi e no agy, só com wrapper por servidor (por exemplo, `env -i` mais as chaves daquele servidor), porque os dois herdam o ambiente inteiro;
  - o `with-env.sh` atual anula a vantagem do Codex só para o shell, via `shell_environment_policy.set`.
- Restrição de rede do shell: há sandbox nativo em Claude Code, Codex e agy, nenhum cobrindo MCP; o pi só tem sandbox por extensão ou contêiner.

## Limitações e pendências

- Nada foi executado. Todo comportamento de falha (timeout, JSON inválido, caminho quebrado) vem de doc ou de leitura de código, não de teste. Um teste de fumaça por runtime com `guard.py` ausente fecharia isso.
- Os achados de Codex, pi e agy vieram de três agentes de pesquisa. Os pontos centrais foram conferidos diretamente na fonte:
  - Codex: `env_clear`, `create_env_for_mcp_server`, `approval_mode`;
  - pi: `stdio.js:75`, `extensions.md:375`, `README.md:19`, `security.md:99`;
  - agy: "failing open" e "do not expand".

  Os demais números de linha não foram reconferidos um a um.
- agy: o binário é *stripped* e boa parte vem de strings (changelog e skills embutidos), que podem divergir da doc web. Já há uma divergência na semântica de `allow`. Ficam pendentes:
  - se os hooks disparam em subagentes;
  - se um plugin do workspace é copiado para `~/.gemini`, o que quebraria os caminhos relativos do `hooks.json`;
  - se há permissões no nível do workspace;
  - se as issues de `-p` ainda valem.
- Codex: a análise vale para a 0.172. `multi_agent` está *Deprecated* em favor do V2, então os limites e o `fork_turns` podem mudar. A página learn.chatgpt.com/docs/subagents deu 404, e foi usada a versão `.md` em `agent-configuration/`.
- Claude Code: não está documentado o que exatamente forma a "safe baseline environment" de `CLAUDE_CODE_MCP_ALLOWLIST_ENV`, nem como ela interage com `${VAR}` no `env`. Também não foi verificado se o default de `onFailure` muda em versões futuras.
- `settings.local.json` e `.codex/config.toml` não foram lidos, por regra. Regras locais podem mudar o quadro efetivo.
- Correções a levar aos docs do harness, sem aplicar aqui (este ticket é de pesquisa):
  - `docs/AMBIENTE.md` §8 sobre o "ask" do Codex e sobre a expansão no pi e no agy;
  - `08-agents-skills.md` §4 (linhas do hook do Codex e do subagente).
