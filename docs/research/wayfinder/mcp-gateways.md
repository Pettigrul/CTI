# Gateways MCP de mercado: teto, orçamento, auditoria e allowlist

Ticket: [#7](https://github.com/Pettigrul/CTI/issues/7) (mapa #1). Slug `mcp-gateways`. Ticket dependente: [#14](https://github.com/Pettigrul/CTI/issues/14) "Contrato de fonte de telemetria com descoberta de capacidades".
Data: 2026-11-27. Método: leitura estática de repositórios (README, docs, schemas e exemplos de config, via `gh api`) e documentação oficial (WebFetch). Nenhum código de terceiros foi executado. Nenhum dado de caso saiu do repositório, e nenhuma tool MCP de CTI foi usada.

Rótulos: `[FATO]` (lido no código, num schema ou num exemplo de config versionado, ou nos metadados do repositório), `[DOC]` (documentação oficial do projeto), `[EXTERNO]` (fonte de terceiro ou resumo de busca), `[INFERÊNCIA]`, `[HIPÓTESE]`.

---

## 1. Pergunta

Existem gateways ou proxies MCP prontos, open source ou comerciais, que imponham allowlist de tools e de argumentos, teto de resultados, orçamento de chamadas, registro auditável e tipagem de resultado, e que funcionem com os 4 runtimes (Claude Code, Codex, pi, agy)? O que cada um cobre e o que faltaria construir sobre `scripts/guard.py` + `scripts/policy.json`?

## 2. Já coberto pela pesquisa anterior

A pesquisa `docs/research/th-harness-evolution/` não avaliou produtos de mercado (T8 §4: "Não houve avaliação de produtos de mercado de gateway e firewall MCP [...] A alternativa B fica genérica"; Q-21). O que ela já estabeleceu, e que este documento não repete:

- **O gate de hoje.** O `guard.py` decide `deny`/`ask`/`pass` por nome de tool MCP e tem um único `require_args` (`urlscan_submit.visibility`). Tool desconhecida = `pass`. Não expressa limite numérico, orçamento nem teto (T8 §1 achados 1–3, L-1, L-2; OP-J3). O hook do Claude falha aberto; o do pi falha fechado; o Codex só tem `disabled_tools` e não recebe o `require_args` (T8 tabela §3.11).
- **O padrão de referência de "gateway próprio".** O SHERLOCK (`budgets.py`, `audit.py`, `anonymizer.py`, `udm.py`) mostra a semântica desejada: teto rígido, alerta a 80%, parada limpa com relatório parcial, audit de eventos tipados e fail-closed (T8 achado 8, P2, P9).
- **As alternativas de arquitetura.** E1 A–E (`04` E1), E8 A–E (onde mora cada regra) e T8 §3.12 A–F. A alternativa **B, "MCP de fornecedor atrás de um proxy MCP genérico"**, interceptaria `tools/list` e `tools/call`, mas "ainda não sabe a semântica da query" e tinha opções de mercado não avaliadas `[HIPÓTESE]`.
- **Os requisitos.** OP-B4 (validar → estimar → COUNT-FIRST → executar com teto → tipar → registrar → minimizar → envelopar), OP-J3 (allowlist e limites numéricos na política), orçamento persistido no caso (T8 §3.9) e audit encadeado em `cases/<id>/` (T8 §3.9).

**O delta deste ticket:** inventário e comparação dos gateways existentes contra esses requisitos, a compatibilidade de transporte com os 4 runtimes e a lista do que sobra para o harness construir.

---

## 3. Achados

### 3.1 Inventário e estado (metadados do GitHub em 2026-11-27)

`[FATO]` Fonte: API do GitHub (`repos/<r>` e `releases/latest`), consultada em 2026-11-27.

| Projeto | Licença | Última versão | Último push | Observação |
|---|---|---|---|---|
| [agentgateway/agentgateway](https://github.com/agentgateway/agentgateway) | Apache-2.0 | v1.7.0 (2026-10-27) | 2026-11-27 | projeto da Linux Foundation (README); binário único em Rust para Linux, macOS e Windows |
| [IBM/mcp-context-forge](https://github.com/IBM/mcp-context-forge) (ContextForge) | Apache-2.0 | v1.1.2 (2026-11-25) | 2026-11-27 | Python; Postgres ou SQLite, Redis opcional |
| [stacklok/toolhive](https://github.com/stacklok/toolhive) | Apache-2.0 | v0.70.0 (2026-11-27) | 2026-11-27 | Go; ainda 0.x |
| [docker/mcp-gateway](https://github.com/docker/mcp-gateway) | MIT | tag v0.44.3, sem GitHub Release | 2026-11-19 | plugin `docker mcp` |
| [tbxark/mcp-proxy](https://github.com/tbxark/mcp-proxy) | MIT | v1.6.0 (2026-11-23) | 2026-11-23 | agregador fino |
| [mcpjungle/MCPJungle](https://github.com/mcpjungle/MCPJungle) | MPL-2.0 | 0.4.7 (2026-10-30) | 2026-11-19 | |
| [1mcp-app/agent](https://github.com/1mcp-app/agent) | Apache-2.0 | v0.40.2 (2026-11-23) | 2026-11-25 | |
| [obot-platform/obot](https://github.com/obot-platform/obot) | MIT | v0.28.2 (2026-11-19) | 2026-11-25 | plataforma (Docker ou Kubernetes) |
| [microsoft/mcp-gateway](https://github.com/microsoft/mcp-gateway) | MIT | v1.0.1 (2026-11-16) | 2026-11-21 | só Kubernetes |
| [acuvity/minibridge](https://github.com/acuvity/minibridge) | Apache-2.0 | v0.8.0 (2026-01-21) | 2026-08-19 | |
| [lasso-security/mcp-gateway](https://github.com/lasso-security/mcp-gateway) | MIT | v1.2.0 (2026-01-21) | 2026-01-22 | sem push há 10 meses |
| [eqtylab/mcp-guardian](https://github.com/eqtylab/mcp-guardian) | Apache-2.0 | v0.6.0 (2025-04-08) | 2025-08-08 | parado |
| [metatool-ai/metamcp](https://github.com/metatool-ai/metamcp) | MIT | v2.4.22 (2025-12-19) | — | **arquivado** |
| [TheLunarCompany/lunar](https://github.com/TheLunarCompany/lunar) (MCPX) | MIT | — | 2026-11-27 | o README restringe o uso livre a "non-production/personal use" |
| [sparfenyuk/mcp-proxy](https://github.com/sparfenyuk/mcp-proxy) | MIT | v0.15.0 (2026-11-07) | 2026-11-24 | só ponte de transporte ("A bridge between Streamable HTTP and stdio") |
| [theagentrouter/agent-router](https://github.com/theagentrouter/agent-router) (ex-Envoy AI Gateway) | Apache-2.0 | v1.3.0 (2026-11-18) | 2026-11-27 | gateway de LLM sobre Envoy Gateway, foco em Kubernetes |
| [snyk/agent-scan](https://github.com/snyk/agent-scan) (ex-`invariantlabs-ai/mcp-scan`) | Apache-2.0 | v0.7.1 (2026-11-24) | 2026-11-27 | **scanner**, não gateway |

Comerciais lidos só na documentação: Kong AI MCP Proxy (Enterprise), LiteLLM (proxy com MCP), Obot (edições por chave de licença).

`[EXTERNO]` `docs.lunar.dev/mcpx/get_started` responde com 301 para `help.boomi.com/docs/Atomsphere/AIGateway/...`. `[INFERÊNCIA]` O MCPX passou para um produto da Boomi. A documentação própria não foi lida, e o MCPX fica fora da comparação.

### 3.2 Compatibilidade com os 4 runtimes

- `[DOC]` **Claude Code**: stdio, HTTP (streamable, recomendado), SSE (deprecated) e WebSocket. https://code.claude.com/docs/en/mcp
- `[DOC]` **Codex**: STDIO e Streamable HTTP (`command` ou `url`, `bearer_token_env_var`, `enabled_tools`, `disabled_tools`, `tool_timeout_sec`); SSE não é listado. https://learn.chatgpt.com/docs/extend/mcp?surface=cli
- `[DOC]` **pi**: MCP embutido, stdio e streamable HTTP; "The legacy SSE transport is not supported". `toolExposure` aceita `codemode`, `deferred`, `direct` e `hidden`. https://docs.pi.dev/latest/mcp
- `[EXTERNO]` **agy (Antigravity)**: `mcp_config.json` aceita `command` (stdio) ou `serverUrl` (streamable HTTP), com `headers`. A informação vem de um resumo de busca sobre https://antigravity.google/docs/mcp e as páginas IDE e CLI divergem sobre `url`. A página não foi lida diretamente.
- `[INFERÊNCIA]` O denominador comum dos 4 é **stdio ou streamable HTTP no lado do cliente**. Um gateway que exponha um dos dois serve aos 4 runtimes sem adaptador. SSE puro não serve (Codex e pi não aceitam).
- `[INFERÊNCIA]` O que limita é o **lado do backend**. Os 9 servidores do harness são processos stdio locais (`npx`, `uvx`, `uv --directory vendor/...`, `node vendor/...`; `.mcp.json`). Um gateway que só roda backend em contêiner obriga a empacotar cada um, inclusive o `misp-mcp` com patch local (`docs/AMBIENTE.md` §6).

| Gateway | Lado do cliente | Backend stdio local (comando arbitrário) |
|---|---|---|
| agentgateway | HTTP (streamable e SSE) | **sim**: `targets[].stdio.cmd/args` `[FATO]` ([mcp-multiplex/config.yaml](https://github.com/agentgateway/agentgateway/blob/main/examples/mcp-multiplex/config.yaml)) |
| ContextForge | HTTP, SSE, WebSocket, streamable HTTP; `mcpgateway.translate` também faz a ponte inversa (streamable HTTP ou SSE → stdio) | indireto: um `mcpgateway.translate --stdio "<cmd>"` por servidor, registrado no gateway `[DOC]` ([translate](https://github.com/IBM/mcp-context-forge/blob/main/docs/docs/using/mcpgateway-translate.md)) |
| ToolHive | HTTP/SSE local por servidor | **não**: "runs each MCP server in an isolated container" `[DOC]` (README) |
| Docker MCP Gateway | stdio (padrão), `sse`, `streaming` | **não**: tipo de servidor ∈ {`server` (imagem), `remote`, `poci`} `[FATO]` ([server-entry-spec.md](https://github.com/docker/mcp-gateway/blob/main/docs/server-entry-spec.md)) |
| tbxark/mcp-proxy | SSE e streamable HTTP | sim (`stdio`, `sse`, `streamable-http`) `[DOC]` (README) |
| Lasso | stdio (o gateway é uma entrada `mcpServers`) | sim, por comando `[DOC]` (README) |
| 1mcp | stdio (`1mcp proxy`) e streamable HTTP | sim `[DOC]` (README) |
| LiteLLM | streamable HTTP | sim, mas desligado por padrão (`LITELLM_ENABLE_MCP_STDIO`) `[DOC]` ([docs](https://docs.litellm.ai/docs/mcp)) |
| Obot | HTTP | `npx`/`uvx` em contêiner ou workload Kubernetes `[DOC]` (README) |
| Microsoft mcp-gateway, Kong | HTTP | **não**: Kubernetes com imagem (Microsoft); upstream HTTP/HTTPS (Kong) `[DOC]` |

### 3.3 Capacidade por requisito

#### agentgateway: a cobertura mais ampla, com política em CEL

- `[FATO]` **Allowlist de tool com filtragem do `tools/list`.** `mcpAuthorization.rules` são expressões CEL, por exemplo `'mcp.tool.name == "echo"'` e `'jwt.sub == "test-user" && mcp.tool.name == "get-sum"'`. Pelo README do exemplo: "When the policy doesn't allow the connecting user to access a tool, it is automatically filtered from the tools list." https://github.com/agentgateway/agentgateway/tree/main/examples/mcp-authorization
- `[FATO]` **Regra por argumento e transformação de resultado.** O contexto CEL expõe `mcp.tool.name`, `mcp.tool.target`, `mcp.tool.arguments.*`, `mcp.tool.result`, `mcp.tool.error`, `mcp.toolsList`, `mcp.params` (fase de request) e `mcp.result` (fase de response) (https://github.com/agentgateway/agentgateway/blob/main/schema/cel.md). `mcpGuardrails.processors` aceita `kind: expression` com `condition` mais `reject` ou `transform`, na request ou na response. O exemplo rejeita por conteúdo de argumento e mascara texto do resultado com `regexReplaceAll` (https://github.com/agentgateway/agentgateway/blob/main/examples/mcp-guardrails/expression/config.yaml). Processadores `remote` têm `failureMode` ∈ {`failClosed`, `failOpen`} (https://github.com/agentgateway/agentgateway/blob/main/schema/config.md).
- `[FATO]` **Rate limit por tool.** `localRateLimit.conditional[]` tem `condition` (por exemplo `mcp.methodName == "tools/call"`), balde (`maxTokens`, `tokensPerFill`, `fillInterval`) e `key` em CEL (por exemplo `apiKey.client + "/" + mcp.tool.target + "/" + mcp.tool.name`). O schema diz que "each gateway instance enforces its own limit"; para limite compartilhado, existe um serviço remoto. https://github.com/agentgateway/agentgateway/blob/main/examples/mcp-keyed-rate-limit/config.yaml
- `[FATO]` **Log e telemetria.** `config.logging` aceita `filter` em CEL, `fields.add` (campos calculados em CEL), formato `json` e `logging.database` (persistência em banco). Métricas Prometheus `tool_calls_total{server,name}` vêm ligadas por padrão, e o tracing vai para OTLP. https://github.com/agentgateway/agentgateway/blob/main/schema/config.md, https://github.com/agentgateway/agentgateway/tree/main/examples/mcp-telemetry
- `[FATO]` **Nomes.** Na multiplexação, `prefixMode` ∈ {`conditional`, `always`, `never`} prefixa os nomes das tools com o nome do target (schema `config.md`).
- Não encontrado nas fontes lidas: orçamento cumulativo sem reposição, validação por `outputSchema`, teto de linhas ou itens.

#### ContextForge (IBM): o catálogo de plugins mais completo, quase tudo desligado por padrão

- `[FATO]` **Hooks** `tool_pre_invoke` e `tool_post_invoke` (e os de prompt e resource). Modos `sequential` (bloqueia), `transform` (só registra a violação) e `disabled`. O exemplo de config traz `fail_on_plugin_error: false`. https://github.com/IBM/mcp-context-forge/blob/main/plugins/README.md
- `[FATO]` **Plugins relevantes**, todos com `mode: "disabled"` em `plugins/config.yaml` (https://github.com/IBM/mcp-context-forge/blob/main/plugins/config.yaml):
  - `OutputLengthGuardPlugin`: `max_chars` (exemplo 15000), `max_tokens`, `limit_mode` caractere ou token, estratégia `block` ou truncamento.
  - `RateLimiterPlugin` (`cpex_rate_limiter`): backend Redis, `fixed_window`, `by_user: "30/m"`, `by_tenant`, `by_tool`.
  - `SchemaGuardPlugin`: valida argumentos e resultados contra um "subset JSONSchema" (`arg_schemas`, `result_schemas`, `block_on_violation`).
  - `UnifiedPDPPlugin`: motores `native`, `mac`, `opa` e `cedar` no `tool_pre_invoke`.
  - `PIIFilterPlugin`, com estratégias `redact`, `partial`, `hash` e `tokenize`. `block_on_detection` vem `false` por padrão, segundo o comentário no config.
  - `SecretsDetectionPlugin`, `CircuitBreakerPlugin`, `CachedToolResultPlugin` e `ToolsTelemetryExporterPlugin`.
- `[FATO]` O framework de plugins saiu para o pacote `cpex` (nota no topo de `plugins/README.md`). `[INFERÊNCIA]` Há uma dependência a mais para fixar versão.
- `[DOC]` **Audit.** `AUDIT_TRAIL_ENABLED` (padrão `false`) "records all CRUD operations [...] on resources", na tabela `audit_trails`, com aviso de custo ("a database write on every API request"). Existe rastreio por `correlation_id` (`GET /api/logs/trace/{correlation_id}`). https://github.com/IBM/mcp-context-forge/blob/main/docs/docs/manage/logging.md
- `[DOC]` **Virtual servers** agrupam tools escolhidas (`associated_tools`) num endpoint `/servers/<UUID>/mcp` (README).
- `[INFERÊNCIA]` É o único dos lidos com validação de resultado por schema pronta. Mas o schema é um subconjunto, e validar forma não é o resultado tipado de OP-A3, que distingue vazio, falha e cota.

#### ToolHive (Stacklok): o melhor audit pronto, mas só com contêiner

- `[DOC]` **Autorização Cedar** sobre "the caller's claims, the operation, the resource ID, and the arguments". Os argumentos viram atributos `resource.arg_<nome>`, como no exemplo `resource.arg_operation == "add"`. As operações de lista "are always allowed, but the response is filtered". O doc também diz que a autorização "does not see or limit what the MCP server or its backend does while carrying out a permitted call". https://github.com/stacklok/toolhive/blob/main/docs/authz.md
- `[DOC]` **Audit middleware**: envolve toda a cadeia, então negações de autenticação e de autorização ficam registradas com `outcome denied`. Eventos tipados (`mcp_tool_call`, `mcp_tools_list`…). `logFile` criado com 0600. `includeRequestData` e `includeResponseData` com `maxDataSize` (padrão 1024 bytes). https://github.com/stacklok/toolhive/blob/main/docs/middleware.md §10
- `[DOC]` **Tool Mapping Middleware** filtra e sobrescreve tools no `tools/list` e no `tools/call`. Lacuna documentada: o filtro lê o corpo antes do webhook de mutação, então "a mutating webhook can therefore rename a call into a tool that `--tools` filtering excluded" (middleware.md, "Known limitations").
- `[DOC]` **Rate limit** só no caminho do operator/proxyrunner: "The CLI flag path [...] has no rate limiting at all" (middleware.md, "Middleware Execution Order").
- `[DOC]` Os clientes nomeados são Claude Code, Cursor, Copilot e VS Code. O Codex não é citado (README).

#### Docker MCP Gateway: isolamento e segredos fortes, política fraca

- `[FATO]` **Flags** (`cmd/docker-mcp/commands/gateway.go`): `--servers`, `--tools`, `--interceptor` (formato `when:type:path`), `--log-calls`, `--block-secrets`, `--block-network`, `--verify-signatures`, `--cpus`, `--memory` e `--transport` (stdio, sse, streaming). https://github.com/docker/mcp-gateway/blob/main/cmd/docker-mcp/commands/gateway.go
- `[DOC]` **Interceptores** `before` e `after` dos tipos `exec` (`/bin/sh -c`), `docker` e `http`. O `before` recebe a request inteira e pode curto-circuitar com uma resposta própria. O `after` recebe a resposta, por exemplo para truncar com `jq -c '.content[].text |= (.[:100])'`. https://github.com/docker/mcp-gateway/blob/main/examples/interceptors/README.md
- `[DOC]` **Log**: `--log-calls` vem ligado, mas "call logs record the tool name and argument shape metadata only. Raw tool-call argument keys and values must not be logged". `--block-secrets` vem ligado e varre argumentos e respostas de texto. Cada contêiner recebe só os segredos declarados para aquele servidor. https://github.com/docker/mcp-gateway/blob/main/docs/security.md
- `[DOC]` **Telemetria**: métricas OTel exportadas a cada 30 s. No Docker Desktop, o endpoint típico é `unix:///.../user-analytics.otlp.grpc.sock`. https://github.com/docker/mcp-gateway/blob/main/docs/telemetry/README.md. `[HIPÓTESE]` Pode haver envio de nomes de servidor e de tool para a analítica do Docker Desktop; não foi verificado.
- `[INFERÊNCIA]` O log de chamadas, por desenho, não serve como registro de evidência: não guarda valores. Regras por argumento exigem escrever um interceptor `before`, que é código próprio de qualquer forma.

#### Os demais

- `[DOC]` **tbxark/mcp-proxy**: `toolFilter` com `mode` `allow` ou `block` e `list`, por servidor; `authTokens`; `logEnabled` registra "method and path" da request HTTP. Nada de argumentos, teto, orçamento ou resultado. https://github.com/tbxark/mcp-proxy/blob/main/docs/CONFIGURATION.md
- `[DOC]` **Lasso**: expõe só duas tools ao cliente (`get_metadata` e `run_tool`). Plugins: `basic` (mascara segredos), `presidio` (PII), `lasso` (API externa, exige `LASSO_API_KEY`) e `xetrack` (trilha de chamadas em SQLite ou DuckDB). `--scan` consulta a reputação do servidor em Smithery, NPM e GitHub. Sem allowlist, teto ou rate limit (README). `[INFERÊNCIA]` O meta-tool `run_tool` esconde o nome real da tool do cliente, o que anula `permissions.deny/ask`, `disabled_tools`, `toolExposure` e o `guard.py`, porque todos casam por nome. O plugin `lasso` envia conteúdo a um terceiro.
- `[DOC]` **minibridge**: separa frontend e backend, tem "Policers" locais em OPA Rego ou remotos em HTTP, SBOM com validação em tempo real e OTel (README). Os detalhes de política ficam na wiki, que não foi lida.
- `[DOC]` **mcp-guardian**: "Message Logging" e "Message Approvals" (aprovar ou negar cada chamada em tempo real, numa GUI). Último push em 2025-08 (README).
- `[DOC]` **MCPJungle**: "tool groups" por endpoint e controle de acesso em "enterprise mode". A autenticação do cliente é só por token estático, e prompts e resources não passam pelos endpoints de grupo. https://github.com/mcpjungle/MCPJungle/blob/main/docs/limitations.mdx
- `[DOC]` **1mcp**: presets e filtros por cliente, proxy stdio, e uma seção "Privacy and Product Usage Telemetry" (README). `[HIPÓTESE]` Pode haver telemetria de produto ligada por padrão; não foi verificado.
- `[DOC]` **Kong AI MCP Proxy**: `default_acl` e `tools[].acl` por Consumer ou Consumer Group, com filtragem do discovery e checagem por tool. `logging.log_audits: true` registra cada tentativa, permitida ou negada. Não tem rate limit próprio (usa os plugins Rate Limiting). Exige `tier: ai_gateway_enterprise` e só fala com upstream HTTP. https://developer.konghq.com/plugins/ai-mcp-proxy/
- `[DOC]` **LiteLLM**: permissões de servidor MCP por key, team e organização, e orçamento e gasto por cliente via `x-litellm-end-user-id`. A página não documenta allowlist por tool, regra por argumento nem rate limit específico de MCP. https://docs.litellm.ai/docs/mcp
- `[DOC]` **Obot**: acesso por usuário ou grupo via "vMCP profiles"; filtros "MCP, webhook, or built-in credential"; audit que "records MCP requests and responses" com exportação agendada; Docker só para "trusted single-tenant use" (README).
- `[DOC]` **Microsoft mcp-gateway**: só Kubernetes, Entra ID, autorização por recurso e não por tool, sem rate limit; o README recomenda RBAC mais fino para produção, mas não o fornece (README).
- `[DOC]` **snyk/agent-scan**: scanner que envia nomes e descrições de tools e configuração de servidores para a API da Snyk ("Secrets [...] are redacted before transmission") (README). Não é gateway. `[INFERÊNCIA]` Usá-lo exporia o inventário do harness a um terceiro, o que pede decisão à parte.

### 3.4 Matriz-resumo

Legenda: **S** pronto, configurável; **P** parcial ou só via código próprio (interceptor ou plugin); **—** ausente nas fontes lidas.

| Requisito | agentgateway | ContextForge | ToolHive | Docker | tbxark | Kong (Ent.) |
|---|---|---|---|---|---|---|
| Allowlist de tool + filtragem do `tools/list` | S | S (virtual server) | S | S (`--tools`) | S | S |
| Regra por argumento | S (CEL) | S (PDP: OPA/Cedar/native) | S (Cedar `arg_*`) | P (interceptor) | — | — |
| Teto de resultado | P (CEL `transform`) | S (`OutputLengthGuard`, chars/tokens) | — | P (interceptor `after`) | — | — |
| Rate limit | S (balde por chave CEL, local) | S (Redis, janela fixa) | P (só operator) | — | — | P (outro plugin) |
| Orçamento cumulativo por caso | — | — | — | — | — | — |
| Log auditável com argumentos e resultado | S (log JSON/DB, campos CEL, OTel) | P (audit de CRUD, tracing) | S (eventos tipados, request/response truncados) | — (só forma) | — | S (decisões de ACL) |
| Trilha com integridade (hash encadeado, WORM) | — | — | — | — | — | — |
| Validação ou tipagem de resultado | P (CEL) | P (`SchemaGuard`, subconjunto) | — | — | — | — |
| Backend stdio local sem contêiner | S | P (`translate`) | — | — | S | — |
| Fail-closed configurável | S (`failureMode`) | P (`fail_on_plugin_error`, modo por plugin) | não verificado | não verificado | — | — |

`[INFERÊNCIA]` derivada de §3.3; cada célula aponta para as fontes daquela subseção.

### 3.5 O que nenhum cobre e o que faltaria construir

`[INFERÊNCIA]` Os pontos abaixo cruzam §3.3 com os requisitos de OP-B4, OP-J3 e T8 §3.9:

1. **Orçamento por caso com parada limpa.** Os gateways oferecem rate limit por janela que se repõe sozinha: balde com `fillInterval` no agentgateway, `fixed_window` no ContextForge. Isso protege cota, não um teto por hipótese ou caso. A semântica do SHERLOCK (teto rígido, alerta a 80%, `BudgetExhausted` com relatório parcial, extensão só pelo humano) e a persistência em `cases/<id>/` ficam para construir.
2. **Tipagem de resultado.** Nenhum distingue "zero resultados" de "falha", "cota esgotada", "truncado" ou "fonte sem chave", que é o resultado tipado de OP-A3 e a regra "zero é inconclusivo" do `AGENTS.md`. Isso depende da semântica de cada fonte. O MCP prevê `outputSchema` e `structuredContent` ("Clients SHOULD validate structured results against this schema", https://modelcontextprotocol.io/specification/2025-11-25/server/tools), mas só ajuda se o servidor declarar. `[HIPÓTESE]` Os 9 servidores atuais, todos de terceiros ou vendorizados, não declaram `outputSchema`; não foi verificado.
3. **Teto com semântica de query.** Os tetos prontos cortam caracteres ou tokens da resposta. COUNT-FIRST, teto de linhas, agregação acima do teto e janela como parâmetro (OP-B4, SHERLOCK `udm.py`) exigem conhecer a linguagem da fonte. Isso fica num adaptador da fonte, não num proxy genérico. T8 §3.12 B já antecipava o limite; agora ele está confirmado nos produtos.
4. **Evidência e cadeia de custódia.** Nenhum grava a resposta bruta com hash ligada a um E-id do caso. Os logs prontos truncam (ToolHive, `maxDataSize`), omitem valores (Docker) ou vão para banco ou OTel sem integridade. O audit encadeado em `cases/<id>/audit.jsonl` com envio para fora do host (T8 §3.9) fica para construir. Um gateway pode ser o produtor dos eventos.
5. **Contexto do caso.** Os gateways identificam o chamador por JWT, API key ou cabeçalho. Nenhum conhece `caso_id`. Num cliente stdio não há cabeçalho por request. O caso precisaria vir como argumento da tool, como cabeçalho fixado no início da sessão (por exemplo, pelo `with-env.sh` na config HTTP do cliente) ou por um gateway por sessão.
6. **Aprovação humana (`ask`).** Um proxy só pode deixar passar ou negar. O pedido de confirmação ao analista continua sendo do cliente (`permissions.ask`, `approval_mode`, `guard.py --format agy` → `force_ask`, extensão do pi). O mcp-guardian é a exceção, com GUI própria e projeto parado. As regras `ask` do `policy.json` continuam no `guard.py` em qualquer cenário.
7. **Nomes das tools.** Agregar servidores num gateway muda o nome que o cliente vê. Vira `mcp__<gateway>__<target>_<tool>` com `prefixMode` (agentgateway) ou some atrás de `run_tool` (Lasso). O `guard.py` (`split_mcp_name`, `lookup` por servidor), o `sync-agents.py` e as `permissions` geradas casam por `mcp__<servidor>__<tool>`. Haveria duas opções: um endpoint do gateway por servidor, que preserva o nome do servidor, ou ensinar o `sync-agents.py` a gerar os nomes prefixados.
8. **Compilação da política.** Nenhum lê o `policy.json`. Para manter fonte única, o `sync-agents.py` teria de gerar também a config do gateway (por exemplo, as regras CEL `mcpAuthorization` e `mcpGuardrails` a partir de `deny` e `require_args`), e o `doctor.sh` teria de testar o gateway nos dois sentidos, como já faz com o `urlscan_submit`.

Em troca, um gateway resolveria algo que o harness hoje não tem:

- `[INFERÊNCIA]` **Enforcement igual nos 4 runtimes do lado do servidor.** O `require_args` do `urlscan_submit` não é gerado para o Codex (T8 §3.11), e o hook do Claude falha aberto (T8 L-2). Uma regra CEL ou Cedar no gateway vale para qualquer cliente que fale com ele, e o agentgateway permite `failClosed`.
- `[INFERÊNCIA]` **Allowlist por padrão** para servidores grandes (OP-J3). A filtragem do `tools/list` por regra positiva inverte o `pass` padrão do `guard.py` só para aquele servidor.
- `[INFERÊNCIA]` **Credencial fora do agente.** Docker (segredo por servidor) e agentgateway (`backendAuth`) mantêm a chave do backend no processo do gateway. Isso toca o ticket de credenciais por servidor (W-11, Q-17) e não é decidido aqui.

---

## 4. Implicações para o ticket dependente (#14, sem decidir por ele)

- `[INFERÊNCIA]` O mercado cobre a **camada de transporte e política**: allowlist, regras por argumento, rate limit, log, transformação simples. Não cobre a **camada de contrato** que o #14 descreve: plano de query tipado, resultado tipado, envelope de evidência com o original preservado, camada fina de entidades e descoberta de capacidades com extensões nativas. As duas camadas são separáveis: o contrato pode morar num adaptador próprio (um MCP server do harness por fonte, ou um só), e um gateway de mercado pode ficar na frente dele, ou não existir.
- `[INFERÊNCIA]` **Descoberta de capacidades.** O que o MCP oferece pronto é `tools/list` com `inputSchema`, `outputSchema` e `annotations`. A especificação diz "clients MUST consider tool annotations to be untrusted unless they come from trusted servers" (spec 2025-11-25). Num adaptador próprio, a declaração de capacidades é confiável, porque o harness a escreve. Num servidor de fornecedor atrás de um gateway, ela é só um hint. O contrato precisa dizer de onde vem a capacidade declarada.
- `[INFERÊNCIA]` **Onde cada requisito do contrato pode ser imposto.** Teto por caracteres, rate limit e allowlist podem ir para o gateway. Teto por linhas, COUNT-FIRST, janela, tipagem do vazio e envelope com hash precisam do adaptador. O orçamento por caso e o audit ligado a E-id não existem em nenhum produto e pedem estado em `cases/<id>/`. É a pergunta de E8 ("qual regra mora em qual camada"), agora com opções concretas.
- `[INFERÊNCIA]` Se o protótipo de #14 usar um **adaptador de mock** em stdio, ele já roda nos 4 runtimes sem gateway. O gateway não está no caminho crítico do protótipo e pode entrar depois, como camada de enforcement.
- Opções concretas para a alternativa B de T8 §3.12, se ela for considerada: **agentgateway** (backend stdio local, CEL sobre argumentos e resultado, `failClosed`, binário único, Apache-2.0) e **ContextForge** (catálogo de plugins mais rico, porém mais pesado e com tudo desligado por padrão). **ToolHive** e **Docker** só servem se o harness aceitar empacotar os servidores em contêiner. **Kong** e **Microsoft** pressupõem infraestrutura de gateway corporativo ou Kubernetes.

## 5. Limitações e pendências

- Só leitura estática de README, docs, schemas e exemplos. Nenhum gateway foi instalado ou testado. O comportamento real (filtragem do `tools/list`, `failClosed`, truncamento, rate limit) é o que a documentação e os exemplos afirmam.
- Vários READMEs e páginas foram lidos por WebFetch, que resume. As afirmações ficaram restritas ao trecho lido. Os detalhes de ContextForge, agentgateway, ToolHive e Docker vieram de arquivos do repositório lidos na íntegra ou por `grep`.
- **agy:** a informação sobre `serverUrl` vem de um resumo de busca (`[EXTERNO]`). Falta ler https://antigravity.google/docs/mcp diretamente e testar um servidor HTTP local no agy.
- **pi:** o harness usa `toolExposure` e não declara qual implementação de MCP está ativa (embutida ou `pi-mcp-adapter`, que tem forks com comportamentos diferentes). Falta confirmar se o pi em uso aceita `url` streamable HTTP.
- **Telemetria de produto:** não verificado se Docker Desktop (`user-analytics`), 1mcp ou ContextForge enviam metadados para fora por padrão. Isso precisa ser checado antes de qualquer uso com TLP:AMBER (`[HIPÓTESE]` em §3.3).
- **Não lidos:** a wiki do minibridge (sintaxe Rego), a documentação de edições do Obot (o que é enterprise), a documentação do MCPX (redireciona para a Boomi) e soluções só SaaS (Cloudflare, Azure API Management, Pomerium, Traefik Hub, TrueFoundry, Portkey e similares). Os SaaS ficaram fora porque dado de caso não pode ir a serviço externo (`AGENTS.md`). Esse descarte é `[INFERÊNCIA]` e não avaliação.
- **Não verificado:** se algum gateway oferece trilha com integridade (hash encadeado ou assinatura). A ausência na matriz quer dizer que não foi encontrada nas fontes lidas, não que foi provada.
- **Não verificado:** se os 9 servidores MCP do harness declaram `outputSchema` ou `annotations` (`readOnlyHint`). Basta um `tools/list` local, sem consulta a ambiente real, num ticket de protótipo.
