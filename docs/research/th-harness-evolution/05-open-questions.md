# 05 — Open Questions & Decision Inventory

Questões que a pesquisa não resolve e decisões que ela não toma. Estão em duas classes:

- **Informação do banco** (Q-01 a Q-06): só o banco responde. São as que mais bloqueiam.
- **Escolha de projeto** (Q-07 em diante): a `wayfinder` pode decidir com a evidência já reunida.

Cada questão traz contexto, motivação, alternativas, referências, impacto, dependências, riscos, recomendação preliminar e o que ainda falta saber. As recomendações preliminares são leitura do orquestrador e não decisões.

---

## Parte 1 — Informação que só o banco tem

### Q-01 — Que acesso existe ao Google SecOps e ao Datadog?
- **Contexto:** o pedido cita as duas plataformas, mas o harness não tem nenhuma integração (L1) e a pesquisa não consultou nenhuma instância.
- **Motivação:** define se o miolo do hunting em telemetria é construível e por qual caminho (`04` E1).
- **O que perguntar:** API, MCP remoto ou só console? Tenants e regiões? Pacote SecOps (Enterprise × Enterprise Plus muda o IOC matching: 10 × 17 campos, T3 §3.6)? Fontes ingeridas e `log_type`s? Retenção (SecOps e índices, Flex e rehydration no Datadog)? Cotas (SecOps 2.000 queries/h; Datadog MCP 50 chamadas/10 s)? Quem é dono de cada plataforma?
- **Alternativas se não houver acesso:** só logs exportados (OP-B1); SIEM simulado (OP-I1).
- **Impacto:** OP-B2, B3, B4, C1, C2, E4, J3, J5–J7.
- **Rec. preliminar:** perguntar antes de qualquer desenho de acesso vivo; enquanto isso, avançar no que não depende disso (`04`, "Dependências entre eixos").

### Q-02 — Que credencial só de leitura é possível de fato?
- **Contexto:** `roles/chronicle.viewer` inclui `logs.export`, `searchQueries.create/delete`, `dashboards.schedule` e `globalDataAccessScopes.permit` (T8 R11-05). A página do MCP remoto do Google pede papéis de admin (T3 §1.1.1). No Datadog, uma app key sem escopo herda o usuário (R11-06).
- **Alternativas:** custom role mínimo + Data RBAC; service account dedicada com scopes; `mcp_write` desligado na organização Datadog; credencial por analista × credencial do harness.
- **Riscos:** credencial com poder de exportar ou neutralizar detecção nas mãos de um agente que lê conteúdo controlado pelo adversário.
- **Falta saber:** se um custom role só de leitura basta para o MCP remoto do SecOps (não verificado); se o `execute_code` do Datadog respeita as *restriction queries*.
- **Rec. preliminar:** nenhuma credencial vai para o harness sem a lista de permissões efetivas conferida por script (OP-J5).

### Q-03 — Dado de SIEM pode ir para o provedor do LLM?
- **Contexto:** o harness manda ao provedor do modelo tudo o que entra no contexto. Com SIEM, isso inclui PII de cliente e de colaborador. A CMN 5.274/2025 (que altera a 4.893) pede trilha de auditoria fim a fim e trata processamento no exterior. A LGPD se aplica (T8 R11-16).
- **Alternativas:** (a) bruto permitido; (b) só agregados e `ev_ref`; (c) pseudonimização reversível na fronteira (OP-J7, modelo SHERLOCK); (d) modelo hospedado em ambiente aprovado; (e) não permitido, e o hunting fica em logs exportados e anonimizados.
- **Impacto:** decide OP-J7, a forma do gateway (OP-B4) e o quanto o agente pode raciocinar sobre nomes.
- **Falta saber:** parecer jurídico e de privacidade; contrato com o provedor do LLM; se a Resolução BCB 538/2025 se aplica (não lida).
- **Rec. preliminar:** tratar como questão jurídica, não técnica. A pesquisa não substitui o parecer.

### Q-04 — Onde moram os logs de cada superfície, e quem conhece as fontes?
- **Contexto:** grande parte da CTI bancária BR descreve ameaça ao **cliente** (Grandoreiro, Maverick, PixPirate), não à rede (T1 §1.1.7). A hipótese é que os logs do canal digital estejam no Datadog/APM e os de rede e endpoint no SecOps. Não foi verificada.
- **Motivação:** sem isso, "hunt de Grandoreiro" é mal especificado (OP-E4), e o registro de telemetria (OP-C1) e as references por fonte (OP-C2) não têm dono.
- **O que perguntar:** que plataforma recebe endpoint, rede, identidade, cloud, app mobile e internet banking? Quem mantém os parsers? Existe inventário de fontes, mesmo informal?
- **Riscos:** registro de telemetria declarado e nunca medido.

### Q-05 — Onde dado de caso pode morar?
- **Contexto:** `cases/` vai para o GitHub (851 arquivos). Os transcripts ficam em texto claro em `~/.claude/projects/` por 30 dias (T8 L-6, L-11). Hoje os casos têm dado externo (domínios, IPs). Com SIEM, teriam dado interno.
- **Alternativas:** `cases/` fora do git; git só com o case.md e as vistas, e os brutos num store local cifrado; repositório privado separado por TLP; store do banco.
- **Impacto:** OP-A4, OP-B1 (store por caso), OP-J6; o `doctor` e o `check`.
- **Rec. preliminar:** decidir antes do primeiro acesso vivo, não depois. `[REC. PRELIMINAR]`

### Q-06 — O harness pode escrever no SIEM?
- **Contexto:** validar e testar regra exige permissão de escrita nas duas plataformas (T5 §1.1.6). O retrohunt do SecOps exige regra criada e pode gerar um alerta SOAR por detecção; o `test_rule` consome cota (3 QPM) (T3 §1.1.8).
- **Alternativas:** (a) nunca, e o harness para em `review`; (b) em tenant ou projeto de teste; (c) só `validate` e `test`, com aprovação; (d) com aprovação por chamada.
- **Rec. preliminar:** (a) por padrão, com (b) se existir tenant de teste. `[REC. PRELIMINAR]`

---

## Parte 2 — Escolhas de projeto

### Q-07 — Qual vocabulário de confiança, veredito e resultado?
- **Contexto:** três escalas divergentes no harness (L9). A base vendorizada `anti-hallucination.md` trata o vazio como achado confirmado, contra o `AGENTS.md` (T2 §1.1.8).
- **Alternativas:** 3 rótulos atuais + faixa numérica (ICD 203 / STIX Apêndice A); 5 rótulos do vendor; Admiralty por evidência; veredito por hipótese em separado da confiança.
- **Referências:** T2 O4; R5-22 (compressão dos extremos em pt-BR favorece faixa numérica); ATH FACT/INFERENCE/HYPOTHESIS; OP-A2, A3.
- **Dependências:** é pré-requisito de OP-A1, A3, F1, G1.
- **Rec. preliminar:** um arquivo único lido pelo `check`, com override local documentado da regra vendorizada. A escala exata fica para a `wayfinder`.

### Q-08 — De onde vêm os requisitos de inteligência (PIR)?
- **Contexto:** os PIRs saíram com a pipeline (T1 §1.1.8).
- **Alternativas:** arquivo neste repositório; ler os de `../CTI-pipeline`; só no backlog de abstracts (OP-E1).
- **Falta saber:** se o `CTI-pipeline` continua mantido e quem é dono dos PIRs no banco.

### Q-09 — Como representar o estado do caso?
- **Alternativas:** Markdown com colunas; `ledger.jsonl` + vistas geradas; SQLite/DuckDB por caso (`04` E3).
- **Sub-questões:** quem escreve o ledger (a tool, por auto-captura, ou o agente)? Como migrar ou isolar os casos `legado`? O `evidence-log.md` vira vista gerada?
- **Rec. preliminar:** JSONL + vistas, com auto-captura na tool. `[REC. PRELIMINAR]`

### Q-10 — Como classificar hunts?
- **Contexto:** `tipo: hunt` cobre o dork externo e o futuro hunt em telemetria (L12). Das 17 "modalidades" pedidas, só 3 têm método próprio (T1 §1.1.1).
- **Alternativas:** facetas (OP-A7); novos valores de `tipo`; manter `tipo` e acrescentar `superfície`.
- **Rec. preliminar:** facetas, com `superfície` obrigatória. `[REC. PRELIMINAR]`

### Q-11 — O que conta como "afirmação" no verificador de grounding?
- **Alternativas:** frase com rótulo de confiança; linha de tabela de achados; bloco "Achado"; extração por LLM com amostragem humana.
- **Riscos:** granularidade fina demais trava a escrita; grossa demais deixa passar afirmação sem evidência.
- **Dependências:** Q-07, OP-G1 (o template define a estrutura).

### Q-12 — Qual o escopo da avaliação?
- **Sub-questões:** que casos concluídos viram fixture (TLP, anonimização)? Quem escreve o gabarito? Onde roda (local apenas; nada de SaaS para TLP:AMBER)? Como rodar igual nos 4 runtimes? Qual a métrica-manchete ("ataque fechado como benigno"? grounding?)?
- **Referências:** T7 inteiro; OP-I1.
- **Rec. preliminar:** Fase 0 primeiro, porque mede todo caso real sem fixture. `[REC. PRELIMINAR]`

### Q-13 — A skill de SIEM é vendorizada ou escrita?
- **Contexto:** `google/skills secops-hunt` é a melhor referência (Apache-2.0), com afirmações datadas, um bloco de atribuição de uso e um validador sem teste (R3 §1.1). Para Datadog não há skill de Cloud SIEM.
- **Alternativas:** vendorizar com patch local (como `vendor/osint-agent-skills`); escrever skill própria inspirada nela; híbrido (vendorizar só o validador e os scripts).
- **Falta saber:** se o banco aceita o bloco `CLOUDSDK_METRICS_REQUEST_ATTRIBUTION`; política de atualização do vendor.

### Q-14 — Que corpora podem entrar num catálogo compilado?
- **Contexto:** licenças mistas: Sigma (DRL 1.1), Elastic (ELv2), Chronicle (Apache-2.0), Chainsaw (GPL-3.0), Hayabusa (AGPL-3.0), CTIBench (CC BY-NC-SA), Security-Datasets (ambígua), `adversarygraph` (proíbe uso organizacional), huntbot e sivolko (sem licença).
- **Falta saber:** se uso interno de banco conta como comercial para NC-SA; se derivar um índice conta como redistribuição.
- **Rec. preliminar:** levar ao jurídico a lista de licenças da OP-D2 antes do build. `[REC. PRELIMINAR]`

### Q-15 — Como o revisor isolado (OP-F2) roda nos 4 runtimes?
- **Contexto:** o Claude Code tem subagente. O suporte equivalente no Codex, no pi e no agy **não foi verificado** nesta pesquisa (`08` §4).
- **Alternativas:** subagente nativo onde houver; processo separado chamado por CLI (`claude -p`, `codex exec`); etapa do `check` que exige o arquivo de objeções; humano.
- **Falta saber:** as capacidades reais de cada runtime.

### Q-16 — Como fechar o gate de Bash, WebFetch e WebSearch?
- **Contexto:** os três ficam fora do gate nos 4 agentes, e o hook do Claude falha aberto (T8 L-1, L-2).
- **Alternativas:** matcher amplo + `onFailure: "block"`; sandbox do Claude Code (`network.allowedDomains`); regras no `guard.py`; modo telemetria que nega tools de saída.
- **Riscos:** a análise de shell por regex é contornável; o sandbox não cobre MCP nem hooks; quebra ferramentas que ignoram proxy.
- **Falta saber:** se o Codex expõe hook equivalente (hoje só `disabled_tools`).

### Q-17 — Como dar a cada MCP só as próprias chaves?
- **Contexto:** o `with-env.sh` exporta o `.env` inteiro (T8 L-3). O pi e o agy não expandem `${VAR}` na config de MCP.
- **Alternativas:** wrapper por servidor que carrega só as próprias variáveis; config gerada com valores (mas aí a chave vai para um arquivo); gerenciador de segredos.

### Q-18 — A memória entre casos atravessa TLPs?
- **Contexto:** a OP-E6 traria entidades e hipóteses de casos anteriores. Casos têm TLPs diferentes e podem conter injeção persistida (T8 L-10).
- **Alternativas:** índice só de casos `concluido`; índice por TLP; só metadados (entidade, caso, data), sem conteúdo.

### Q-19 — Quando o formalismo é obrigatório?
- **Contexto:** hipótese-objeto, ledger, cobertura e revisor tornam um hunt rápido em trabalho de inventário (`04`, riscos).
- **Alternativas:** modo leve × completo por faceta; obrigatório só quando há afirmação negativa ("não encontrado") ou atribuição; obrigatório para `concluido`.

### Q-20 — Como registrar um hunt negativo fora do caso?
- **Contexto:** o sighting "falso positivo" do MISP não significa "não observado" (T1 §1.4). O OpenCTI tem `x_opencti_negative`.
- **Alternativas:** só no caso, com `válido_até`; objeto `note` ou `opinion` STIX no MISP; índice próprio (OP-E6).

### Q-21 — Que fontes indisponíveis vale buscar?
- "Agents on the Hunt" (403, sem Wayback): o usuário tem acesso?
- TaHiTI v2: existe?
- Splunk "Hunting with Splunk: The Basics", CyberDefenders e BTLO: ler?
- Gateways MCP de mercado: não pesquisados. Pesquisar antes de decidir E1?

Lista completa em `01-research-catalog.md` §12.

---

## Inventário de decisões não tomadas

| ID | Decisão | Questões | Eixo (`04`) | Bloqueia |
|---|---|---|---|---|
| D-01 | Caminho de acesso ao SIEM | Q-01, Q-02, Q-03 | E1 | B2–B4, J5 |
| D-02 | Política de dados de SIEM (egress, git, transcript) | Q-03, Q-05 | E3 | B1, J6, J7 |
| D-03 | Representação de dados (envelope × schema) | — | E2 | B4, C1 |
| D-04 | Estado do caso (ledger) | Q-09 | E3 | A1, A4, I1 |
| D-05 | Vocabulário de confiança e resultado | Q-07 | — | A1, A3, F1 |
| D-06 | Taxonomia de hunt | Q-10 | — | A7, E4 |
| D-07 | Papéis de agente (revisor, quarentena) | Q-15 | E4 | F2, J4 |
| D-08 | Forma do conhecimento (catálogos × MCP × prosa) | Q-14 | E5 | D1, D2 |
| D-09 | Analítica (local × nativa) | Q-01 | E6 | F4 |
| D-10 | Conteúdo de detecção e escrita no SIEM | Q-06 | E7 | H1 |
| D-11 | Camada de cada regra (hook, tool, check, fornecedor) | Q-16 | E8 | J1, J3 |
| D-12 | Escopo da avaliação | Q-12 | E9 | I1, I2 |
| D-13 | Skill de SIEM: vendor × própria | Q-13 | — | C3 |
| D-14 | Requisitos de inteligência | Q-08 | — | E1, E2 |
