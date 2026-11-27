# 02 — Gap Analysis

> **Data:** 2026-10-13 · **Fase 4**
> **Entradas:** `00-current-architecture.md` (baseline congelado), `01-capability-catalog.md`,
> `08-hunting-lifecycle-assessment.md`, 7 revisões em `reviews/`, 33 relatórios em `projects/`.
> **Regra:** nenhuma recomendação sem (a) evidência interna de onde está o estado atual,
> (b) evidência externa de que alguém resolveu melhor, (c) custo e risco declarados.

---

## 1. A pergunta que precede o gap analysis

Um gap analysis convencional compara o que existe com o que deveria existir e chama a diferença de
dívida. **Aqui isso seria um erro de leitura**, e dizê-lo é a contribuição mais importante deste
documento.

O projeto declara, em `CTI-pipeline/docs/LIMITES.md` §8:

> **Detecção.** Isto é inteligência, não SIEM. A pipeline produz blocklist e contexto; quem detecta
> é outra ferramenta.

As 19 capacidades ABSENT do baseline **não são dívida técnica**. São o lado de fora de uma
fronteira que o projeto desenhou, justificou e defendeu. A varredura de 20 termos (0 hits reais
para `hunt`, `hypothesis`, `kql`, `spl`, `sigma`, `velociraptor`, `osquery`…) não revela
negligência; revela consistência.

Portanto a decisão que este documento instrui **não é "como fechar 19 lacunas"**. É:

> **Threat Hunting deve entrar neste projeto, entrar como sistema irmão, ou não entrar?**

E a resposta honesta depende de uma condição que nenhuma pesquisa resolve:
**existe telemetria acessível?** Sem SIEM/EDR/data lake com acesso autorizado, 11 das 13 etapas do
ciclo (`08` §3) são inconstruíveis — e nenhuma quantidade de arquitetura agentic muda isso.

### 1.1. Três cenários, e o que cada um torna recomendável

| Cenário | Condição | O que faz sentido |
|---|---|---|
| **S1 — sem telemetria própria** | não há SIEM/EDR acessível, nem previsão | **Não construir hunting.** Investir nos 15 ativos reusáveis dentro do escopo atual de CTI: fechar o grafo, aplicar decay, destravar R1/R2, dar contrato e eval à skill. Hunting fica `DEFER` integral. |
| **S2 — telemetria de terceiro / futura** | existe SIEM num cliente, ou previsão de 6–12 meses | **Construir a camada de contrato agora, sem adaptador.** Gate de telemetria, contrato de hipótese, seam de indireção de query, tipagem de resultado e proveniência — tudo testável com fixtures, sem tocar em telemetria real. É o caminho de maior valor por risco. |
| **S3 — telemetria própria acessível** | SIEM/EDR autorizado e com orçamento de query | Roadmap completo de `04`, começando por P0 obrigatório. |

**Nenhum dos três é recomendado aqui**, porque a condição é informação do usuário, não achado de
pesquisa. O que segue é classificado **por cenário**, e toda recomendação de hunting que pressupõe
telemetria está marcada `[S2]` ou `[S3]`.

---

## 2. Como cada classificação foi decidida

- **ADOPT** — incorporar componente externo como dependência.
- **ADAPT** — reimplementar o padrão, não o código.
- **BUILD** — construir: ninguém no corpus resolveu.
- **IMPROVE** — aprimorar algo que já existe no projeto.
- **REPLACE** — substituir componente existente.
- **DEFER** — adiar por baixa prioridade ou pré-condição ausente.
- **REJECT** — descartar por inadequação.
- **INVESTIGATE** — evidência insuficiente para decidir.

Três regras aplicadas, herdadas das revisões:

1. **R1 + polaridade** — capacidade sem artefato impositor é DECLARED. E "tem teste" não basta:
   B02 tem teste que **fixa o defeito como contrato**. Verificar a polaridade.
2. **Recência e popularidade não são superioridade.** O MCP melhor governado do corpus tem 0 stars;
   o mais adotado tem default inseguro.
3. **M-10b** — a rubrica da Fase 2 não perguntou sobre falsificabilidade, semântica de resultado
   nulo nem gap-como-entregável. Onde a conclusão é "ninguém faz", a classificação é
   `BUILD` com ressalva declarada, nunca `REJECT`.

---

## 3. Matriz comparativa principal

Por grupo de capacidade. "Estado atual" usa a legenda do baseline; "Lacuna" descreve a diferença
real, não a ausência nominal.

| # | Capacidade | Melhor referência externa | Estado atual | Evidência interna | Lacuna | Classificação |
|---|---|---|---|---|---|---|
| 1 | Hunt planning | A04 (contrato) + B05 (instância) | **ABSENT** | `pirs.yaml` = requisito, não plano | contrato e instância vivem em refs diferentes; nenhuma é adotável inteira | **BUILD** `[S2]` |
| 2 | Threat research | A01/A02 bifurcação internals×tradecraft | **PARTIAL** | MCP `gti`, `mitreattack`, fluxo de ator (`SKILL.md:93-100`) | pesquisa de IOC/ator existe; pesquisa de **comportamento a caçar** não | **ADAPT** (fonte única, M-05) |
| 3 | Hypothesis engineering | A04 contrato · B05 única instância falsificável | **ABSENT** | zero `hypothesis` no código | nenhuma ref tem contrato **e** instância (M-13) | **BUILD** |
| 4 | Telemetry mapping + gate | **ninguém** (T-01) | **ABSENT** | `cti.assets` = o que existe, não o que é logado | 14 refs declaram pré-requisito, **nenhuma valida** | **BUILD** `[S2]` — maior valor do roadmap |
| 5 | Query engineering | D05 (seam de macro) + D02 (validadores) | **ABSENT** | SQL escrito à mão por humano | não é "gerar melhor": é **não deixar a query nomear o ambiente** (T-04) | **ADAPT** padrão + **ADOPT** pySigma `[S2]` |
| 6 | Query validation | D02 pySigma (inventário de validadores) | **ABSENT** | `check_config.py` valida config, não query | validação determinística é componente pronto | **ADOPT** `[S2]` |
| 7 | Execution safety | contrato de 9 elementos (telemetry-review) | **ANÁLOGO** | orçamento + alarme >30% fallback (`ai_relevance.py:144,196`) | disciplina existe no domínio errado; **janela declarada é 0/14 no corpus** | **ADAPT** + **BUILD** `[S3]` |
| 8 | Triagem de resultado tipada | C02 (1/14) · B03 `UNKNOWN, not benign` · E05 `reason_id` | **ANÁLOGO (forte)** | `run_intel.py:82-84`; "zero ≠ sucesso" | o princípio **já está no código**; falta o domínio | **IMPROVE** |
| 9 | Investigation loop | **ninguém** (ciclos 0/11, reavaliação 0/11) | **ABSENT** | laço nativo + prosa `SKILL.md:9` | corpus **não tem implementação de referência** | **BUILD** |
| 10 | Entity correlation | D06 `entityMappings` (11,6%) | **PARTIAL** | nós `cti.entities`; **arestas nunca escritas** | grafo sem arestas; PIR-6 vazio por construção | **IMPROVE** (independe de hunting) |
| 11 | Behavioral analytics / baseline | D01 `rules-threat-hunting` (140) | **ABSENT** | score = soma de reputação | — | **DEFER** `[S3]` |
| 12 | Evidence management | B03 (proveniência tipada, 1/11) | **PARTIAL** | `motivo`, `benigno` marca sem apagar, `LIMITES.md` §2 | falta verificar saída do LLM contra fonte | **IMPROVE** |
| 13 | Detection engineering | D05 (único ciclo test→deploy→retire) | **ABSENT** (fora de escopo) | `LIMITES.md` §8 | pré-condição ausente: mapa estímulo→evidência | **DEFER** `[S3]` |
| 14 | Sigma generation | E06 (e mede outra coisa) | **ABSENT** | — | E06 não mede detecção operacional | **REJECT** como capacidade; **ADAPT** 8 padrões metodológicos |
| 15 | Continuous hunting | D05 schedules | **PARTIAL** | cadência real do Actions (coleta) | nada impede re-rodar; nada sabe que rodou | **DEFER** `[S2]` |
| 16 | Knowledge retention | **ninguém** (grupo mais vazio) | **ABSENT** | zero memória entre sessões | `hypothesis-library` de A04 sem campo de desfecho | **BUILD** |
| 17 | Agent orchestration | B03 (containment) — **não qualidade** | **ABSENT** | sem subagents | multi-agente **sem evidência de superioridade** (C1) | **DEFER / INVESTIGATE** |
| 18 | Skill contract | A06 (JSON Schema em CI + manifesto bidirecional) | **ABSENT** | `SKILL.md` é prosa | melhor padrão do corpus para a camada de skill | **ADAPT** — aplicável **hoje** |
| 19 | Tool/MCP security | B03 core-4 + C06 aprovação + C07 parametrização | **PARTIAL** (prosa) | políticas boas sem controle técnico | **A-12 ausente 11/11**; projeção estado→política | **ADAPT** — aplicável **hoje** |
| 20 | Evaluation | **ninguém** (0/11 execution evals) | **ABSENT** | 11 testes, 2 de 8 módulos | E02 não é adotável; E01 sem rótulo por evento | **BUILD** |

---

## 4. As nove decisões que valem hoje, sem telemetria

Esta é a parte operacionalmente útil. Nove itens cujo valor **não depende** da resposta sobre
telemetria, porque são dívida real do projeto atual ou padrões aplicáveis à camada que já existe.

### 4.1. IMPROVE — fechar o grafo STIX-lite
**Existe?** nós sim, arestas não. **Onde?** `ingester.py` escreve 14 tabelas e nunca
`relationships`, `observable_entity`, `entity_techniques`.
**Externo resolveu melhor?** irrelevante — é bug de completude próprio.
**Benefício:** PIR-6 deixa de retornar vazio por construção; travessia ator→técnica passa a
existir; é pré-requisito de qualquer correlação de entidade futura.
**Custo:** baixo (escrita em 3 tabelas já modeladas). **Risco:** baixo.
**Aceite:** `v_pir_ttp_emergente` retorna linha para um ator conhecido; teste que falha se
`entity_techniques` ficar vazia após ingestão com técnica presente.

### 4.2. IMPROVE — decay de score
**Existe?** config sim (`manifest.py:21,126`), código não. `schema.sql:101` **superestima** o estado.
**Benefício:** IP de C2 rotaciona em dias, hash é eterno; sem decay a reputação agregada mente.
**Custo:** baixo. **Risco:** médio — muda número de painel; exige declarar a mudança.
**Aceite:** teste com observável de 90 dias; corrigir o comentário de `schema.sql`.

### 4.3. IMPROVE — contrato de saída com proveniência obrigatória
**Externo:** B01 é a **lição negativa** mais transferível do corpus (4 cascatas silenciosas: o
analista não distingue "0 ameaças em tráfego real" de "3 ameaças em dado inventado"). Proveniência
tipada é **1/11** (B03).
**Benefício:** torna impossível ler degradação como ausência de ameaça.
**Custo:** baixo. **Risco:** baixo.
**Aceite:** `provenance`, `degraded`, `used_llm` obrigatórios no tipo; teste que falha se faltarem.

### 4.4. ADAPT — contrato formal de skill validado em CI
**Externo:** A06 (`skill.schema.json`, 13 campos obrigatórios, `additionalProperties:false`,
`name` == diretório, `index.yaml` validado **nas duas direções**).
**Estado atual:** `SKILL.md` de 125 linhas, prosa, 7 fluxos, sem schema, sem teste.
**É superior?** Sim, com ressalva: A06 cita `finding.schema.json` 45× e o **valida 0×**, e
`release-integrity.yml` tem **0 execuções** (confirmado via API). Adotar o **padrão**, não o repo.
**Benefício:** roteamento previsível; frontmatter verificável; decomposição possível.
**Custo:** médio. **Risco:** baixo.
**Aceite:** CI falha com frontmatter inválido; manifesto divergente do filesystem reprova.

### 4.5. ADAPT — gate técnico de escrita (hoje é prosa)
**Estado atual:** autorização de escopo, confirmação antes de submeter amostra e `publish_event`
são **instruções em linguagem natural** que o modelo pode ignorar. Por R1: **DECLARED**.
**Externo:** B03 `interrupt()` (não é tool, não há chamada a declinar) + C06 (fingerprint SHA-256
injetivo, single-use consumido **antes** do efeito, agente não tem verbo `Create`/`Decide`).
**É superior?** O mecanismo sim; **nenhum dos dois transfere autoridade informada** — B03 não
autentica o console e renderiza `alert_title` com `unsafe_allow_html`; C06 tem G-2 (o humano digita
campos cuja única fonte é o agente). Gate sólido = binding de C06 + payload server-authored de B03
+ `request`/`decide` separados.
**Benefício:** escrita em MISP e submissão de amostra deixam de depender de obediência do modelo.
**Custo:** médio. **Risco:** baixo.
**Aceite:** teste que falha se a escrita ocorrer sem aprovação válida; aprovação consumida antes do
efeito; `blocked ≠ error` no log.

### 4.6. BUILD — contenção de conteúdo adversário
**Estado atual:** urlscan devolve conteúdo de página controlada pelo atacante **direto para o
contexto**; `ai_relevance.py:172` envia `descricao` (600 chars) de feed de terceiro ao LLM. Sem
sanitização declarada. A security review constata que **o caminho de injeção completo já existe
hoje**: urlscan → contexto sem contenção → escrita em MISP atrás de gate de prosa.
**Externo:** B03 core-4 — nenhum canal de texto livre na decisão de autorização.
**Benefício:** fecha a única cadeia de ataque end-to-end que o projeto tem hoje.
**Custo:** médio. **Risco:** baixo. **Prioridade: a mais alta deste documento.**
**Aceite:** nenhum campo de texto de terceiro alcança a decisão de escrita; teste por caminho.

### 4.7. IMPROVE — higiene de credenciais
**Estado atual:** 11 chaves em claro em `.claude/settings.local.json` (gitignored — **não há
vazamento por versionamento**), duplicando `.env`. `.mcp.json` já usa `${VAR}`.
**Severidade:** MEDIUM hoje. **Mas** a security review observa que a severidade é *função da
decisão sobre subagents que esta auditoria avalia* — contexto não contido + leitura de arquivo +
chave longeva em caminho fixo + sem gate + sem auditoria.
**Consequência de desenho:** se subagents entrarem no roadmap, isto deixa de ser paralelo e passa a
ser **pré-requisito**. Está travado como dependência em `04`.
**Custo:** baixo (o mecanismo já existe). **Aceite:** `settings.local.json` sem valor literal.

### 4.8. BUILD — eval mínima da skill
**Estado atual:** 11 testes em 2 de 8 módulos; `sources.py` (774 ln), `ingester.py` (334 ln) e
`asm_join.py` (303 ln — o produto final) sem teste. Zero eval de agente.
**Externo:** 0/11 referências têm execution eval. Não há o que adotar; há o que **não repetir**.
**Benefício:** sem isto, nenhuma melhoria posterior é demonstrável — e demonstrar é a pergunta L.
**Custo:** médio. **Risco:** baixo.

### 4.9. IMPROVE — fase declarada ≠ fase implementada
**Estado atual:** 6 capacidades em config sem código (`ai_extract`, `ai_digest`, `stix_bundle`,
`misp_push`, `blocklist`, `discord`) e `manifest.py:83` trata **fase ausente como ligada**.
**Benefício:** a config deixa de prometer o que não existe — o mesmo defeito
("exibido-mas-não-imposto") que a harness review encontrou em **6 de 11** referências externas.
**Custo:** trivial. **Aceite:** `check_config.py` reprova fase sem implementação.

---

## 5. Onde a abordagem externa NÃO é superior

Exigido pelo enunciado (7.1, item 6) e é onde a pesquisa mais surpreende.

| Tema | Veredito | Evidência |
|---|---|---|
| **Orquestração multiagente** | **o projeto não está atrasado** | Nenhuma referência demonstra multiagente superando um agente bem equipado, em nenhum eixo. B01: 0 tool calling, DAG linear. B02: supervisor que nunca supervisiona e laço que **sobe severidade +0,10/iteração sem evidência nova**. B03: decomposição justificada por **containment, não qualidade**, e seu baseline single-agent **nunca foi rodado**. B04, o único single-agent bem equipado, tem o maior ganho de contexto **sem decomposição**. |
| **LangGraph** | **INVESTIGATE, não ADOPT** | Reducers 0/11, ciclos 0/11, paralelismo 0/11, resume testado 0/11. A única feature load-bearing é `interrupt()` durável. A ausência deliberada de framework no projeto (`00` §3.1) não é dívida. |
| **Benchmark de hunting (E02)** | **REJECT como instrumento** | Métrica primária é recall **sem penalidade de precisão** (`submitted_count` computado e nunca usado; sem cap em `submitted_timestamps`) — dump em massa pontua 1,00, e o teste do próprio repo prova. Truncagem só por linha ⇒ `group_concat()` extrai a tabela. Oráculo parcialmente gerado por LLM nos dois campos que **definem** a métrica, com modelo/prompt/validação não divulgados. Reprodutibilidade zero. |
| **Sigma-Hunter (E06)** | **REJECT como capacidade** | Mede checklist de sintaxe própria (sem pySigma, sem conversão) e um juiz que **é também o baseline #2**; o prompt de geração **contém a resposta** (condição, nomes de seleção, campos com modificadores). 5 de 7 tipos de tarefa treinados e **nunca avaliados**. |
| **Atomic Red Team como base de eval** | **ADOPT com ressalva severa** | **Não declara telemetria esperada e estruturalmente não pode** (`extra="forbid"`; `"Event ID"` em 3 de 346 arquivos). O mapa estímulo→evidência é trabalho irredutível que nenhuma das 3 refs de emulação fornece. |
| **`elastic/mcp-server-elasticsearch`** | **REJECT** | Oficialmente depreciado (aviso em cada start; issue #219), sucessor GA só em 2026-01-23 — depreciação **3 meses antes** do substituto; npm `latest` serve 0.3.1 duplamente obsoleto. |
| **`splunk/security_content` tooling** | **ADAPT o modelo, não a cadeia** | O modelo de conteúdo é o mais maduro do corpus (95,4% de cobertura de teste comportamental com replay real e `exit 1`), mas `contentctl-ng` é **closed-source/unlicensed** e `splunk/contentctl` está congelado ⇒ a cadeia **não é reprodutível a partir de open source**. |
| **Velociraptor MCP** | **nenhum ADOPT; ADAPT o padrão de C06** | C05: capacidade máxima, contenção zero, audit do próprio projeto diz *"VQL injection — mitigation: None"*, chave privada no corpo de resposta. C07: melhor engenharia, `read_only` default **FALSE**, `.env.example` com `SSL_VERIFY=false`. C06: melhor governado, 0 stars, e gaps G-1/G-2/G-5/G-8 por leitura adversarial. |

---

## 6. O que o projeto tem e o corpus externo não

Simetria necessária: o gap analysis mede nos dois sentidos.

| Ativo do projeto | Estado no corpus externo |
|---|---|
| Isolamento aditivo de falha (`run_intel.py:16-19`) | não encontrado |
| **"Zero resultados ≠ sucesso"** (`run_intel.py:82-84`) | tipado **1 vez em 14** (C02) |
| **LLM nunca filtra, só acrescenta** (`LEFT JOIN` deliberado) | não encontrado; B01 faz o oposto e corrompe o veredito |
| `motivo` auditável por achado | proveniência tipada **1/11** |
| **Orçamento por rodada + alarme de degradação >30%** | orçamento imposto **0/11**; 6/11 exibem sem impor |
| Viés do modelo **medido e documentado** (15 achados, 3 repetições, variância discutida) | nenhuma referência mede viés do próprio modelo |
| **`LIMITES.md` como artefato de primeira classe** | o mais próximo é A01 §Gaps and Assumptions (DECLARED) |
| Relatório com seção **"Lacunas" obrigatória** | nenhum relatório de hunt do corpus a tem |
| Dedup por hash semântico, testado | não encontrado |

**Leitura:** em **disciplina de engenharia e honestidade epistêmica** o projeto está à frente de
todo o corpus externo. Em **capacidade de hunting** está em zero. As duas afirmações são
compatíveis, e a primeira é a razão pela qual a segunda é construível.

---

## 7. O que NÃO fazer

| Tentação | Por que não |
|---|---|
| Adotar um MCP de SIEM/EDR para "ter hunting" | ferramenta não é capacidade. Sem gate de telemetria, contrato de hipótese e tipagem de resultado, um MCP de SIEM só move o problema para dentro do contexto do modelo |
| Introduzir subagents porque a arquitetura-alvo "pede" | sem evidência de superioridade (C1) e **eleva** a severidade do sprawl de credencial (§4.7) |
| Importar um corpus de hunts e chamar de biblioteca | nenhum dos dois corpora tem `parameters[]`; nenhum é reutilizável sem edição manual; Elastic é ELv2 com restrição de serviço hospedado |
| Usar E02 como régua | REJECT, §5 |
| Tratar as 19 ABSENT como backlog | §1 |
| Gerar Sigma com LLM e considerar detecção pronta | "converte limpo" ≠ "casa dado", provado por três direções, incluindo uma detecção real que **não dispara na própria fixture do repo** (D07) |

---

## 8. Checkpoint

- [x] Fronteira arquitetural tratada como decisão, não lacuna
- [x] 20 capacidades classificadas com evidência interna e externa
- [x] Cada recomendação com custo, risco e critério de aceite
- [x] Casos em que o externo **não** é superior, documentados com evidência
- [x] Ativos do projeto ausentes no corpus externo, documentados
- [x] Dependência subagents → credenciais declarada
- [x] Classificação condicionada a cenário de telemetria (S1/S2/S3)
- [x] Ressalva M-10b aplicada onde a conclusão é "ninguém faz"
- [x] Nenhum código do projeto alterado
