# T1 — Metodologias de threat hunting, modalidades investigativas e integração CTI↔TH

> Frente R4 · Data: 2026-11-27 · Etapa: Discovery & Deep Research · Pesquisa e documentação, sem decisão de arquitetura.
> Delta sobre `docs/research/threat-hunting-benchmark/reviews/methodology-review.md` (M-01…M-20) e
> `docs/research/threat-hunting-benchmark/08-hunting-lifecycle-assessment.md` (2026-10-13). O que já está lá não é refeito: é citado pelo identificador.

---

## 1. Síntese para consolidação

### 1.1 Achados que mais importam

1. **As "modalidades" da lista não pertencem a uma só categoria, e um único campo `tipo de hunt` as mistura.** [INFERÊNCIA, fundamentada na leitura de PEAK, TaHiTI, MITRE e Sqrrl] Das 17 modalidades pedidas, só três têm metodologia própria publicada: hypothesis-driven, baseline/EDA e M-ATH, todas do PEAK. TTP-based tem a do relatório MITRE MTR180158, que é uma maneira de caracterizar o comportamento e serve aos outros tipos, sem ser um tipo à parte. As demais se dividem em: *fonte de gatilho ou de priorização* (intelligence-driven, actor-oriented, campaign, exposure-driven, detection gap, incident-driven), *dimensão de escopo* (entity-centric), *técnica analítica* (anomaly), *modo temporal de execução* (retrohunt), *nível de indicador* (IOC sweep), *triagem* (alert-driven) e *rótulos guarda-chuva* (behavioral, data-driven). Um hunt real recebe um valor em cada eixo. A pesquisa anterior constatou (M-14) que nenhuma biblioteca registra `hunt_method`. O delta: registrá-lo como um único enum (hypothesis/cti/data) já confundiria eixos ortogonais. A taxonomia em facetas está na §3.1.
2. **TaHiTI é a metodologia que modela a integração CTI↔TH, e o harness não implementa nenhum de seus três artefatos.** [FATO, `DEF-TaHiTI-Threat-Hunting-Methodology.pdf` v1.0, §3.4, §4.2–4.4, Anexo A] Os artefatos são: (a) a *investigation abstract*, com data, hipótese inicial, gatilho, referência e prioridade, (b) o *hunting backlog*, revisto periodicamente e atualizado depois de cada hunt "to determine if a new investigation on the same hypothesis should be conducted", e (c) o *handover* tipado para IR, monitoramento, CTI e gestão de vulnerabilidades. TaHiTI também define os três vínculos CTI↔TH: intel como ponto de partida, intel para contextualizar e pivotar, hunting gerando intel. E diz o que hunting **não** é: busca de IoC, monitoramento, resposta a incidente, "simply running a query in a tool". [FATO] `templates/case/` não tem gatilho, prioridade, backlog nem handover tipado. O `cases.py` valida frontmatter, `Próximo passo` e relatório, mas não valida hipótese nem veredito (`scripts/cases.py:115-162`).
3. **O harness atual não pratica hunting em telemetria. As três skills de "hunting" fazem coleta de CTI em fontes externas, e isso é outra categoria.** [FATO + INFERÊNCIA] Pelas definições primárias, hunting acontece "in the IT infrastructure" (TaHiTI §2.1) ou "within a network" (MITRE §1.1). O `dork-threat-hunt` caça infraestrutura e conteúdo adversário no índice do Google, o que corresponde a *adversary infrastructure hunting* ou *digital risk protection*. O `dork-exposure-audit` faz gestão de exposição. O `cti-investigation` faz enriquecimento de IOC e pesquisa de ator. Mesmo assim, o `dork-threat-hunt` tem a melhor disciplina de hipótese do repositório: frase verificável "o que a confirma e o que a descarta" (`.agents/skills/dork-threat-hunt/SKILL.md` §1), âncora temporal `--since`, pivô registrado com origem (§4) e zero resultados tratado como *inconclusivo* (`google-dorking/SKILL.md`). Detalhes e fidelidade na §3.4.
4. **O ATT&CK mudou o modelo de detecção (v18, 2025-10-28; v19, 2026-04-28; v20.1, 2026-10-13), e o MCP `mitreattack` do harness não expõe essa camada.** [FATO, attack.mitre.org] Data Sources foram deprecadas. Detecções passaram a ser *Detection Strategies*, contêineres por técnica, com *Analytics* por plataforma. Cada Analytic tem *Log Sources* (Data Component + nome + canal) e *Mutable Elements*, isto é, parâmetros ajustáveis como `TimeWindow` e `ParentProcessName` (ex.: `DET0455`/`AN1252`). O v19 dividiu a tática Defense Evasion em *Stealth* e *Defense Impairment*. [DOC, descrição do pacote `mitre-mcp` 0.4.0 no PyPI] O MCP lista técnicas, táticas, grupos, software e mitigações, mas não detection strategies, analytics nem data components. O resultado é que a ponte TTP → requisito de telemetria → query parametrizada, o lado esquerdo do "V" do MITRE, já existe estruturada na fonte e o harness não a alcança.
5. **O relatório MITRE TTP-Based Hunting é o que separa melhor o portátil do que depende do ambiente.** [FATO, MTR180158 §2.1–2.4] O "V" tem três camadas (atividade maliciosa, analítica, dados) e dois lados: a *caracterização*, genérica e reutilizável (modelo de adversário → hipótese como *abstract analytic* → requisitos de dados), e a *execução*, ligada ao terreno (filtro por tempo, terreno e comportamento → gap de coleta → implementar e testar → caçar → reportar). Isso resolve a tensão que a pesquisa anterior registrou em M-12 e na §5 da revisão (hipótese portátil × janela/população/telemetria): o filtro é uma etapa explícita do método. O relatório também traz a regra mais útil para CTI→TH: o filtro por ator serve para **priorizar**, nunca para **descartar** TTPs (§2.3).
6. **Nenhuma metodologia primária transforma "hipótese refutada" em fato.** TaHiTI exige que o hunter "convince himself thoroughly that something is truly not there" e declara intestável a hipótese que trata de ausência (§4.3.1, §4.3.2). MITRE lembra que um analytic sem resultado útil pode ser só excesso de ajuste (§2.4.3.1). PEAK usa *time-box* ("I'll hunt this for three days") como critério de saída, sem prova de ausência. [INFERÊNCIA] O fluxo TH→CTI precisa registrar o desfecho com escopo, janela, fontes e data, e esse desfecho perde validade com o tempo. Nunca deve virar "o ator X não está aqui". A proposta de contrato está na §3.3.4.
7. **CTI do setor bancário brasileiro chega ao banco por três superfícies distintas, e só uma é telemetria corporativa.** [EXTERNO + INFERÊNCIA] Grandoreiro, Mekotio, Casbaneiro e Maverick/Coyote infectam sobretudo o **cliente**. No banco aparecem como sessão e transação anômalas no canal digital, e como infraestrutura e phishing externos. PixPirate (ATS no Android) fica no dispositivo do cliente. O incidente da C&M Software (PIX, 2025-07) foi de credencial e insider num prestador conectado ao SPB, ou seja, um hunt de identidade e acesso privilegiado em telemetria interna. Ransomware é o caso clássico de hunting TTP-based em endpoint e identidade. Conclusão: dizer "hunt de Grandoreiro" sem nomear a superfície deixa o hunt mal especificado. A matriz está na §3.3.3.
8. **O harness perdeu os PIRs.** [FATO] A pesquisa anterior citava `config/pirs.yaml` (6 PIRs) como análogo (`threat-hunting-benchmark/00-current-architecture.md:335`). Esse diretório saiu com a pipeline: `config/` não existe, e `grep -i pir` em `AGENTS.md`, `templates/`, `scripts/` e `docs/ROADMAP.md` volta vazio. Hoje não há requisito de inteligência que ancore priorização de hunt. A única âncora é a `base_autorizacao` do caso, que é escopo legal e não requisito.
9. **Desde 2026-10-13 surgiram artefatos públicos que codificam o PEAK, e o repositório PEAK em si não contém templates.** [FATO] `Cisco-Talos/PEAK` (Apache-2.0, último commit 2024-02-15) guarda apenas notebooks de M-ATH e READMEs. Os templates operacionais estão em `THORCollective/HEARTH/Kindling/PEAK-Template.md` (MIT, ativo em 2026-11-22), com ABLE, tickets por papel (SOC/IR, TI, DE, Red Team), queries inicial e refinada, lógica de detecção e a seção K de lições. O HEARTH também tem um pipeline CTI-URL → hipótese por LLM (`scripts/generate_from_cti.py`), detecção de duplicata (`scripts/duplicate_detection.py`) e checagem de prompt injection nas hunts (`scripts/check_hunt_injection.py`). O `Cisco-Talos/PEAK-Assistant` (MIT, 2026-06-01) traz um avaliador de hipótese com 8 critérios (`evaluations/hypothesis-eval/`), **nenhum de refutabilidade**. Isso corrige em parte o M-08 ("nenhum instrumento de medição"): existe instrumento, LLM-as-judge e não validado.
10. **O artigo "Agents on the Hunt" (Line of Departure, Gray Space 2026) não pôde ser lido.** [FATO] HTTP 403 em três tentativas (curl, WebFetch e subagente), sem cópia no Wayback. Nada dele entra nesta análise. A cobertura de imprensa sobre os agentes de hunting do ARCYBER (Task Force Lexington, Project Griffin) fica registrada só como contexto [EXTERNO], na §2.

### 1.2 Padrões reutilizáveis (independentes de produto)

| # | Padrão | Origem | Como reimplementar |
|---|---|---|---|
| P1 | **Descritor de hunt em facetas**, não enum de tipo: `gatilho`, `raciocínio` (hipótese/exploratório/modelo), `nível` (IOC↔TTP), `escopo` (entidade/terreno/tempo), `técnica analítica`, `modo temporal` (ad hoc/retro/agendado), `superfície` (telemetria interna / canal do cliente / fontes externas) | §3.1 desta análise; Sqrrl/TaHiTI/PEAK/MITRE | Frontmatter com campos fechados por enum; `check` exige todos |
| P2 | **Abstract → backlog → hunt** (TaHiTI): a hipótese nasce como *abstract* barato com prioridade e só vira caso quando é selecionada | TaHiTI §4.2, Anexo A | `backlog/` com um arquivo por abstract; `cases.py new --from-abstract` |
| P3 | **Caracterização portátil × execução no terreno** (MITRE "V"): hipótese + abstract analytic + requisitos de dados são reutilizáveis; filtro de tempo/terreno/comportamento é por execução | MTR180158 §2.1–2.3 | Dois registros: `hypothesis` (portátil) e `hunt-run` (ambiente), conforme a §5 da methodology-review |
| P4 | **ABLE como checklist de escopo** (Actor opcional; Behavior; Location; Evidence = fonte + campos + exemplo) | PEAK; HEARTH `Kindling/PEAK-Template.md` | Seção obrigatória do caso de hunt; `Evidence` precisa nomear o Data Component ATT&CK |
| P5 | **Detection Strategy → Analytic → Log Source + Mutable Elements** como esqueleto de requisito de telemetria e de query parametrizada | ATT&CK v18+ | Snapshot local do STIX do ATT&CK; mapa Data Component → UDM (SecOps) / facet Datadog mantido pelo operador |
| P6 | **Filtro por ator prioriza e não descarta** | MTR180158 §2.3 | A priorização é ordem no backlog; nenhuma regra remove TTP por "ator não relevante" |
| P7 | **Desfecho com prazo de validade**: `refutado em {escopo, janela, fontes}, em {data}`; revalidar quando a telemetria ou a intel mudar | TaHiTI §4.3.2 + Step 6; PEAK time-box | `outcome` + `searched_scope` + `valid_until`/gatilho de revisão; consumo pela CTI só como *sighting* ou *não observado*, nunca como ausência |
| P8 | **Handover tipado** para IR, DE, CTI, VM e outros, cada um com destino e ticket | TaHiTI §4.4.2; PEAK-Template "Related Tickets" | Tabela no relatório do caso, uma linha por destino, com status |
| P9 | **Entregáveis PEAK como checklist de saída**: incidente, documentação, detecção nova ou melhorada, gaps e riscos, novas ideias de hunt, readout | Splunk "Key Threat Hunting Deliverables with PEAK" (2023-08-25) | `check` de hunt exige declarar cada entregável como produzido, não se aplica ou pendente |
| P10 | **Viés como item de revisão** (confirmação, ancoragem, disponibilidade) e ACH só quando o hunt amadurece | TaHiTI §4.5 | Pergunta obrigatória no fechamento: "que dado faltou e mudou o que eu olhei?" (viés de disponibilidade) |
| P11 | **Higiene da biblioteca de hunts**: dedup semântico, `status: current/stale/retired`, varredura de injection no texto que vai para LLM | HEARTH `Kindling/Hunt-Template.md`, `scripts/duplicate_detection.py`, `scripts/check_hunt_injection.py` | Campo `status` e varredura de caracteres invisíveis antes de reusar uma hunt como contexto |

### 1.3 Lacunas comprovadas do harness atual (para hunting)

- [FATO] Não há telemetria, query language nem execução sobre SIEM (brief comum). Nenhuma modalidade de hunting *em telemetria* é praticável hoje.
- [FATO] `templates/case/case.md` tem "Pergunta / hipótese: uma frase verificável. O que a confirma e o que a descarta", mas não tem gatilho, prioridade, janela, população, fontes de dados com disponibilidade, ABLE, veredito tipado nem handover. O `cases.py check` não confere nada disso.
- [FATO] `TIPOS = {"incidente","hunt","exposicao","enriquecimento","osint"}` (`scripts/cases.py:23`): `hunt` cobre ao mesmo tempo o hunt externo via dork e um futuro hunt em telemetria.
- [FATO] Não há backlog de hunts nem PIR/SIR/EEI no repositório (achado 8).
- [FATO] O `cti-investigation` manda rodar brand protection "periodicamente (semanal/mensal)", mas a cadência existe só em prosa (`SKILL.md`, fluxo Brand protection, passo 5).
- [DOC] O MCP `mitreattack` não expõe Detection Strategies, Analytics nem Data Components (achado 4).
- [FATO] Os relatórios de hunt reais trazem boas práticas que o template não captura. Ex.: `cases/2026-11-07-bv-threat-hunt/relatorio.md` abre com "Hipótese: confirmada", tem "O que isto não prova" e uma seção "Descartados", enquanto o `case.md` do mesmo caso (legado) diz só "Ver o relatório".

### 1.4 Oportunidades (com trade-off)

- [OPORTUNIDADE] **Facetas no frontmatter do caso** (P1). Ganho: medir que tipo de hunting o programa faz de fato, que hoje é desconhecido (M-14). Custo: mais campos por caso. Risco: preenchimento cosmético se o `check` só verificar presença.
- [OPORTUNIDADE] **Backlog TaHiTI** (P2) com prioridade derivada de PIR, perfil de ameaça, exposição e criticidade. Ganho: a CTI passa a alimentar hunts de forma rastreável. Custo: manter o backlog (TaHiTI avisa que é preciso revisá-lo). Risco: virar cemitério de ideias.
- [OPORTUNIDADE] **Snapshot do STIX ATT&CK v20 com Detection Strategies** (P5) como fonte local de requisitos de telemetria. Ganho: requisito de dados derivado do TTP sem LLM inventar tabela. Custo: os Log Sources do ATT&CK são nomes de canal Windows/Sysmon/vendor e não UDM. O mapeamento para Google SecOps e Datadog é trabalho do operador.
- [OPORTUNIDADE] **Separar `superfície`** (interna / canal do cliente / externa). Ganho: os hunts de fraude e trojan bancário deixam de ficar mal especificados (achado 7). Custo: exige que o banco diga onde moram os logs do canal digital (hipótese: Datadog/APM).
- [OPORTUNIDADE] **Contrato do fluxo TH→CTI** (P7) com desfecho datado e escopado, gravado como *sighting* no MISP só quando o achado for positivo e validado. Ganho: retroalimentação sem contaminar o registro oficial. Risco: usar sighting de "falso positivo" do MISP para significar "não observado" seria semanticamente errado.

### 1.5 Recomendações preliminares

- [REC. PRELIMINAR] Manter `dork-threat-hunt` e `dork-exposure-audit` como estão e **não renomeá-los como hunting em telemetria**. A modalidade nova (telemetria via SecOps/Datadog/logs exportados) merece tipo ou faceta própria, para que métricas e gates não se misturem.
- [REC. PRELIMINAR] Usar TaHiTI como espinha do fluxo CTI↔TH (gatilho, abstract, backlog, handover) e PEAK como espinha do hunt individual (Prepare/Execute/Act, ABLE, entregáveis). O "V" do MITRE e as Detection Strategies do ATT&CK entram como camada de requisitos de telemetria. Os três se complementam e cada um cobre um nível diferente.

---

## 2. Entradas de catálogo

### R4-01 — PEAK Threat Hunting Framework (série original, Splunk SURGe)
- Metodologia · https://www.splunk.com/en_us/blog/security/peak-threat-hunting-framework.html · ok · artigos de blog (sem licença declarada) · 2023 (intro 2023-04-18; hypothesis 2023-05-08; M-ATH 2023-05-17; baseline 2023-07-11; deliverables 2023-08-25)
- Finalidade: estruturar, medir e melhorar hunting em três fases ("Prepare, Execute, and Act with Knowledge") e três tipos de hunt.
- Maturidade: alta como doutrina, amplamente citada e com codificações derivadas (HEARTH, PEAK-Assistant). Não tem critério formal de saída.
- Funcionalidades verificadas (documento, não código):
  - Hypothesis-driven: Prepare (Select Topic → Research → Generate Hypothesis → Scope com ABLE → Plan), Execute (Gather → Pre-Process → Analyze → Refine Hypothesis → Escalate Critical Findings), Act (Preserve → Document → Create Detections → Re-Add Topic to Backlog → Communicate). [DOC]
  - ABLE: Actor (opcional), Behavior, Location, Evidence ("the data sources to consult and what the activity would look like in them"). [DOC]
  - Baseline/EDA: Select/Research Data Source → Scope (grupos de sistemas; "between 30 and 90 days") → data dictionary → distribuições → outliers (stack counting/LFO, z-score) → *gap analysis* → relações entre campos. Act documenta o baseline, incluindo "known-benign outliers". [DOC]
  - M-ATH: critérios de entrada explícitos ("Simpler methods aren't accurate enough"; classes rotuláveis; volume alto; analyst-in-the-loop). Prepare inclui *Identify Datasets* rotulados e *Select Algorithms*. [DOC]
  - Entregáveis: incidentes, documentação ("Someone other than you should be able to recreate your results"), detecções novas ou melhoradas, gaps e riscos, ideias de hunt para o backlog, readouts. [DOC]
- Papel da CTI: aparece como uma das formas de *Knowledge*. No hypothesis-driven, "Your CTI team or intelligence vendor" fornece os TTPs preferidos de um ator; "priority threat actors targeting your industry" orienta o tópico. Os artigos de baseline e M-ATH não citam CTI. [DOC]
- Arquivos relevantes: n/a (blog). Ver R4-02 e R4-03 para artefatos.
- Padrões: Knowledge transversal; time-box como saída; "Re-Add Topic to Backlog"; hierarquia de saídas de detecção.
- Pontos fortes: três tipos com procedimentos distintos; baseline como entregável reutilizável; critérios de entrada do M-ATH.
- Limitações: nenhum critério de saída formal; veredito binário (validated/disproved) sem "inconclusivo" no texto primário; a CTI fica subespecificada.
- Aplicabilidade: espinha do hunt individual. O baseline é a modalidade mais barata de iniciar sobre Datadog/SecOps [INFERÊNCIA].
- Cobertura: lidos a fundo intro, hypothesis, baseline, M-ATH e deliverables (WebFetch). Ficaram pendentes "Measuring Hunting Success" e "Turning hunts into detections". A URL "peak-hunt-outcomes-deliverables" deu 404; a correta é "key-threat-hunting-deliverables-with-peak". O ebook PDF é *gated* e não foi lido.

### R4-02 — Cisco-Talos/PEAK (repositório)
- Conteúdo · https://github.com/Cisco-Talos/PEAK · ok · Apache-2.0 · último commit em `main` em 2024-02-15 (`pushed_at` 2026-08-09 vem de branch de dependabot `keras-3.15.0`). Não arquivado, 53 estrelas.
- Finalidade: conteúdo de exemplo do PEAK.
- Maturidade: baixa como "template". Na prática são 4 hunts de exemplo, 3 deles M-ATH.
- Funcionalidades verificadas: `dictionary_dga_classifier/` (notebooks M-ATH + modelo pré-treinado), `similarity_comp_via_euclidean_distance/` (extensões Chrome mascaradas), `text_vectorization_of_user_agent_strings/README.md` (aponta para código externo), `hunting_cryptominers/README.md` (aponta para blog, BOTSv3). [FATO] **Não há templates de hunt no repositório.**
- Padrões: um diretório por hunt, com README que descreve método e artefatos.
- Pontos fortes: exemplos M-ATH reprodutíveis (notebook + dados).
- Limitações: estático desde 2024; não traz os templates citados no briefing.
- Aplicabilidade: baixa. M-ATH exige dados rotulados e infraestrutura de notebook. [INFERÊNCIA] O DGA por dicionário e a similaridade de nomes interessam ao abuso de marca, mas sobre dados de DNS que o harness não tem.
- Cobertura: árvore inteira e todos os READMEs. Os notebooks não foram executados (regra do brief).

### R4-03 — THORCollective/HEARTH (templates PEAK e biblioteca de hipóteses) — *substituto* dos "templates originais"
- Biblioteca de conteúdo + pipeline · https://github.com/THORCollective/HEARTH · ok · MIT · último commit 2026-11-22 · 368 estrelas
- Finalidade: biblioteca comunitária de hipóteses no formato PEAK (Flames = H, Embers = B, Alchemy = M) e templates de execução.
- Maturidade: média-alta como conteúdo (contagem local: Flames 522, Embers 77, Alchemy 70 arquivos), com CI de schema e de injection. A qualidade das hipóteses não foi avaliada aqui.
- Funcionalidades verificadas:
  - `Kindling/PEAK-Template.md`: Prepare (hipótese, requestor, timeframe), ABLE com Evidence = `Source / Key Fields / Example`, "Related Tickets" por papel (SOC/IR, TI, DE, Red Team), Threat Intel & Research ("Historical Prevalence & Relevance"), Execute (Initial Query → Refined Query + justificativa, Visualization, Detection Logic), Act (resumo "proved or disproved", tabela de findings com ticket), K (ajustes, "Should this hunt be automated as a detection?", follow-ups, feedback por equipe). IMPLEMENTED (template).
  - `Kindling/Hunt-Template.md`: frontmatter `id, category, hypothesis, tactics, techniques, tags, submitter` e opcionais `severity, status: current|stale|retired, related_hunt_ids, required_data_sources, false_positive_notes, detection_queries[]`. IMPLEMENTED; `scripts/tests/test_hunt_schema.py` existe.
  - `scripts/generate_from_cti.py`: CTI → hipótese por Claude. O prompt (l.203-245) impõe "exactly ONE MITRE ATT&CK technique", hipótese em 4 partes (ator genérico, comportamento preciso, objetivo tático, alvo), nome de ator fora da hipótese, e já usa as táticas do v19 ("Defense Evasion no longer exists"). IMPLEMENTED; qualidade UNVERIFIED.
  - `scripts/duplicate_detection.py`: similaridade 0–100 por LLM contra as hunts existentes. IMPLEMENTED.
  - `scripts/check_hunt_injection.py`: sinaliza caracteres invisíveis e texto que se dirige a assistentes, porque "Hunt text is served to users' AI tools by the HEARTH MCP server". IMPLEMENTED.
- Arquivos relevantes: os citados, mais `.github/workflows/process-cti-issue.yml`, `validate-hunt-schema.yml`, `hunt-injection-check.yml`, `mcp/`.
- Padrões: P4, P11; CTI-URL → hipótese → revisão humana via PR.
- Pontos fortes: é o template PEAK mais completo encontrado; liga hunt a tickets de outras equipes; tem `status` para envelhecimento.
- Limitações: as hipóteses são "firm language" ("Threat actors are…") sem critério de refutação; nenhum campo de veredito tri-estado no frontmatter; o template de execução é Splunk-cêntrico nos exemplos.
- Aplicabilidade: alta como fonte de formato. Média como fonte de hipóteses (genéricas, Windows-cêntricas; não vi foco em fraude bancária BR, e não verifiquei por grep).
- Cobertura: README, `Kindling/*`, um exemplo de Flames, prompts e cabeçalhos dos scripts. Ficaram pendentes o servidor MCP (`mcp/`) e a avaliação de amostra das hipóteses. A análise do HEARTH como harness ou MCP cabe a outra frente.

### R4-04 — Cisco-Talos/PEAK-Assistant (registro mínimo; harness é de outra frente)
- Harness agêntico · https://github.com/Cisco-Talos/PEAK-Assistant (anunciado como `cisco-foundation-ai/PEAK-Assistant`, que redireciona) · ok · MIT · 2026-06-01 · 66 estrelas
- Finalidade: automatizar o *Prepare* do PEAK hypothesis-driven: pesquisa pública e local → hipótese → refinamento → ABLE → descoberta de dados no SIEM → plano de hunt. [DOC, blog Cisco 2026-01-29]
- Funcionalidades verificadas: módulos `peak_assistant/{research_assistant,hypothesis_assistant,able_assistant,data_assistant,planning_assistant}` (~8 mil linhas Python). `evaluations/hypothesis-eval/hypothesis_evaluator.py` usa 8 critérios por LLM: Assertion Quality, Specificity, Scope Appropriateness, Technical Precision, Observable Focus, Detection Independence, Grammatical Clarity, Logical Coherence. IMPLEMENTED (eval); qualidade UNVERIFIED.
- Padrões: separação de equipes de agentes para dado local ("to limit data leakage") [DOC]; avaliação de hipótese por rubrica.
- Limitações: só cobre Prepare, como o A01/A02 do corpus anterior (M-01). Nenhum critério de refutabilidade na rubrica. A "Detection Independence" penaliza citar SIEM, o que é coerente com a portabilidade da hipótese.
- Aplicabilidade: a rubrica de 8 critérios + um 9º de refutabilidade dá um eval barato de hipóteses [OPORTUNIDADE].
- Cobertura: árvore, README do eval e grep dos critérios. O fluxo agêntico não foi lido (fora do escopo desta frente).

### R4-05 — TaHiTI (Targeted Hunting integrating Threat Intelligence), FI-ISAC NL
- Metodologia · landing https://www.betaalvereniging.nl/en/safety/tahiti/ (**301 → https://www.nvb.nl/themas/veilig-bankieren/fi-isac/tahiti/, página sem o conteúdo TaHiTI**); PDF pedido https://www.nvb.nl/media/rygbrwew/def-tahiti-threat-hunting-methodology.pdf (**404**, também sem cópia no Wayback). *Substituto lido:* `https://www.betaalvereniging.nl/wp-content/uploads/DEF-TaHiTI-Threat-Hunting-Methodology.pdf` (link da landing arquivada em 2024-03-28; 38 p., v1.0, 17.12.2018, CC BY 4.0) e o whitepaper curto (10 p., 2019, re-hospedado em `/wp-content/uploads/2026/03/`).
- Finalidade: metodologia de hunting do setor financeiro holandês, integrada à CTI.
- Maturidade: doutrina estável; autores de de Volksbank, Rabobank, ING, ABN AMRO e FinancialCERT. [EXTERNO, não verificado] Um post no LinkedIn fala em v2 (54 p.), com novos gatilhos (lacunas de cobertura, investigação forense) e um passo "Simulate attack". Não encontrei o PDF da v2.
- Funcionalidades verificadas (documento):
  - Definição e negativas (§2.1): hunting não é pentest/red team, não é busca de IoC, não é monitoramento, não é IR, não é "simply running a query in a tool" ("if a tool can do it autonomously, it is not hunting"), não tem resultado garantido. [DOC]
  - Tipos (§2.4): Sqrrl lista 5 (data-driven, intelligence-driven, entity-driven, TTP-driven, hybrid). TaHiTI reduz a *structured* (por hipótese) e *unstructured* (data-driven, só como fonte de gatilho). Declara-se "in essence an intelligence-driven methodology", que também cobre TTP-driven e entity-driven. [DOC]
  - Pirâmide da Dor (§2.5): foco nas 3 camadas de cima. Informação das camadas de baixo "will not trigger the threat hunting process" (§4.2.1). [DOC]
  - HMM (§2.6): HMM0 e HMM1 não contam como hunting na definição do documento; HMM2 conta, desde que vá além de IoC. [DOC]
  - CTI (§3): tático/operacional/estratégico; "actionable" = stakeholder-focused, usable, credible (com o aviso de fontes que se copiam), clear & concise. [DOC]
  - Três vínculos CTI↔TH (§3.4): ponto de partida; contextualização e pivô ("may lead to extending the scope of the hunt, adding new data to the hunt, refining the hunting hypothesis or generating ideas for subsequent hunts"); hunting gerando intel (perfil de atacante, compartilhamento em ISAC). [DOC]
  - Processo (§4): **Initiate** (1 Trigger; 2 Investigation abstract → backlog), **Hunt** (3 Define/Refine: enriquecer o abstract com MITRE, TI, classificação kill chain, recursos, hipótese refinada, fontes de dados com acesso/formato/detalhe, técnicas de análise; 4 Execute: retrieve, analyze, TI integration, validate), **Finalize** (5 Document findings; 6 Update backlog + Handover). [DOC]
  - Gatilhos (§4.2.1): TI (camadas altas), o próprio hunting, monitoramento (use cases incompletos, MaGMa), IR (incidentes históricos de causa-raiz não resolvível; red team), outros (expertise, crown jewels/attack trees, ATT&CK, intuição). [DOC]
  - Prioridade (§4.2.2): risco; campanhas ativas e atores mirando o setor no topo; também detecção existente, prevenção existente e uso do TTP *in the wild*. [DOC]
  - Hipótese boa (§4.3.1, citando Kothari): clara, testável (a hipótese de ausência é intestável), limitada e específica, consistente com fatos conhecidos (a TI é fonte de fatos), testável em tempo razoável (time-box). [DOC]
  - Validação (§4.3.2): *proven* / *disproven* ("difficult and risky") / *inconclusive* (dado insuficiente, técnica errada, escopo estreito ou hipótese errada → volta ao passo 3). [DOC]
  - Handover (§4.4.2): IR, monitoramento, TI, gestão de vulnerabilidades, outros. [DOC]
  - Viés (§4.5): confirmação, ancoragem, disponibilidade; ACH para equipes maduras. [DOC]
  - Métricas (§5): dwell time dos achados, incidentes gerados, use cases criados/atualizados, intel criada (qualitativa), recomendações, vulnerabilidades, conhecimento/visibilidade/técnicas/fontes novas. [DOC]
  - Anexo A (template do abstract) e Anexo B (MaGMa for TH: L1 kill chain, L2 técnicas, L3 resultados; tempo de hunting por L2; tendência de dwell time). [DOC]
- Papéis: equipe de hunting; equipe de TI (colabora na integração durante a análise); IR (recebe o handover; "incident response always takes precedence over hunting"); monitoramento; stakeholders (SOC, risco, CISO); jurídico/privacidade para o mandato (§2.1).
- Padrões: P2, P7, P8, P10; o gatilho "da camada alta da pirâmide".
- Pontos fortes: é a única metodologia primária que trata o fluxo inverso TH→CTI e o backlog como objetos; foi escrita por bancos.
- Limitações: 2018, sem detalhe de query nem de telemetria; o "inconclusivo" não separa "não testado" de "testado sem visibilidade" (a methodology-review cláusula 10 resolve isso); a MaGMa (planilha) não foi obtida.
- Aplicabilidade: muito alta para o fluxo CTI↔TH do banco.
- Cobertura: **PDF v1.0 lido por inteiro** (38 p.), whitepaper conferido. A v2 e a ferramenta MaGMa ficaram pendentes.

### R4-06 — MITRE TTP-Based Hunting (MTR180158)
- Relatório técnico · https://www.mitre.org/news-insights/publication/ttp-based-hunting (**403** para fetch automatizado) · PDF `prs-19-3892-ttp-based-hunting.pdf` lido via Wayback (snapshot 2026-10-01) · © MITRE, Public Release 19-3892 · março 2019 (PDF revisto em 2021-11). Autores: Daszczyszak, Ellis, Luke, Whitley. Patrocínio: USCYBERCOM.
- Finalidade: método de hunting baseado em TTP, agnóstico de produto, com requisitos de dados.
- Maturidade: doutrina madura; base de CAR, Summiting the Pyramid e do modelo de detecção do ATT&CK.
- Funcionalidades verificadas (documento):
  - Espaço de análise (§1.2): tempo, terreno, comportamento. Terreno restrito "to where defenders have authority to operate". [DOC]
  - Comparação IOC × anomalia × TTP (§1.3): IOC é frágil e posterior ao fato; anomalia tem FP alto e "defining 'normal' behavior is often a futile exercise"; TTP é robusto porque a tecnologia restringe as técnicas. "These three detection approaches are not mutually exclusive." [DOC]
  - "V" (§2.1): à esquerda, Characterization (Gather Data & Develop Malicious Activity Model → Develop Hypotheses & Abstract Analytics → Determine Data Requirements: coleta + modelagem, CAR object:action); no vértice, **Filter** (§2.3: tempo, terreno, comportamento); à direita, Execution (Identify & Mitigate Collection Gaps: presença e validade da fonte por análise de frequência e consistência entre fontes; novos sensores com OPSEC; alternativas → Implement & Test Analytics com alias de data model → Hunt: tune → evaluate hits → causas de FP (admin, dev, misconfig, o próprio hunt, insider) → document (adversary timeline, host/user/malware list, activity graph) → contexto → investigar para trás e para a frente → similar behavior → respond) → Report. [DOC]
  - Priorização de TTPs (§2.2.1): uso por adversários (heatmap, com viés de reporte), dados disponíveis, ciclo de vida (fases iniciais), gargalo da técnica, diferenciação benigno × malicioso, combinação. [DOC]
  - Hipótese = abstract analytic baseado em "behavioral invariants of a technique" (§2.2.2). [DOC]
  - Filtro por ator: "should not be used to deselect TTPs" (§2.3). [DOC]
  - Resultado vazio (§2.4.3.1): não prova ausência; pode ser excesso de ajuste; relaxar uma dimensão de cada vez. [DOC]
  - Implicações para inteligência (§3.2): extrair TTPs além de IOCs em toda análise; TTPs observados entram em futuras análises e coleta. [DOC]
  - Teste de analytic (§3.1): recall em ambiente de teste, precision com background realista, robustez à evasão via emulação. [DOC]
- Padrões: P3, P6; sensores contínuos são preferíveis a forense para hunting; alias de data model (precursor do "seam" T-04 da pesquisa anterior).
- Pontos fortes: separação portátil × terreno; checagem de presença e validade do dado antes de caçar; artefatos de documentação concretos.
- Limitações: Windows/host-cêntrico; sem template de registro; sem veredito tipado.
- Aplicabilidade: alta como camada de requisitos de dados. As listas host/user/malware e o activity graph casam com o `iocs.csv` e o `evidence-log.md` existentes [INFERÊNCIA].
- Cobertura: **PDF lido por inteiro.** A "análise de abstração" pedida no briefing não aparece com esse nome no relatório ("right level of abstraction", §1). O desenvolvimento formal está em Summiting the Pyramid (R4-13).

### R4-07 — MITRE ATT&CK: Data Sources → Data Components → Detection Strategies/Analytics (v17→v20)
- Base de conhecimento · https://attack.mitre.org/ · ok · licença ATT&CK (uso livre com atribuição) · v20.1 em 2026-10-13
- Finalidade: vocabulário de TTPs e, desde o v18, de detecção.
- Funcionalidades verificadas:
  - Versões: v17.1 (2025-04-22), v18.1 (2025-10-28), v19.2 (2026-04-28), v20.1 (2026-10-13). [FATO, `/resources/versions/`]
  - v18: "Detections in techniques have been replaced with Detection Strategies"; Data Sources deprecadas; Data Components com mudança maior (v1→v2). Enterprise: 691 Detection Strategies, 1.739 Analytics, 106 Data Components. [FATO, `/resources/updates/updates-october-2025/`]
  - Estrutura (ex. `DET0455` "Abuse of PowerShell for Arbitrary Execution" → T1059.001 → `AN1252` Windows): Log Sources em tabela `Data Component | Name | Channel` (ex.: Process Creation DC0032 | WinEventLog:Sysmon | EventCode=1) e Mutable Elements (`CommandLinePattern`, `ParentProcessName`, `TimeWindow`, `LoadedModuleList`, `ScriptBlockLengthThreshold`). [FATO, página DET0455]
  - Definição: "Detection strategies define high-level approaches for detecting specific adversary techniques… containers that organize multiple platform-specific analytics". [FATO]
  - v19: divisão de Defense Evasion em Stealth e Defense Impairment; +8 Detection Strategies Enterprise; Data Components com 10 mudanças maiores (ex.: Process Access v2→v3). [FATO, `/updates-april-2026/`]
  - v20: [EXTERNO, SecurityWeek/gbhackers] +15 Detection Strategies (6 Enterprise, 9 ICS), técnicas de IA (prompt injection direta e indireta). Os totais 703/1.770 vêm de fonte secundária e não foram verificados.
- Padrões: P5. Os Mutable Elements são o equivalente oficial de `parameters[]` nomeados, que a pesquisa anterior constatou ausentes em todas as bibliotecas de hunt (08 §T4→T5).
- Limitações: Log Source fala em nomes de canal de produto (Sysmon, WinEventLog). Não há mapeamento para UDM nem Datadog; ele precisa ser construído. Analytics são *pseudo-lógica* e não query executável [INFERÊNCIA a partir de DET0455].
- Aplicabilidade: alta. [DOC] O MCP do harness (`mitre-mcp` 0.4.0) não expõe essa camada.
- Cobertura: páginas oficiais de versões, updates v18/v19 e uma detection strategy. O STIX bundle e o ATT&CK Data Model docs não foram lidos. Recomendo lê-los na frente de telemetria/detecção.

### R4-08 — "Agents on the Hunt" (Line of Departure, Gray Space, edição 2026)
- Artigo · https://www.lineofdeparture.army.mil/Journals/Gray-Space/Archive/2026-Edition/Agents-on-the-Hunt/ · **403** (curl, WebFetch e subagente web-fetch; sem cópia no Wayback; CDX vazio para `Journals/Gray-Space/*`) · licença n/d · data n/d
- Finalidade, maturidade e funcionalidades: **indisponível**. Nada do conteúdo foi lido nem inferido.
- Contexto [EXTERNO, não substitui o artigo]: DefenseScoop (2026-08-19) e Federal News Network (2026-10) relatam que o ARCYBER tem uma força-tarefa (Task Force Lexington) desenvolvendo agentes para papéis de *cyber protection team*, incluindo hunting, e o piloto Project Griffin. Os agentes são treinados em sandbox e ganham acesso à rede aos poucos, sob supervisão humana. As fontes divergem sobre o grau de autonomia.
- Cobertura: indisponível. Pendente: obter o texto (PDF da edição, ou o usuário colar o conteúdo).

### R4-09 — Sqrrl Threat Hunting Reference Model (Hunting Loop, HMM, Hunt Matrix)
- Metodologia (arquivo histórico) · https://www.threathunting.net/sqrrl-archive · ok (PDFs das partes 2 e 3 baixados de `threathunting.net/files/`) · sem licença · 2015-10-28 (Loop), 2015-11-19 (Matrix). A Sqrrl foi adquirida pela AWS em 2018.
- Funcionalidades verificadas (documento):
  - Hunting Loop: hipótese (a partir de "friendly and threat intelligence", modelos de ataque e do que já é coberto por alerta) → investigar via ferramentas e técnicas (linked data, stack counting, clustering) → **descobrir novos padrões e TTPs** ("This step is the definitive success criteria for a hunt") → informar e enriquecer analytics (automatizar; gerar "friendly intelligence": mapas de rede, inventários). [DOC]
  - Hunt Matrix: cruza os 4 passos do loop com HMM0–4. Hipótese amadurece com "intel that you have at your disposal". [DOC]
  - HMM (Bianco, 2015-10-11, detect-respond.blogspot.com): HMM0 Initial (só alerta), HMM1 Minimal (alguma coleta e busca de IoC), HMM2 Procedural (aplica procedimentos de terceiros), HMM3 Innovative (cria procedimentos), HMM4 Leading (automatiza todo hunt bem-sucedido). [DOC]
  - 5 tipos (Sqrrl, "5 types of threat hunting", citado por TaHiTI §2.4): data-driven, intelligence-driven, entity-driven, TTP-driven, hybrid. [DOC, via TaHiTI; o post original não foi lido]
- Padrões: *friendly intelligence* como saída de hunt (conhecimento do próprio ambiente) é a forma mais antiga de "hunting retroalimenta conhecimento".
- Limitações: material de marketing de 2015, ligado a uma plataforma extinta; o sucesso definido como "descobrir TTP novo" desvaloriza o hunt negativo.
- Aplicabilidade: a matriz HMM × loop serve como régua de maturidade do programa.
- Cobertura: Loop e Matrix lidos por inteiro; HMM lido no post original. O "5 types" ficou pendente no original.

### R4-10 — SANS, "Generating Hypotheses for Successful Threat Hunting" (Lee & Bianco, 2016-08-15)
- White paper · https://www.sans.org/white-papers/37172/ · ok (página) · **PDF restrito a membros** (o Wayback guarda só a página) · copyright SANS
- Correção: o briefing atribui o paper a "Lee & Lee". Os autores são **Robert M. Lee e David Bianco**. [FATO, página arquivada do Reading Room]. (Lee & Lee é a dupla do *SANS 2017 Threat Hunting Survey*, citado pelo MITRE.)
- Funcionalidades: o resumo diz que "explores three types of hypotheses and outlines how and when to formulate each". [EXTERNO, resumos secundários; o paper não foi lido] Os três tipos são *intelligence-driven*, *situational-awareness-driven* (crown jewels, avaliação de risco) e *domain-expertise-driven*.
- Aplicabilidade: a tipologia de *origem* da hipótese alimenta a faceta `gatilho` (P1).
- Cobertura: só o resumo. Pendente: o PDF.

### R4-11 — Splunk "Hunting with Splunk: The Basics"
- Série de blog · não verificada nesta sessão · —
- Cobertura: **não lida** (o tempo foi priorizado para fontes primárias de metodologia). [HIPÓTESE] É conteúdo técnico de SPL (stack counting, LFO), sem metodologia própria além do que o PEAK formalizou depois. Ficou pendente.

### R4-12 — FIRST CTI SIG — Priority Intelligence Requirements
- Currículo · https://www.first.org/global/sigs/cti/curriculum/pir · ok · FIRST · data n/d
- Funcionalidades verificadas (documento): "priority intelligence requirements (PIRs) are just one of the tools used to identify and manage risks"; "PIRs are not infinite, they must be limited and well-scoped to key decision points / COAs"; "PIRs are not static"; criados por grupo de trabalho de risco (executivo, jurídico, RH, financeiro, marketing, segurança interna, segurança de produto); "the collection or PIR manager creates the PIRs". [DOC] A página **não** define SIR nem EEI e **não** menciona threat hunting.
- SIR/EEI [EXTERNO, literatura de inteligência e guias de prática]: PIR = pergunta ligada a uma decisão; SIR = subpergunta específica; EEI = dado concreto que responde à SIR e orienta a coleta.
- Aplicabilidade: o PIR dá *prioridade* ao backlog; a SIR/EEI vira *requisito de coleta*, que no hunting é requisito de telemetria [INFERÊNCIA].
- Cobertura: página PIR e índice do currículo. Pendentes: os módulos "Methods and Methodology" e "Source Evaluation".

### R4-13 — Pyramid of Pain e Summiting the Pyramid
- Modelo · Pyramid of Pain: Bianco, 2013 (http://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html; não relido, citado por TaHiTI §2.5 e MITRE §1.3.1) · Summiting the Pyramid: https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/ · ok · v4.0.0 (copyright 2023–2026) · CTID
- Funcionalidades verificadas: Summiting define níveis de robustez de analytic, de 5 "Invariant Behaviors / Core to Technique" a 1 "Ephemeral", e colunas de observabilidade (A Application, U User-Mode, K Kernel-Mode, P Payload Visibility, H Header Visibility). [DOC, página índice; as definições completas não foram lidas]
- Aplicabilidade: dá uma métrica de *nível* para a faceta "IOC↔TTP" do P1, e um critério para promover um achado de hunt a detecção: só promover se o analytic estiver em nível ≥3 [HIPÓTESE].
- Cobertura: página índice. Pendente: a metodologia de pontuação.

### R4-14 — Diamond Model e Cyber Kill Chain
- Modelos · Caltagirone, Pendergast, Betz (2013, citado por TaHiTI §4.3.2 via activeresponse.org); Hutchins, Cloppert, Amin (Lockheed Martin, 2011, citado por TaHiTI §4.3.1 e MaGMa L1) · **não relidos nesta sessão**
- Uso pelas metodologias lidas [FATO, citações em TaHiTI]: o Diamond organiza o *pivô* de integração TI durante a análise (adversário, capacidade, infraestrutura, vítima); a Kill Chain é a *classificação* do hunt (abstract e MaGMa L1).
- Aplicabilidade: o Diamond tem eixos que casam com as entidades do caso (IOC de infraestrutura, família, vítima/marca). A Kill Chain é alternativa ao ATT&CK para agregar cobertura de hunting.
- Cobertura: só pelo uso nas fontes primárias.

### R4-15 — Detection Engineering Maturity Matrix (Kyle Bailey)
- Modelo · https://detectionengineering.io/ · ok · abr/2021, atualizado set/2022 · licença n/d
- Funcionalidades verificadas: categorias People, Process, Technology, Detection; níveis Defined, Managed, Optimized. CTI: no Managed, "prioritized in an ad-hoc way with little to no input from threat intel"; no Optimized, "prioritized using input from threat intel, and threat modeling". Testes: no Optimized, "Version control, review and approval, linting, and testing are baked into the deployment pipeline". Hunting: não há subcategoria; a mais próxima é Threat Operations. [DOC]
- Aplicabilidade: régua para o *lado DE* do handover TH→DE; não é metodologia de hunting.
- Cobertura: página principal.

### R4-16 — Relatórios setoriais (fraude bancária BR) — [EXTERNO]
- ESET, série "Latin American banking trojans" (2019–2021) e "The dirty dozen of Latin America" (2021-12-15), https://www.welivesecurity.com/2021/12/15/dirty-dozen-latin-america-amavaldo-zumanek/ : Amavaldo, Casbaneiro, Mispadu, Guildma, Grandoreiro, Mekotio e outros; phishing como vetor dominante; MSI como primeiro estágio desde 2019; expansão para Espanha e Portugal. ESET ETeC 2024 sobre a participação na disrupção do Grandoreiro (2024).
- Kaspersky Securelist, "Maverick" (2025), https://securelist.com/maverick-banker-distributing-via-whatsapp/117715/ : propagação por WhatsApp Web, LNK em ZIP, checagem de locale BR, 26 bancos, sobreposição de código com Coyote. Trend Micro atribui a "Water Saci"; Sophos (2025) chama de worm de WhatsApp.
- Cleafy (2023), https://cleafy.com/cleafy-labs/pixpirate-a-new-brazilian-banking-trojan : PixPirate, Android, abuso de acessibilidade, ATS que insere transferência PIX.
- ESET (2025), https://www.welivesecurity.com/pt/cibercrime/o-que-aprendemos-com-o-caso-da-cm-software/ e imprensa: incidente na C&M Software (prestadora de conexão ao SPB/PIX), 2025-07, credenciais legítimas, funcionário cooptado segundo a polícia; valores divergentes entre fontes.
- Cobertura: resumos via busca; os relatórios não foram lidos na íntegra. Servem como exemplos de gatilho, não como inteligência validada.

### R4-17 — Pesquisa anterior (delta)
- `docs/research/threat-hunting-benchmark/reviews/methodology-review.md` e `08-hunting-lifecycle-assessment.md` (2026-10-13), lidos por inteiro.
- O que continua válido: M-01 (corpus de Plan, sem Execute/Report), M-02 (refutabilidade n=1), M-03 (veredito tri-estado), M-09 (gap como entregável), M-11 (denominador de população), M-12 (janela), M-14 (hipótese fundida em descrição, `hunt_method` ausente), contrato de 13 cláusulas (§5), modelo de 13 etapas + 3 gates (08 §1.1) e a tabela "onde NÃO usar agente" (08 §5).
- O que mudou ou se corrige:
  - Os *ativos do projeto* citados no 08 (§3: "19 coletores, `dedup_hash`, `v_saude_fontes`, PIRs", `run_intel.py`, `ai_relevance`) **saíram do repositório** com a pipeline. O placar "T0 Trigger PARCIAL" e "T7 ANÁLOGO (forte)" vale para `../CTI-pipeline` e não para este harness. Para este harness, T0 = AUSENTE (sem PIR, sem watcher) e T7 = PARCIAL (só no `dorkctl`: `zero_results_inconclusive`). [FATO]
  - M-08 deve ser qualificado: existe instrumento de avaliação de hipótese (PEAK-Assistant, 8 critérios LLM-judge) sem critério de refutação e sem validação de concordância (R4-04).
  - M-07 (fidelidade PEAK): o PEAK canônico confere com o que três autores relataram. O "Knowledge" é transversal ("each phase integrates Knowledge") e o ABLE está no artigo hypothesis-driven, não na introdução. [FATO, artigos lidos]
  - Correção 1 do 08 ("Telemetry Mapping precede e pode matar a hipótese") é corroborada por duas fontes primárias independentes: TaHiTI §4.3.1, "Determine data sources… if access… is already in place, if the format… is usable… sufficient detail", e MITRE §2.4.1.1, "Confirm Existing Data Sources – Presence and Validity".
  - A aresta de retorno "inconclusivo → define/refine" que o 08 modela como GATE C → T2 está **literalmente** no TaHiTI §4.3.2 ("The hunter can cycle back to the first step (define / refine)").

---

## 3. Análise aprofundada

### 3.1 Questão 1 — Modalidades: o que cada uma é de fato

#### 3.1.1 Por que não são equivalentes

As fontes primárias usam três taxonomias que não se alinham. Isso é [FATO] nos documentos citados:

- **PEAK** classifica pela *forma de raciocínio*: hypothesis-driven, baseline (EDA), model-assisted.
- **Sqrrl** (via TaHiTI §2.4) classifica pela *origem e foco*: data-driven, intelligence-driven, entity-driven, TTP-driven, hybrid.
- **TaHiTI** classifica pela *estrutura*: structured (hipótese) e unstructured (exploratório, aceito só como gatilho).
- **MITRE** classifica pelo *tipo de sinal*: IOC, anomalia, TTP. Diz que "are not mutually exclusive".

[INFERÊNCIA] Essas taxonomias são eixos diferentes do mesmo objeto. Um hunt "intelligence-driven, TTP-based, entity-scoped, hypothesis-driven, executado como retrohunt" é coerente porque cada termo responde a uma pergunta diferente. Daí o descritor em facetas (P1).

#### 3.1.2 Tabela de taxonomia

Legenda da coluna **Categoria**: MOD = modalidade de hunting (tem forma própria de raciocínio); GAT = fonte de gatilho ou priorização; ESC = dimensão de escopo; TEC = técnica analítica; TMP = modo temporal de execução; INV = atividade de investigação/IR; TRI = triagem de alerta; DE = engenharia de detecção; IOC = busca de indicador; GUA = rótulo guarda-chuva.

| Modalidade | Categoria | Metodologia própria? | Ponto de partida | Hipótese explícita? | Saída típica | Precisa de telemetria interna? | Coexiste como… | Banco BR + SecOps/Datadog | Harness hoje |
|---|---|---|---|---|---|---|---|---|---|
| Hypothesis-driven | **MOD** | **Sim**: PEAK H; TaHiTI (structured); Sqrrl Loop | tópico → hipótese testável | Sim, por definição | veredito + entregáveis PEAK | Sim (salvo o análogo externo) | eixo "raciocínio", combinado com qualquer gatilho | Alta: espinha de todo hunt sobre SecOps | Só externo (`dork-threat-hunt` §1) |
| Baseline / EDA | **MOD** | **Sim**: PEAK B | uma fonte de dados | Não (pergunta exploratória) | data dictionary, estatísticas, outliers benignos conhecidos, gaps | Sim | alimenta hipóteses; prepara anomaly | **Alta e barata**: Datadog (APIs do canal digital, cloud audit) e SecOps (autenticação) | Ausente |
| Model-assisted (M-ATH) | **MOD** | **Sim**: PEAK M (com critérios de entrada) | problema que métodos simples não resolvem | Opcional | modelo, leads, risk notables | Sim + dados rotulados | apoia H ou B | Média/baixa no início: exige rotulagem (ex.: DGA, lookalike) | Ausente |
| TTP-based | **MOD** (caracterização) | **Sim**: MITRE MTR180158 ("V") | técnica ATT&CK / invariante | Sim (abstract analytic) | analytic testado, requisitos de dados | Sim | forma de escrever a hipótese do H | Alta para ransomware, acesso privilegiado e insider (SecOps) | Ausente (só consulta TTP de grupo) |
| Behavioral | **GUA** | Não (≈ TTP-based / IoA) | comportamento | — | — | Sim | sinônimo do nível alto da Pirâmide | — | — |
| Anomaly | **TEC** | Não (técnica dentro de B/M; MITRE adverte sobre FP) | distribuição | Não | outliers | Sim | técnica de Execute | Útil para fraude de canal digital, onde o volume favorece estatística [INFERÊNCIA] | Ausente |
| Data-driven | **GUA** (= unstructured) | Não (TaHiTI só como gatilho) | dados disponíveis | Não | pistas | Sim | vira baseline quando é feito com método | Fazer como B | Ausente |
| Intelligence-driven | **GAT** | Integração descrita no TaHiTI | relatório/feed de CTI | Gera hipótese | hipótese priorizada | depende | gatilho de H/TTP | **Alta**: o banco tem CTI e MISP | A CTI existe e não gera hunt |
| Actor-oriented | **GAT** (subtipo intel) | Não; MITRE: priorizar, não descartar | ator e seus TTPs | Gera hipótese | pacote de hipóteses por TTP | depende | ordem do backlog | Média: atores BR são sobretudo de fraude contra cliente | `cti-investigation` fluxo Ator (só pesquisa) |
| Campaign | **GAT** (+ pacote IOC+TTP+janela) | Não | campanha com janela | Gera várias | sweep + hunts TTP com janela da campanha | depende | ponte entre IOC sweep e TTP | Alta para phishing e trojans com campanhas datadas | Externo: `dork-threat-hunt` (âncora + `--since`) |
| Exposure-driven | **GAT** (interno) ou gestão de exposição (externo) | Não para hunting; ASM tem seus próprios métodos | ativo exposto, CVE explorada (KEV), credencial vazada | Gera hipótese "foi explorado?" | hunt de exploração no ativo + remediação | Sim (para o hunt) | gatilho de H | **Alta**: KEV × ativo exposto; credenciais de stealer × logins | `dork-exposure-audit` (descoberta, não hunt); `stealer_domain` |
| Detection gap | **GAT** | Não (TaHiTI: "incomplete use cases", MaGMa) | lacuna de cobertura | Gera hipótese | detecção nova ou gap de telemetria | Sim | ponte TH→DE | Alta quando houver inventário de regras SecOps/Datadog | Ausente |
| Incident-driven | **GAT** (pós-incidente) / **INV** (durante) | Não; TaHiTI: incidentes históricos como gatilho; MITRE §2.4.3.7 "similar behavior" | incidente | Durante: escopo de IR; depois: hipótese | escopo do comprometimento; hunt de recorrência | Sim | IR tem precedência (TaHiTI §4.4.2) | Alta (ex.: recorrência do modo C&M) | Casos `incidente` fazem CTI de IOC do incidente |
| Entity-centric | **ESC** | Não (ABLE Location; MITRE terrain) | entidade (crown jewel, conta, host) | — | — | Sim | restringe qualquer hunt | Alta: SPB/PIX, contas privilegiadas, *hosts* de integração | Externo: âncoras `--brand/--domain` |
| IOC sweep | **IOC** | Não; TaHiTI: "not hunting"; HMM1 | lista de IOCs | Não | hits | Sim | etapa dentro de campaign/incident | **Baixa como trabalho do agente**: SecOps faz IOC matching nativo [DOC, não verificado nesta sessão] | `cti-investigation` enriquece IOC e não varre telemetria |
| Retrohunt | **TMP** | Não | lógica nova + janela passada | herda | hits históricos | Sim | modo de execução de qualquer analytic ou IOC | Nativo: YARA-L Retrohunt (SecOps) [DOC]; Historical Jobs (Datadog) [DOC] | Ausente |
| Alert-driven | **TRI** | Não é hunting (TaHiTI §2.1: "not security monitoring") | alerta | Hipótese de triagem | veredito do alerta | Sim | pode *gatilhar* hunt (use case incompleto) | Fora do escopo de TH, mas é a maior demanda de SOC | Ausente |
| *Externo / infraestrutura adversária* (não listado no briefing) | **CTI-coleta** / DRP | Não nas metodologias de TH | marca, IOC, ator em fontes abertas | Sim (no harness) | candidatos validados, takedown | **Não** | gera gatilhos para hunts internos | Alta (abuso de marca, phishing, kits) | **É o que o harness pratica** |

Notas da tabela:
- [INFERÊNCIA] "Baseline" é a modalidade mais barata para começar com Datadog. Ela não exige CTI nem hipótese e produz o artefato que deixa os hunts seguintes menos ruidosos (os "known-benign outliers" do PEAK). Também é o que permite responder "o que é normal" antes de chamar algo de anomalia (o anti-padrão B01 da pesquisa anterior, 08 §T6).
- [INFERÊNCIA] IOC sweep e retrohunt de IOC são *triagem automatizável*, não hunting. TaHiTI e MITRE convergem nisso. O valor do agente está em transformar o IOC em pergunta de nível mais alto ("que comportamento gerou este C2?") e em registrar o *não-match* com escopo e janela.
- [HIPÓTESE] Para o banco, "exposure-driven" e "detection gap" talvez sejam os gatilhos de maior retorno. Os dois nascem de inventário próprio (ativos expostos, regras ativas) que o banco controla, ao contrário da CTI externa, que é ruidosa.

#### 3.1.3 Como coexistem

[INFERÊNCIA] Um descritor mínimo coerente com as quatro fontes:

```
gatilho:      intel | ator | campanha | exposicao | gap-deteccao | incidente | alerta | hunt-anterior | expertise | dados
raciocinio:   hipotese | baseline | modelo
nivel:        ioc | artefato | ferramenta | ttp            # Pirâmide; opcionalmente nível Summiting 1-5
superficie:   telemetria-interna | canal-cliente | fontes-externas
escopo:       entidade/terreno + janela                     # ABLE Location + MITRE time/terrain
tecnica:      busca | stack-count | estatistica | cluster | ml | linked-data
execucao:     ad-hoc | retro | agendada
```

A restrição que importa: `raciocinio = hipotese` exige critério de refutação; `raciocinio = baseline` exige data dictionary; `nivel = ioc` sozinho rebaixa o caso a `enriquecimento`, seguindo TaHiTI e HMM1.

### 3.2 Questão 2 — Cada metodologia: fases, entradas, saídas, critérios, papel da CTI, o que codificar

#### 3.2.1 Quadro comparativo

| | PEAK (H / B / M) | TaHiTI | MITRE TTP-Based ("V") | Sqrrl Loop + HMM |
|---|---|---|---|---|
| **Fases** | Prepare → Execute → Act, com Knowledge transversal | Initiate (Trigger; Abstract→Backlog) → Hunt (Define/Refine; Execute) → Finalize (Document; Backlog + Handover) | Characterization → Filter → Execution → Report | Hipótese → Investigar → Novos padrões/TTP → Enriquecer analytics |
| **Entrada** | tópico (H), fonte de dados (B), problema + datasets rotulados (M) | gatilho tipado | modelo de adversário (ATT&CK) + terreno | hipótese de "friendly + threat intel" |
| **Critério de entrada** | M-ATH: explícito (métodos simples insuficientes, rotulável, volume alto); H/B: implícito | abstract selecionado do backlog por prioridade de risco | dados presentes e válidos no terreno (§2.4.1.1) | nenhum |
| **Saída** | 6 entregáveis (incidente, documentação, detecções, gaps e riscos, ideias, readouts); baseline documentado (B); modelo (M) | relatório com recomendações e lições; backlog atualizado; handovers | analytics testados; timeline, listas host/user/malware, activity graph; relatório | analytics automatizados; friendly intel |
| **Critério de saída** | informal: time-box; hipótese validada ou refutada | três desfechos (proven, disproven, inconclusive → volta a Define/Refine) | resposta decidida (§2.4.3.8); sem regra para negativo | "novo padrão/TTP" é *o* critério de sucesso |
| **Artefatos** | wiki do hunt; ABLE; (HEARTH: PEAK-Template) | abstract (Anexo A); backlog; MaGMa L1/L2/L3 | requisitos de coleta e modelagem; data model (CAR) | — |
| **Papel da CTI** | uma das formas de Knowledge; TTPs de ator prioritário | **central**: gatilho, contexto e pivô, saída | fonte do modelo de adversário; extrair TTP além de IOC | fonte de hipóteses |
| **Papéis** | hunter(s); DE; SOC/IR; stakeholders | hunters, TI, IR, monitoramento, VM, jurídico/privacidade, stakeholders | analistas, team lead, dono da rede, emuladores | analistas |

#### 3.2.2 Codificável no harness × julgamento humano

Esta tabela complementa a "onde NÃO usar agente" do 08 §5 com o que cada metodologia nomeia.

| Elemento metodológico | Fonte | Codificável como | Julgamento (LLM ou humano) |
|---|---|---|---|
| Gatilho tipado + referência | TaHiTI Anexo A | enum + link obrigatório no frontmatter | escolher o gatilho certo (humano) |
| Prioridade do abstract | TaHiTI §4.2.2; MITRE §2.2.1 | campos de entrada (ator mira setor? campanha ativa? detecção existe? ativo exposto? criticidade) + ordenação determinística | os pesos (humano, revistos periodicamente) |
| Backlog e sua revisão | TaHiTI §4.2.2, Step 6 | diretório + data de última revisão + `check` que acusa abstract vencido | o que arquivar (humano) |
| Hipótese "clara, testável, limitada, consistente, em tempo razoável" | TaHiTI §4.3.1; PEAK | campos (comportamento, observável esperado, critério de refutação, time-box); rubrica LLM (PEAK-Assistant + critério 9) | redação (LLM); aceitação (humano) |
| ABLE | PEAK | seção estruturada; `Evidence` cita Data Component ATT&CK | conteúdo (LLM) |
| Disponibilidade da fonte (acesso, formato, detalhe, presença, validade) | TaHiTI §4.3.1; MITRE §2.4.1.1 | **gate determinístico**: consulta de schema + contagem por dia/host (frequência) | o que fazer com o gap (humano) |
| Filtro tempo/terreno/comportamento | MITRE §2.3 | janela ≤ retenção; seletor de população com contagem | justificativa da janela (LLM, revisada) |
| Analytic parametrizado | ATT&CK Mutable Elements; MITRE §2.4.2 | template com parâmetros nomeados; validador de sintaxe | lógica (LLM) |
| Tuning e avaliação de hits | MITRE §2.4.3.1–3 | contabilidade (iterações, linhas, custo); lista de causas de FP como checklist | decidir se é benigno (LLM + humano; *perguntar ao dono do sistema*, MITRE) |
| Viés | TaHiTI §4.5 | perguntas obrigatórias no fechamento | a resposta (humano) |
| Validação da hipótese | TaHiTI §4.3.2 | enum de 3 estados (ou 4, com "não testado", methodology-review cl. 10) + regra "inconclusivo exige causa" | o veredito (humano assina) |
| Escalonamento a IR | PEAK Execute.5; TaHiTI | gatilho que interrompe o hunt e abre caso `incidente` | a decisão (humano) |
| Entregáveis e handover | PEAK deliverables; TaHiTI §4.4.2 | checklist de destinos, cada um com estado | conteúdo (LLM), envio (humano) |
| Métricas | TaHiTI §5; MaGMa | derivadas de campos: tempo por técnica, hunts por gatilho, desfechos, detecções e gaps gerados | interpretação (humano) |
| Baseline | PEAK B | data dictionary como arquivo; estatísticas reproduzíveis por script | quais outliers são benignos (humano/dono do sistema) |
| M-ATH | PEAK M | notebook versionado | quase tudo (especialista) |

[INFERÊNCIA] O padrão se repete: o que as metodologias pedem como *disciplina* (gatilho, prioridade, checagem de dado, desfecho, handover) é codificável. O que pedem como *criatividade* (hipótese, pivô, julgamento de benignidade) é trabalho de LLM com aprovação humana. Isso coincide com a regra do 08 §5 ("o LLM propõe; o código dispõe, conta e registra"), agora ancorada em texto de metodologia primária e não só no corpus de projetos.

#### 3.2.3 Fidelidades mínimas por metodologia

Para não tratar como PEAK, TaHiTI ou MITRE algo que só usa o nome (o problema M-07 da pesquisa anterior):

- **PEAK fiel** = 3 fases + Knowledge transversal + tipo (H/B/M) declarado + ABLE (para H) + entregáveis declarados.
- **TaHiTI fiel** = gatilho tipado + abstract no backlog + Define/Refine com fontes de dados verificadas + 3 desfechos com volta em inconclusivo + backlog atualizado + handover.
- **MITRE TTP fiel** = hipótese como abstract analytic sobre invariante + requisitos de dados derivados + filtro explícito + checagem de presença e validade + analytic testado (recall/precision).

### 3.3 Questão 3 — Integração CTI↔TH

#### 3.3.1 CTI → TH: de cada objeto de inteligência ao artefato de hunt

| Objeto de CTI | Vira hipótese como… | Prioridade sobe quando… | Requisito de telemetria (EEI) | Seed de query | Candidato a detecção | Armadilha |
|---|---|---|---|---|---|---|
| **Ator** | pacote de hipóteses, uma por TTP (HEARTH: "exactly ONE technique") | o ator mira o setor/país e está ativo (TaHiTI) | Data Components das Detection Strategies dos TTPs | Analytic ATT&CK + Mutable Elements | sim, se o TTP for invariante (Summiting ≥3) | descartar TTPs "do ator errado" (MITRE §2.3) |
| **Campanha** | hipóteses de TTP **com janela** da campanha + sweep dos IOCs | campanha ativa e mesmo canal | idem + logs de e-mail, proxy, DNS na janela | IOC sweep + analytic de TTP | os TTPs, não os IOCs | tratar não-match de IOC como ausência da campanha |
| **Família de malware** | comportamentos de instalação, persistência e C2 (ex.: MSI/LNK → loader; overlay; automação de WhatsApp Web) | a família mira clientes e/ou funcionários do banco | endpoint corporativo **ou** sinais do canal digital (sessão, dispositivo) | analytic de processo / padrão de sessão | sim no endpoint; no canal é fraude, um domínio de detecção distinto | assumir que o malware do cliente aparece no EDR do banco |
| **Vulnerabilidade explorada (KEV)** | "o ativo X exposto foi explorado desde a data D?" | ativo exposto + criticidade + PoC público | logs do serviço exposto, WAF, processo filho do serviço | retrohunt desde a divulgação | regra de exploração + regra pós-exploração | a janela começar na divulgação e não antes (0-day) |
| **TTP isolado** | abstract analytic (MITRE) | gargalo da técnica; diferenciação benigno × malicioso alta | Data Components | Analytic ATT&CK | sim | escrever para a ferramenta e não para o invariante |
| **IOC** | não é hipótese (TaHiTI). Vira sweep e, se der hit, pergunta de nível mais alto | IOC de alta confiança e recente | o tipo de log que contém o campo | match exato com janela | bloqueio/watchlist, que não é detecção comportamental | "0 hits" sem janela nem cobertura |
| **Infraestrutura** (ASN, cert, hosting) | "há comunicação de hosts internos com infraestrutura de padrão P?" | padrão estável do operador (cert reusado, hosting) | DNS, proxy, TLS (JA3/JA4/SNI) | match de padrão, não de valor | sim, se o padrão for estável | fixar valor visto uma vez (B05 HUNT-0008 na pesquisa anterior) |
| **Tendência setorial** | tópico de hunt (PEAK Select Topic), ainda sem hipótese | PIR que a cobre | — | — | — | pular direto para query sem hipótese |
| **Exposição própria** (credencial em stealer, segredo indexado) | "a credencial vazada foi usada?" | credencial válida + acesso privilegiado | logs de autenticação (IdP, VPN, PSTI) | login da conta desde a data do vazamento | regra de login de conta comprometida | o achado externo ser tratado como incidente sem checar uso |

**PIR/SIR/EEI como engrenagem** [INFERÊNCIA, a partir de FIRST CTI SIG + TaHiTI]:
- O PIR dá *prioridade* e *decisão*. Ex.: "Quais operadores estão usando acesso legítimo de prestadores para movimentar recursos via PIX, e estamos expostos?"
- A SIR vira *tópico ou hipótese*. Ex.: "Credenciais de integradores PIX/SPB estão sendo usadas fora do padrão de origem e horário?"
- O EEI vira *requisito de telemetria* e *campos*. Ex.: logs de autenticação do canal de integração, IP de origem, horário, volume de mensagens por credencial.
- O hunt *responde* à SIR (com o desfecho escopado de P7), e a resposta realimenta o PIR (satisfeito, parcial, lacuna de coleta).

**Fatores de priorização** consolidados das fontes primárias: ameaça ativa contra o setor (TaHiTI), uso do TTP *in the wild* (TaHiTI; MITRE heatmap, com viés), detecção e prevenção já existentes (TaHiTI), dado disponível (MITRE), fase inicial do ciclo de vida (MITRE), gargalo da técnica (MITRE), diferenciação benigno × malicioso (MITRE), criticidade do ativo (TaHiTI crown jewels; MITRE terreno crítico) e exposição (inferência a partir de KEV × ativo).

#### 3.3.2 TH → CTI: retroalimentação sem transformar hipótese em fato

O que as fontes dizem [DOC]:
- TaHiTI §3.4.3 e §4.4.2: TTP novo vai para a TI, que o torna acionável e o dissemina, inclusive em ISAC.
- Sqrrl: "friendly intelligence" (mapas, inventários) é saída de hunt.
- PEAK: "Re-Add Topic to Backlog"; "Gaps and Risks"; documentação reprodutível.
- MITRE §3.2: TTPs observados entram em análises e coletas futuras.

O que falta nelas, e onde o harness precisa de regra própria [INFERÊNCIA]:

| Saída do hunt | Para onde vai | Status epistemológico | Regra |
|---|---|---|---|
| Achado positivo validado (atividade maliciosa) | caso `incidente` + MISP (após validação) + CTI | Confirmado/Provável, com evidência | A gravação no MISP segue a regra atual (validar e confirmar com `get_event_by_id`) |
| TTP novo observado internamente | perfil de ameaça + backlog (hunts irmãos) + DE | Confirmado *no ambiente*; a atribuição segue a regra de ACH + 2 fontes | Não promover a atribuição só porque o TTP casa com um ator (TaHiTI §3.4.1: TTPs são compartilhados) |
| Hipótese refutada | registro do hunt + backlog (`revisar em`) | **"não observado em {escopo, janela, fontes} em {data}"** | Nunca vira "ator/técnica ausente". Perde validade quando a telemetria, a intel ou a janela mudam (TaHiTI Step 6) |
| Inconclusivo | backlog + **requisito de coleta** (EEI não atendido) | lacuna | Alimenta o PIR com "não sabemos por falta de X" |
| Gap de telemetria | requisito de coleta / dono da fonte | fato sobre o ambiente | Distinguir "não logamos" de "não consultamos" |
| Baseline e outliers benignos | base de conhecimento do ambiente (friendly intel) | fato datado | Reusar como filtro com data; reavaliar quando o ambiente mudar (MITRE §2.4.3.3: misconfig altera o baseline) |
| Entidade enriquecida (host, conta, serviço) | inventário/contexto | fato datado | Não confundir o contexto do caso com verdade permanente |
| Hipótese nova (fora do escopo) | backlog | ideia | PEAK "Hunt Ideas" |

[INFERÊNCIA] A ressalva que mais importa: o MISP é o registro oficial e deve receber **achados validados** (`AGENTS.md`). Um hunt negativo não é um achado sobre um indicador e não cabe como atributo, nem como *sighting* de falso positivo. Seu lugar natural é o registro do hunt no caso, consultável depois. [HIPÓTESE, não verificado nesta sessão] Os tipos de sighting do MISP (sighting, falso positivo, expiração) não expressam "não observado em escopo S". Usá-los para isso seria mudar o significado do campo.

#### 3.3.3 Contexto setorial: onde cada ameaça é caçável

| Ameaça [EXTERNO] | Vítima principal | Onde a evidência aparece para o banco | Modalidade adequada | Fonte do banco provável [HIPÓTESE] |
|---|---|---|---|---|
| Grandoreiro, Mekotio, Casbaneiro, Mispadu (ESET; MSI como 1º estágio; phishing) | **Cliente** (PC) e, às vezes, funcionário | (a) sessão de internet banking anômala (acesso remoto, overlay, dispositivo novo); (b) phishing e C2 externos; (c) endpoint corporativo, se funcionário for alvo | (a) baseline + hipótese no canal digital; (b) externo (harness atual); (c) TTP-based no endpoint | (a) Datadog/APM ou o antifraude; (c) SecOps (EDR) |
| Maverick/Coyote (Kaspersky, Trend "Water Saci"; WhatsApp Web) | Cliente e funcionário (WhatsApp Web em desktop corporativo) | endpoint corporativo: LNK/ZIP → .NET, automação de navegador; externo: infraestrutura | TTP-based (endpoint) + campanha | SecOps |
| PixPirate (Cleafy; ATS Android) | Cliente (mobile) | padrão de transação/sessão no app (ATS: transferência inserida automaticamente) | baseline/anomalia no canal mobile; não é TH corporativo clássico | logs do app/back-end (Datadog?) e antifraude |
| Incidente C&M Software (ESET 2025; PIX/SPB; credencial + insider) | Instituição/prestador | identidade e acesso privilegiado nas integrações; volume atípico de mensagens | TTP-based (Valid Accounts) + entity-centric (crown jewel SPB) + incident-driven (recorrência) | SecOps (IdP, VPN, PAM) + logs da integração |
| Ransomware (geral) | Instituição | endpoint, identidade, rede, backup | TTP-based clássico (MITRE "V") | SecOps |
| Abuso de marca / phishing / apps falsos | Cliente e marca | fontes externas | externo (harness atual) → gatilho para hunts internos (ex.: domínios do kit em DNS/proxy) | externo + SecOps (DNS/proxy) |

[INFERÊNCIA] Para um banco brasileiro, uma parte grande da CTI setorial descreve ameaças ao **cliente**. O hunting "interno" desses casos passa pela telemetria do canal digital, mais próxima de fraude que de SOC, e pela superfície externa, que o harness já cobre. Isso justifica a faceta `superficie`, e a pergunta "onde moram os logs do canal digital e quem é o dono" passa a ser pré-requisito para os hunts mais relevantes do setor.

#### 3.3.4 Contrato mínimo do desfecho

Complementa as cláusulas 9–11 da methodology-review §5:

```
desfecho:        confirmado | refutado | inconclusivo | nao-testado
escopo:          entidades/terreno + contagem (denominador)
janela:          de, ate, justificativa
fontes:          [{fonte, disponibilidade: verificada|assumida|ausente, retencao_dias}]
data:            AAAA-MM-DD
revisar_quando:  mudanca de telemetria | nova intel sobre o TTP | AAAA-MM-DD
consumo_cti:     sighting-positivo | nao-observado-escopado | requisito-de-coleta | nenhum
```

### 3.4 Questão 4 — O que o harness pratica hoje, e com que fidelidade

#### 3.4.1 Prática real por skill

| Skill / artefato | Modalidade real (taxonomia §3.1) | Superfície | Fidelidade metodológica | Evidência |
|---|---|---|---|---|
| `cti-investigation` | enriquecimento de IOC (IOC, **não hunting**); pesquisa de ator (CTI); brand protection periódico (DRP/exposição externa) | externa (telemetria de terceiros) | Boa para CTI: MISP primeiro, ordem grátis→pago, "pare cedo", lacunas sem substituição silenciosa, veredito benigno/suspeito/confirmado por IOC. **Nenhuma hipótese**; a cadência está em prosa | [FATO] `.agents/skills/cti-investigation/SKILL.md` "Antes de começar", fluxos, "Relatório final", "Gaps conhecidos" |
| `dork-threat-hunt` | hypothesis-driven **externo** com gatilho de marca/IOC/ator/família; campanha (âncora + `--since`) | externa (índice do Google) | **A mais próxima de PEAK H/TaHiTI**: hipótese verificável com confirmação e descarte (§1); escopo ancorado (`--scope-note`; nova âncora pede confirmação); pivô com origem no `evidence-log` (§4); validação passiva graduada (`handling.md`); 5 vereditos incluindo `pendente`; "hit isolado ≤ não verificado"; atribuição exige análise estruturada. Faltam: gatilho tipado, prioridade/backlog, veredito da *hipótese* separado dos vereditos de *hit*, ABLE, handover tipado além de MISP/takedown | [FATO] `.agents/skills/dork-threat-hunt/SKILL.md` §1–§5; `google-dorking/references/handling.md` "Vereditos" |
| `dork-exposure-audit` | gestão de exposição (ASM via indexação), **não hunting** | externa | Boa como auditoria: escopo por domínio com base registrada; ondas por severidade; interrupção imediata se houver segredo ativo; **resultado por classe `achados / sem resultados / não executada`**, a forma de cobertura negativa tri-estado que a pesquisa anterior procurou (M-03) | [FATO] `.agents/skills/dork-exposure-audit/SKILL.md` §1–§5 |
| `google-dorking` | ferramenta (execução, triagem) | externa | "zero é inconclusivo", com 3 tentativas e `zero_results_inconclusive`; `calibrate`; aviso de que `WebSearch` ignora operadores | [FATO] `.agents/skills/google-dorking/SKILL.md` fluxo 4 e "Quando o resultado decepcionar" |
| `osint-investigation` | investigação OSINT e análise estruturada | externa | rótulos de confiança, ACH com 2 fontes, ética. Não é hunting | [FATO] `.agents/skills/osint-investigation/SKILL.md` §1, §4 |
| `templates/case/` + `cases.py` | registro do caso (todas as modalidades) | — | Template pede hipótese com confirmação e descarte; `check` não valida hipótese, veredito, janela nem fontes; tipo `hunt` único | [FATO] `templates/case/case.md`; `scripts/cases.py:21-25,115-162` |

#### 3.4.2 Fidelidade às metodologias (o hunt externo do `dork-threat-hunt` como objeto)

| Elemento | PEAK | TaHiTI | MITRE TTP | Harness |
|---|---|---|---|---|
| Gatilho tipado | — | sim | — | **não** (texto livre na `--scope-note`) |
| Abstract / backlog / prioridade | backlog | sim | priorização de TTP | **não** |
| Pesquisa do tópico | Research Topic | enriquecer abstract | modelo de adversário | parcial (pacotes de dork prontos) |
| Hipótese testável com refutação | testável | testável, limitada | abstract analytic | **sim** (§1) |
| Escopo (ABLE / filtro) | ABLE | escopo + fontes | tempo/terreno/comportamento | parcial: âncora + `--since`; sem população (não se aplica a índice externo) |
| Checagem de fonte antes de executar | — (B tem gap analysis) | acesso/formato/detalhe | presença/validade | parcial: "Sem chave → lacuna"; Serper `--drop-intext` registrado |
| Execução iterativa e refino | Refine Hypothesis | Define/Refine ↔ Execute | tune | parcial: `calibrate`, ondas; sem contabilidade de iteração |
| Desfecho tri-estado | validated/disproved | proven/disproven/inconclusive | — | **por hit** (5 vereditos) e "zero = inconclusivo" por consulta; **sem veredito formal da hipótese** no `case.md` (aparece em prosa no relatório) |
| Escalonamento a IR | sim | sim | respond | prosa: "informe o usuário como prioridade" (kit com dados de vítimas) |
| Detecção criada | sim | handover a monitoramento | analytic testado | **não** (não há SIEM) |
| Handover a CTI | Communicate | sim | — | MISP (só achados validados) |
| Backlog atualizado | Re-Add Topic | Step 6 | — | **não** |
| Viés | — | §4.5 | — | parcial: "hit isolado ≤ não verificado"; ACH para atribuição |

[INFERÊNCIA] Leitura geral: o harness segue com fidelidade o **miolo do hunt individual** (hipótese → execução passiva → validação graduada → documentação). Fica de fora toda a **camada de programa** que o TaHiTI descreve (gatilho, backlog, prioridade, handover, métricas) e a **camada de dados** do MITRE (requisito, presença e validade, analytic). Isso combina com a natureza do harness: é um harness de CTI com um hunting externo bem disciplinado. A pesquisa anterior (08 §3) dizia que o projeto cobria as bordas do ciclo e faltava o miolo. Para este harness, sem a pipeline, o diagnóstico se inverte em parte. O miolo epistemológico existe para fontes externas (hipótese, zero inconclusivo, vereditos). O que falta são as **duas bordas de programa** (gatilho/backlog e retenção/handover) e o **miolo de dados** (telemetria).

#### 3.4.3 Consequência para a modalidade nova (telemetria)

[INFERÊNCIA]
- O que **transfere** do hunt externo para o hunt em telemetria: a forma da hipótese (§1 do `dork-threat-hunt`), o escopo ancorado com confirmação para âncora nova, o pivô com origem, "zero = inconclusivo" e o registro de consulta executada × planejada.
- O que **não transfere**: os vereditos por *hit* de página (confirmado por screenshot) não servem para evento de log. Em telemetria, o "hit" é uma linha de evento cuja benignidade exige contexto do ambiente (MITRE §2.4.3.3) e, muitas vezes, consulta ao dono do sistema. Esse é um papel humano que o harness externo não precisa.

---

## 4. Limitações desta investigação

- **Indisponíveis:** "Agents on the Hunt" (403, sem cópia); PDF TaHiTI no `nvb.nl` (404; lido o v1.0 pelo endereço antigo da Betaalvereniging; a v2 não foi localizada); o paper SANS de Lee & Bianco (restrito a membros; só o resumo); a página MITRE da publicação (403; o PDF foi lido via Wayback); o ebook PEAK (*gated*).
- **Não lidos ou lidos só em parte:** "Hunting with Splunk: The Basics" (não lido); posts PEAK "Measuring Hunting Success" e "Turning hunts into detections"; post Sqrrl "5 types of threat hunting" (conhecido só via TaHiTI); Pyramid of Pain, Diamond Model e Kill Chain nos textos originais (conhecidos pelo uso que TaHiTI e MITRE fazem deles); definições completas de Summiting the Pyramid; STIX e ATT&CK Data Model do v18+; ferramenta MaGMa for TH; módulos "Methods and Methodology" e "Source Evaluation" do FIRST CTI SIG; os relatórios setoriais na íntegra (usei resumos).
- **Fontes secundárias:** os números do ATT&CK v20 (703/1.770) e a existência da v2 do TaHiTI vêm de fontes secundárias e estão rotulados.
- **Afirmações de produto não verificadas nesta sessão:** IOC matching nativo do Google SecOps; semântica de sighting do MISP. Retrohunt do SecOps e Historical Jobs do Datadog foram confirmados só pela documentação, via busca. Recomendo que a frente de telemetria verifique os quatro.
- **`mitre-mcp`:** a ausência de Detection Strategies vem da descrição do pacote no PyPI [DOC]. Não instalei nem rodei o servidor (regra do brief).
- **Casos do repositório:** li o `case.md` e o cabeçalho do relatório de dois casos `hunt` só para observar a prática. Nenhum dado de caso foi enviado a serviço externo. As buscas na web trataram apenas de temas públicos.
- **HEARTH e PEAK-Assistant:** foram avaliados só como codificações de metodologia. A análise como harness, MCP e eval cabe a outras frentes.
- **Sem validação empírica:** nada foi executado contra telemetria. A taxonomia da §3.1 e o contrato da §3.3.4 são [INFERÊNCIA] e precisam ser testados em casos reais antes de qualquer decisão.
