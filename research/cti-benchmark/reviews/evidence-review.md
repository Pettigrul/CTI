# Evidence Review — integridade da pesquisa (Fase 3)

> Revisor: Evidence Reviewer (independente dos 22 pesquisadores).
> Alçada: transversal — verificar se afirmações RELEVANTES têm sustentação nas fontes,
> especulação vendida como fato, contradições entre relatórios, conclusões sem evidência.
> NÃO avalio mérito técnico; avalio se a evidência banca a conclusão.
> Marcação de origem: `[FATO]` verificável em artefato · `[DOC]` alegação não verificada · `[INFER]` minha leitura.
> Verdito por ponto: **SUSTENTA / SUSTENTA PARCIALMENTE / NÃO SUSTENTA**.

Base lida integralmente: `00-current-architecture.md`, `01-capability-catalog.md`, `07-research-coverage.md`.
Relatórios consultados em pontos específicos: B01, B02, C02, C04, C06, C07, C08, D01, D02.
Verifiquei dois trechos do baseline direto no código-fonte (`CTI-pipeline/src/...`) — ver F-H1 e P6.

---

## Resumo dos vereditos

| Ponto | Tema | Veredito |
|---|---|---|
| 1 | B02 — discrepância ~85% × F1 0,09–0,15; tese 404 | **SUSTENTA** (decisão correta; 404 tratado como lacuna, não fraude) |
| 2 | C08 — "ZERO regras de injection" | **SUSTENTA** ([FATO], as duas versões lidas; "falsa sensação" ancorada) |
| 3 | B01 — "Implemented" por leitura, sem execução; `mode` nunca lido | **SUSTENTA** (relatório honesto) — mas ver F-H1 (propagação no catálogo) |
| 4 | Contaminação GitHub — mitigação + ground truth em C04/C06/C07/D01/D02 | **SUSTENTA** (os 5 declaram) |
| 5 | CV-16 — 3 instâncias (C02, C04, `add_attribute`) + "validação viva" SmartRecruta | **SUSTENTA PARCIALMENTE** (ver F-M1) |
| 6 | Baseline "à frente" CAP-26 / CAP-50 | **SUSTENTA** (código confirmado file:line) — nuance em F-L2 |

**Nenhum finding Critical.** 1 High (F-H1), 2 Medium (F-M1, F-M2), 2 Low, 2 Informational.

---

## FINDINGS

### F-H1 · HIGH · "Implemented" é atribuído por leitura estática sem NENHUMA execução, e o catálogo propaga o rótulo sem o ressalva

**Afirmação revisada:** `01-capability-catalog.md` marca CAP-01 "Implemented (B01)", CAP-22 "Implemented (B01)", CAP-11 "Implemented", etc. O relatório B01 (`projects/B01.md:243-247`) define explicitamente a própria escala: *"**Implemented** (código completo e coerente, caminho real) · … · **Unverified** (código existe, nenhuma evidência de execução)"*.

**Veredito e porquê.** B01 é **honesto na origem**: o exec summary (B01:5-6, 56, 58) declara "Nenhum código do projeto foi executado", "zero testes, zero CI", "nada demonstra que qualquer caminho já executou" `[FATO]`. O problema é de **consolidação, não de origem**: ao subir para `01-capability-catalog.md`, o rótulo "Implemented (B01)" perde o qualificador. Um leitor da Fase 4 que só consulte o catálogo lerá "Implemented" como *runtime-provado*, quando a definição operante é *"parece completo no fonte"*. Isso é transversal — vale para todos os alvos (regra declarada em `07:63-65`: "Nenhum projeto externo será executado. Inspeção estática apenas… Capacidades que só se comprovam em execução ficam Unverified"). A regra existe; a aplicação no catálogo é inconsistente: CAPs de B01 ficaram "Implemented" e não "Unverified", apesar de **zero execução e zero teste** no alvo.

**Evidência.** B01:243-247 (definição), B01:56/516/776-777 (zero teste/CI), `01-capability-catalog.md:17,44` ("Implemented (B01)"). Contraste interno: o próprio baseline (`00-current-architecture.md`) é rigoroso — distingue IMPLEMENTED de "execução ponta-a-ponta PLANNED" (linha 273) e nunca chama de Implemented o que não rodou.

**Ação Fase 4.** No catálogo, anexar a todo "Implemented" derivado de alvo externo o sufixo **"(estático; não executado)"** ou rebaixar para **"Implemented-source / Unverified-runtime"**. Caso contrário o gap analysis importará como maduro código que ninguém viu rodar. Não é descrédito dos pesquisadores — é higiene de rótulo para não transportar a ambiguidade à arquitetura-alvo.

---

### F-M1 · MEDIUM · CV-16 conta "3 instâncias independentes", mas só 2 são do mesmo fenômeno; a 3ª e a "validação viva" são de outra natureza

**Afirmação revisada:** `07:338-342` e `01-capability-catalog.md:62,92` (CAP-37 / AP-8): *"mock prova invocação; só asserção contra estado prova efeito — 3 instâncias independentes (C04, C02, `add_attribute` do baseline) + validação viva no caso SmartRecruta"*.

**Veredito: SUSTENTA PARCIALMENTE.** Desdobro em três sub-afirmações:

1. **C04 e C02 são a MESMA classe e estão bem fundamentadas** `[FATO]`. C04: o código lê `stix_id`/`labels` mas o pycti devolve `standard_id`/`objectLabel`; os mocks alimentam as chaves que o código lê → testes passam por construção e mascaram o bug (`C04.md:130,143`; confirmado contra o clone pycti de referência, `C04.md:200`). C02: 41 testes verdes sobre `MagicMock`, uma tool 100% morta em produção, teste afirma valor errado contra dublê que aceita tudo (`C02.md:876`). Ambos = **teste mockado que trava um bug de contrato**. Verificação sólida.

2. **`add_attribute` do baseline NÃO é o mesmo fenômeno — é a mesma *lição*** `[FATO]+[INFER]`. O caso baseline (`07:304-306`) é um bug de **"sucesso sem persistência"** (tool mutava objeto local e nunca chamava a API) **corrigido por round-trip real** pelo próprio usuário. Não houve teste mockado mascarando nada — houve **ausência de verificação de estado**, pega depois. Converge na mitigação (read-after-write), mas o *mecanismo do defeito* é distinto (lacuna de verificação em produção, não falso-verde em CI). Chamar de "3 instâncias independentes" infla a independência; o texto do C02 §876 é mais honesto quando diz *"é a mesma família"*. A formulação a preservar é a do C02, não a contagem "3×" do `07:376`.

3. **A "validação viva SmartRecruta" é autorreferência não verificável neste corpus** `[DOC]`. Procurei em `research/**` e na memória: **não existe nenhum artefato** (dump do evento MISP, log de sessão, o `attribute_count:12` citado no meu prompt) commitado. A validação é um relato do operador do projeto sobre a própria sessão. Usá-la para *confirmar* CAP-37/CAP-40 é circular: a lição é validada pela sessão não documentada do mesmo operador que a propõe. É cor de apoio legítima **desde que marcada `[DOC]`** — não deve ser elevada a "evidência viva" ao lado de C02/C04, que são `[FATO]` sobre artefato recuperável.

**Ação Fase 4.** (a) Reescrever CV-16 como *"2 instâncias [FATO] do mesmo fenômeno (C02, C04) + 1 caso de família adjacente (baseline `add_attribute`) + 1 relato operacional não versionado (SmartRecruta, `[DOC]`)"*. (b) Se o SmartRecruta vai lastrear decisão de arquitetura (read-after-write obrigatório na escrita MISP), **commitar o artefato** (evento + leitura de confirmação) como fixture — senão a decisão correta fica apoiada em evidência que ninguém mais pode inspecionar.

---

### F-M2 · MEDIUM · AP-7 (B02) consolida a discrepância de métrica de forma mais acusatória do que o próprio relatório, que ofereceu nuance de reconciliação

**Afirmação revisada:** `01-capability-catalog.md:91` (AP-7): *"Métrica publicada que a evidência versionada contradiz (B02 ~85% × F1 0,09-0,15)"*. E `07:195-196`: *"métrica publicada que a evidência versionada contradiz"*.

**Veredito: SUSTENTA, com perda de nuance na consolidação.** A discrepância é real e `[FATO]`: B02 §C9 (`B02.md:272-287`) extrai dos CSVs micro-F1 0,09–0,15 e `relationship` P=0,008, contra o claim ~85%/78%/72%. **Porém o relatório B02 foi mais cuidadoso que a consolidação**: em `B02.md:286` ele registra a *"Nuance obrigatória"* — a métrica *Standard* é dominada por `relationship` (76% do support), o matching exato contra UUIDs governamentais colapsa a métrica multiplicativamente, o ~85% pode ser de protocolo/rodada anterior ("Last updated January 2025" × CSVs dez/2025 com GPT-5) — e **conclui explicitamente "Nada disso resolve a discrepância: permanece não reconciliada"**. Isto é o tratamento correto: aponta o conflito, oferece a leitura caridosa, não grita fraude.

A consolidação (AP-7) mantém o número mas **descarta a nuance**, o que faz a entrada ler como "mentiram nos números". Para integridade da pesquisa, a diferença importa: "não reconciliado" ≠ "contradito/desonesto".

**Ação Fase 4.** Em AP-7, acrescentar a cláusula de B02:286 ("discrepância não reconciliada; plausível diferença de protocolo de matching; métrica de grafo pode ser a honesta para a tarefa"). A **decisão** ("usar dataset CISA/NCSC + protocolo; descartar conclusões de desempenho") permanece corretíssima e independente da reconciliação — o dataset são bundles STIX oficiais de governo (`B02.md:267`), válido qualquer que seja o desempenho do gerador.

---

### F-L1 · LOW · Headline do C08 ("ZERO regras de injection") é exata para a versão instalável, mas comprime a nuance da 1.9.0

**Afirmação revisada (Ponto 2):** `07:321,38` e `C08.md:20-33`: *"a defesa anti-injection tem ZERO regras de prompt injection"*.

**Veredito: SUSTENTA — é `[FATO]`, não `[INFER]`.** O pesquisador **leu as duas versões** da lib: dump de `dist/output-scanner.js` do tarball **1.3.0** travado no `package-lock.json` (22 regras, 0 de PI — `C08.md:26,289-301`) e da **1.9.0** (28 regras, 4 adjacentes a PI — `C08.md:27,303-312`). As 4 de 1.9.0 só casam em chaves JSON de listas fechadas (`description|title|summary`, `url|query|...|content`) que **não incluem** `value`/`comment`/`info`/`Tag.name`, os campos adversariais do MISP (`C08.md:29,312`). Portanto: na config reproduzível (lock + `npm ci` do Dockerfile) = **0 regras de PI**; na 1.9.0 = regras que não alcançam o vetor. Ambas as pernas são `[FATO]` sobre artefato (tarball + regexes lidas). Verificação exemplar.

A conclusão **"falsa sensação de segurança" é SUSTENTADA, não retórica**: ancorada em `C08.md:193` — o server declara `instructions` (handshake MCP) dizendo que as respostas são escaneadas (`index.ts:82-85`), *"propagando ao modelo uma garantia que o código não entrega"* → induz o agente a confiar no dado como já filtrado. A parte "efeito no modelo" está honestamente marcada `[INFERÊNCIA]`; o mecanismo (instruction declarada × código ausente) é `[FATO]`. O bypass B4 (caminho de bloqueio reenvia `JSON.stringify(scan.threats)` com ~120 ch de conteúdo adversário por casamento, `C08.md:35,328`) é `[FATO]` sobre o código e fecha a tese de "inversão do fail-closed".

**Ressalva LOW:** a manchete no catálogo poderia ser lida como "zero em todas as versões". A nuance (4 regras inaplicáveis em 1.9.0) está preservada no relatório; sugiro que o catálogo diga *"ZERO na versão travada; inaplicáveis aos campos MISP na atual"* para não superexpor.

**Ação Fase 4.** Nenhuma correção de conteúdo. Usar C08 como está para CV-15/CAP-38 (redução de superfície > detector). Confirmo a lição: detector heurístico é tripwire de log, não defesa.

---

### F-L2 · LOW · "Baseline à frente em CAP-50" é verdadeiro, mas a leitura do flag é de NÍVEL DE RODADA (alarme), não gate por decisão

**Afirmação revisada (Ponto 6):** `01-capability-catalog.md:71` (CAP-50) e `07:81` (CV-11): *"baseline está À FRENTE — `via_fallback` existe E é lido (`ai_relevance.py:196` alarma acima de 30%)"*.

**Veredito: SUSTENTA.** Verifiquei no fonte `[FATO]`: `CTI-pipeline/src/enrich/ai_relevance.py:195-197` — `if ok and via_fb / ok > 0.3: _log("⚠️ PRIMÁRIO DEGRADADO …")`. O flag É lido, ao contrário do `mode` de B01 (emitido em todo payload, **nenhum dos 5 templates lê** — `B01.md:393-394,786` `[FATO]`). A superioridade vs B01 é real e bem fundamentada.

**Nuance (por isso LOW, não Informational):** a leitura é **agregada por rodada** (taxa de fallback > 30% → alarme operacional), **não por decisão individual**. O baseline não usa `via_fallback` (nem um equivalente de `mode`) para *rebaixar/anotar uma anotação específica* do LLM. Ou seja: o baseline supera o anti-padrão "flag nunca lido", mas **não** implementa "flag de honestidade lido por consumidor no ponto da decisão" em plenitude. A formulação "à frente" é correta contra B01; não deve virar "baseline já resolveu o eixo de proveniência por decisão".

**Ação Fase 4.** Manter CAP-50 como força do baseline (não reabrir). Registrar que o próximo passo — se a camada agentic passar a persistir trajetória — é elevar o equivalente de `mode`/`via_fallback` a gate/anotação **por item**, não só a alarme de rodada. (CAP-26 verificado também: `sources.py:640-648` deriva `tatica` de `kill_chain_phases[].phase_name` e descarta `revoked`/`x_mitre_deprecated` — `[FATO]`, baseline genuinamente à frente de quem crava nome de tática.)

---

### F-I1 · INFORMATIONAL · Ponto 4 — mitigação de contaminação aplicada e ground truth declarado nos 5 relatórios

**Veredito: SUSTENTA.** Confirmei que **C04, C06, C07, D01 e D02 declaram ground truth em seção dedicada** `[FATO]`:
- C04 `:8-15` ("Confirmação de identidade (ground truth)", `gh api` id 1121347712 + probe raw 200/404).
- C06 `:7-15` (id **1199830200** explicitamente distinto do C05 **1106041193** — bom discriminador contra "fork de C05").
- C07 `:6-18` (`gh api` id, não scraping; "para evitar o incidente de repo errado com HTTP 200").
- D01 `:7-18` (id + node_id fixam o repo do AISI; raw.githubusercontent).
- D02 `:12-29,430-447` (id 1177325050 microsoft/ACESEvals).

A mitigação (`07:121-139,369`) — verificação de identidade por caminho independente do endpoint contaminado — foi de fato aplicada ao lote final, sem recorrência. Os 3 incidentes (`07:112-116`) foram todos pegos pelos próprios pesquisadores e nenhum conteúdo alheio entrou em relatório. Isso é qualidade de método.

**Ressalva menor:** **C02** (lote 3) declara commit (`3d03382`) e método (clone local, leitura integral) mas **não** tem a seção explícita "confirmação de identidade por `gh api` id numérico" que C04/C06/C07 têm. Risco baixo (clone local é ground truth direto), mas por uniformidade o item obrigatório do `07:139` ("todo relatório deve declarar sua fonte de ground truth") é cumprido por C02 de forma mais fraca que pelos pares. Não rebaixa nenhuma conclusão.

---

### F-I2 · INFORMATIONAL · Ponto 1 — o 404 da tese foi tratado como lacuna, não como prova de fraude

**Veredito: SUSTENTA.** `B02.md:287` e `07:190` registram o link `thesis/Tesi_Triggiani_Giulio.pdf` como **404 nos dois repos** e a estrutura de README divergente da árvore real — ambos `[FATO]`. Em nenhum lugar isso é usado como prova de má-fé; é registrado como **lacuna que impede reconciliar os números** (`07:190`: "A tese que reconciliaria os dois números está em link 404"). Correto. A decisão "aproveitar dataset + protocolo; descartar conclusões de desempenho" (`07:192-193`) é proporcional à evidência: os CSVs versionados são o artefato primário e contradizem o headline; a tese ausente apenas não resolve — não acusa. (Ver F-M2 para o único reparo: carregar a nuance de B02:286 à consolidação.)

---

## Conclusões que eu REBAIXARIA antes da Fase 4

1. **"Implemented" de alvos externos → "Implemented-source / Unverified-runtime"** (F-H1). Afeta o catálogo inteiro, não só B01. Zero execução em toda a Fase 2 por decisão de segurança; o rótulo precisa carregar isso.
2. **CV-16 "3 instâncias independentes" → "2 [FATO] (C02, C04) + 1 de família adjacente (baseline) + 1 relato não versionado (SmartRecruta, `[DOC]`)"** (F-M1).
3. **"Validação viva SmartRecruta"** deixa de ser evidência de confirmação e passa a `[DOC]` autorreportado, até que o artefato seja commitado (F-M1).
4. **AP-7 (B02)**: manter o número, acrescentar a cláusula "discrepância não reconciliada; possível diferença de protocolo de matching" — "contradito" não deve soar "desonesto" (F-M2).

## Conclusões que CONFIRMO (não reabrir)

- C08: defesa da categoria errada, campos errados, fail-closed invertido — `[FATO]`, as duas versões lidas. CV-15/CAP-38 sólidos.
- B01: `mode`/checkpointer/`append_step` nunca chamados; grafo e bridge MCP reais — relatório honesto sobre o que não rodou.
- Baseline à frente em CAP-26 e CAP-50 (confirmado no fonte), com a nuance de F-L2 para CAP-50.
- Decisão B02 "usar dataset CISA/NCSC, descartar conclusões" — correta e independente da reconciliação.
