# Review — CTI Domain Reviewer

> Revisor: CTI Domain Reviewer (independente). Pergunta-mestra: as capacidades produzem
> **inteligência útil** para investigar, caçar e gerir ameaça de um **banco de varejo brasileiro**?
> Caso de aterragem: `incidents/2026-10-13-smartrecruta/` (relatorio-cti.md + threat-hunting.md).
> Alçada: CAP-20..26, CAP-40, CAP-53, CAP-12, CAP-30; relatórios A02, A03, A04, B02, C02, C03.
> Marcação: [FATO] verificável em código/arquivo · [DOC] alegação de relatório · [INFER] leitura minha.

---

## Teste de fogo: o caso SmartRecruta contra o catálogo

O único incidente real do acervo é uma **plataforma de fraude multi-marca** (golpe de falso
emprego "SmartRecruta"/"Starlink Brasil") que: (a) colhe CPF/telefone de vítimas, (b) **enumera CPF
em massa contra o fluxo de pré-aprovação de crédito do BV** (porta `:8890`), (c) entrega **spyware
Android (MeuSpy)** com capacidade de **telefonia/SMS** para **interceptar OTP** e consumar tomada
de conta. Infra em VPS (ITGLOBAL AS208951), ainda não reportada. [DOC `relatorio-cti.md §1,§3,§4`]

Este caso é a régua. Abaixo, o que ele revela.

---

## CRITICAL

### C1 — Os 6 PIRs não cobrem a ameaça dominante de um banco de varejo: fraude contra o CLIENTE. O único incidente real não encaixa em nenhum PIR; foi enfiado no PIR-5.

**Afirmação revisada:** `config/pirs.yaml` (6 PIRs) "cobre o que um banco realmente precisa"
(implícito no baseline). O próprio `threat-hunting.md` afirma que SmartRecruta "encaixa no **PIR-5**".

**Veredito: o encaixe no PIR-5 é forçado, e há pelo menos uma pergunta de inteligência CRÍTICA sem
PIR.** [FATO `pirs.yaml` + `schema.sql:376-385`]

- PIR-5 = "algum IOC observado aponta para infraestrutura nossa?", resolvido pela view
  `v_pir_ioc_proprio` sobre correlação R3 `ioc_x_meu_ip` — isto é, **um IOC de feed que referencia
  um IP/domínio NOSSO** (= incidente de C2/comprometimento). No SmartRecruta, o atacante **não
  aponta para infra do BV** — ele **abusa de um endpoint de negócio do BV a partir da infra DELE**.
  Não é "IOC → meu IP"; é tráfego de enumeração contra uma API. R3 não dispara naturalmente sobre
  isso (exigiria join dos logs do endpoint, que a pipeline não ingere). [INFER, sustentado por
  `schema.sql:376-385`]
- Os 6 PIRs têm forma de **defesa de perímetro corporativo**: vuln exposta (PIR-1), typosquat de
  domínio (PIR-2), vazamento de credencial (PIR-3), ransomware no setor (PIR-4), IOC na infra
  própria (PIR-5), TTP de ator do setor (PIR-6). **Nenhum pergunta sobre o vetor que mais fere um
  banco de varejo brasileiro: fraude dirigida ao CLIENTE** — golpe de engenharia social com
  impersonação da marca **fora de typosquat**, app falso, **trojan/spyware bancário mobile que
  derrota o 2FA por SMS**, e **abuso de lógica de negócio** (enumeração/oráculo de elegibilidade).

**O que o SmartRecruta prova que falta (todos sem PIR):**
1. **Impersonação de marca / golpe contra cliente que NÃO é typosquat.** PIR-2 só pega domínio
   parecido com MX/cert (`v_pir_typosquat_vivo`, `schema.sql:350-358`). "SmartRecruta" e "Starlink
   Brasil" não são lookalikes de `bv.com.br` — são marcas de golpe. Passam invisíveis.
2. **Malware/spyware mobile mirando o cliente e o app do banco.** PIR-4 é ransomware (B2B); PIR-6 é
   TTP de ator (observação, não campanha ativa). Não há "família de malware/stealer em campanha
   ativa contra nossos clientes" — que no Brasil é *a* ameaça (Grandoreiro, RATs Android, MeuSpy).
3. **Abuso automatizado de canal/API do banco** (enumeração de CPF, oráculo de pré-aprovação,
   OAT-004). Fronteira CTI/antifraude, mas o próprio `threat-hunting.md` a trata como CTI.

**Ação Fase 4:** adicionar PIR(s) de **fraude ao cliente / abuso de marca e canal**, com view e
regra de alerta próprias. No mínimo um PIR "campanha de fraude/impersonação ou malware mirando
nossos clientes" e um PIR "abuso automatizado dos nossos canais digitais". Sem isso, o sistema
produz excelente inteligência sobre a ameaça que um banco de varejo **menos** sofre e silêncio
sobre a que mais sofre. É o gap de maior consequência de domínio.

---

## HIGH

### H1 — Decay: o baseline está MAIS CERTO que a skill irmã do A03, mas tudo é acadêmico porque decay é config SEM código.

**Afirmação revisada:** baseline `decay_days {ip:14, url:30, domain:90, hash:3650}`
[FATO `config/feeds.yaml:35`] vs skill irmã do A03 `performing-indicator-lifecycle-management`
`{ip:30, domain:90, hash:365, url:60}` [FATO/DOC `A03.md:450-452`, `A02.md:354`]. "Quem está certo?"

**Veredito: no eixo que mais diverge — hash — o baseline está certo e a skill irmã erra; mas a
disputa é secundária porque o baseline NÃO implementa decay (CAP-23 é PLANNED).**

- **Princípio operacional correto:** o decay modela **risco de falso-positivo por rotação/realocação
  de infraestrutura**, não "idade". Um IP/URL de VPS é reatribuído a um tenant benigno em
  semanas → decaimento rápido é correto. Um **hash é o próprio arquivo**: não há "realocação" — o
  binário malicioso é malicioso para sempre. [INFER, princípio de domínio]
- Logo **hash 3650 (baseline) >> hash 365 (A03)**: 1 ano de meia-vida para hash confunde "recência
  de circulação" (relevante para priorização) com "confiança de maliciosidade" (que não decai). O
  hash do MeuSpy `a3963778…` identificará aquele APK em 2030. [INFER sustentado por
  `relatorio-cti.md §4,§6`]
- **url 30 (baseline) < 60 (A03):** URL de phishing é efêmera (morre em dias) → decaimento mais
  agressivo do baseline é melhor. **ip 14 (baseline) < 30 (A03):** VPS-fraude brasileira rotaciona
  rápido (o próprio caso é VPS ITGLOBAL) → 14 é defensável e mais conservador. **domain 90:**
  empatam.
- **Mas o decisivo:** `decay_days` é **config sem nenhum código que o aplique** — o comentário
  `schema.sql:101` ("reputação agregada COM decay") **superestima o estado** [FATO `00-arch §4.1`].
  A skill do A03 **tampouco** implementa (grep decay=0 no `agent.py` dela); só a **irmã** implementa
  [FATO `A03.md:413-414,449-459`]. Então o valor está na **estrutura**, não nas constantes.

**Ação Fase 4:** implementar CAP-23 **calculado na leitura** (`score_efetivo = score_base ×
0.5^(idade/half_life(tipo))`), nunca apagando a linha (invariante já declarada em `feeds.yaml:34`),
com `should_retire` condicionado a `hit_count==0`. Manter as constantes do baseline (hash longo),
recalibrar contra dados próprios depois. A estrutura > as constantes.

### H2 — PIR-6 está duplamente quebrado: as arestas são coletadas e descartadas, E a view que o alimenta lê uma tabela nunca escrita. Um PIR declarado retorna silêncio.

**Afirmação revisada:** PIR-6 ("que TTPs os atores do setor passaram a usar") está IMPLEMENTED
(view + alerta). [FATO `pirs.yaml` PIR-6]

**Veredito: PIR-6 é um painel que nunca terá dado.** [FATO]

- `v_pir_ttp_emergente` (`schema.sql:386-397`) faz JOIN em `cti.entity_techniques` — uma das **3
  tabelas de aresta nunca escritas**. O `mitre_attack_sync` emite `_stix_rel` (`uses` ator→técnica)
  em `sources.py:659-661`, mas o `ingester.py` **não despacha `_stix_rel`** e não persiste
  `_stix_id` — as arestas são **coletadas e descartadas na ingestão** [FATO `00-arch §4.2, §5.6`].
- Em CTI, **PIR que retorna vazio por bug é o pior modo de falha**: o baseline acerta "vazio é
  inteligência" na coleta (`run_intel.py:82`), mas aqui um vazio estrutural simula "nenhum TTP
  emergente" quando a verdade é "o ramo de despacho não existe". Viola a própria invariante do
  projeto.
- Aterragem: o mapeamento ATT&CK/OAT do SmartRecruta (interceptação de SMS/OTP, fingerprinting,
  enumeração) **não teria onde pousar** no grafo.

**Ação Fase 4:** CAP-22 — despachar `_stix_rel` e resolver STIX-ID→ID local. É "ligar o que já
chega", não construir subsistema. Alta prioridade: destrava um dos 6 PIRs sem nova fonte.

### H3 — `confidence` de entidade/relação é emitido (default 50) e NENHUMA view o lê. É o anti-padrão CV-11/AP-5 dentro do próprio baseline — e perigoso justamente para atribuição.

**Afirmação revisada:** catálogo diz "`cti.relationships` já tem confidence+fonte — meio caminho"
(CAP-21) e credita o baseline por "campo de confiança que É lido" (CAP-50, `via_fallback`).

**Veredito: no lado do grafo/atribuição, o baseline comete exatamente o anti-padrão que o catálogo
o elogia por evitar.** [FATO `schema.sql:122,137` + varredura de `schema.sql:338-397`]

- `entities.confidence SMALLINT DEFAULT 50` (`:122`) e `relationships.confidence DEFAULT 50`
  (`:137`) existem, mas **nenhuma das 6 views PIR os lê ou filtra** (verifiquei `v_pir_*`,
  `schema.sql:338-397`). `via_fallback` do `ai_relevance` é lido e alarma (CAP-50) — mas isso é
  **outra** camada; no grafo, o `confidence` é o "campo emitido e nunca lido" do CV-11.
- **Por que é grave para atribuição:** sem consumidor, uma relação **inferida** com confidence 50
  aparece idêntica a uma **observada**. É a porta para afirmar vínculo que nenhum analista
  sustentou — o dano que o A02 materializa ("Medium fabricado por default", `A02.md:163,311`).

**Ação Fase 4:** adotar CAP-21 — `edge_kind ENUM('observed','inferred')` + `CHECK (edge_kind=
'observed' OR confidence IS NOT NULL)`, default `include_inferred=false`; e **fazer as views lerem
o confidence** (ou remover o campo). Campo de confiança que ninguém lê é pior que ausente: simula
tratamento.

---

## MEDIUM

### M1 — Atribuição: a estrutura `entities(aliases/setores_alvo/paises_alvo)` é suficiente para RASTREAR/CLUSTERIZAR (o que um banco deve fazer), não para ATRIBUIR. O SmartRecruta é o modelo de atribuição responsável.

**Afirmação revisada (briefing Q3):** falta ao baseline o rigor de confiança/ACH que o próprio A02
não tem?

**Veredito: o baseline tem a estrutura certa para o que um banco DEVE fazer; não precisa do ACH
pesado; precisa de duas regras baratas.** [INFER sustentado por `relatorio-cti.md §2` + `A02.md`]

O que um banco **DEVE** afirmar: **clusterização por evidência** — "esta operação é uma só"
(mesmo build React em SmartRecruta/Starlink; 8 APKs de `imagensfivers.com`; pivôs JARM/HASSH);
família de malware por rótulo de vendor ("MeuSpy", Kaspersky); "consistente com o perfil de
alvejamento de [ator do setor]". O que um banco **NÃO DEVE** afirmar: nome de APT/grupo como fato
sem ACH e declaração de confiança; **país a partir de geo de IP** (o caso prova: TR/BR/NL entre
fontes — a geo é ruído, a **org** ITGLOBAL é o fato, `relatorio-cti.md §2,§7`). O relatório
SmartRecruta faz exatamente o certo: resolve a contradição de fonte, descarta geo, nomeia a
família por rótulo de terceiro e **hedgeia o operador** ("fraud-as-a-service ou grupo único").

- **Não importar o ACH do A02 como peça central:** as skills irmãs do A02 têm ACH, mas os pesos e
  cortes (80/40, fator `*2`) são **arbitrários e não calibrados** (`A02.md:341`) — dão aparência de
  objetividade a um julgamento humano.
- **Importar barato e de alto valor:** (a) **warninglist ANTES do scoring** — pontuar infra
  compartilhada por **raridade, não por presença** (CDN/Cloudflare/bulletproof hosting servem muitos
  atores; `A02.md:350,362`); no SmartRecruta, compartilhar um **VPS dedicado com painéis de fraude**
  É vínculo forte, mas compartilhar Cloudflare (`imagensfivers.com`) não é. (b) **piso de abstenção**
  `UNATTRIBUTED` quando a evidência não atinge limiar — evitar o "vencedor mesmo com hipótese fraca".

**Ação Fase 4:** manter `entities`/`relationships` como camada de **tracking**; adicionar
warninglist pré-scoring e regra de abstenção; rotular saída como "consistente com", não "atribuído a".

### M2 — CAP-40 (contradição entre fornecedores) aconteceu de verdade, mas o ENGINE formal é teatro para investigação manual. O valor barato é outro.

**Afirmação revisada (briefing Q4):** a contradição ASN (OTX mediaseti/RU × 4 fontes ITGLOBAL)
justifica construir CAP-40?

**Veredito: construir o schema/engine de contradição (B03) é majoritariamente TEATRO para o fluxo
de investigação manual; o valor real é 3 coisas baratas que não são um "engine".** [INFER
sustentado por `relatorio-cti.md §2` + `B02.md:292`]

- A contradição foi real e o **humano a resolveu em minutos** com heurística trivial: 4-de-5
  maioria + "OTX é alocação velha". Um subsistema LLM de detecção de contradição não teria feito
  melhor nesse caso de 5 fontes e divergência óbvia.
- **Onde o valor está (barato, não-engine):**
  1. **Tratar geo de IP como baixa-confiança/ruído por construção** — o caso prova que geo diverge
     sempre em hosting; é mais barato que um engine e resolve metade do problema.
  2. **Na PIPELINE (não na skill): registrar valores divergentes de atributo em vez de colapsar
     silenciosamente no dedup.** Hoje o dedup por hash semântico sobe `last_seen` e guarda `fonte`,
     mas **não guarda ASN/geo conflitantes lado a lado** — num ingestor de 19 coletores, divergência
     silenciosa vira papa. Um campo que preserve "fontes discordam" dá auditoria, não automação.
  3. **CAP-53 (tiers por classe de fonte)** auto-deprioriza o outlier OTX sem engine algum.
- **Para a skill de investigação: resolver caso a caso basta.** Não construa o engine.

**Ação Fase 4:** geo=ruído por default; campo de divergência de atributo no modelo canônico da
pipeline; CAP-53. Descartar o engine de contradição como item de roadmap.

### M3 — "MISP/OpenCTI como fonte de verdade" (C02/C03): a fonte de verdade está FRAGMENTADA, e os IOCs do SmartRecruta não chegam ao `cti.events` — então R3 não dispara.

**Afirmação revisada:** MISP/OpenCTI como fonte de verdade do CTI.

**Veredito:** [FATO/DOC]
- **Há duas fontes de verdade candidatas que não se falam:** `cti.*` (Postgres, pipeline) e MISP
  (alcançado só pela skill agentic). Os IOCs do SmartRecruta vivem num **Markdown + (manualmente)
  MISP**, **não** em `cti.events` — por isso a ação recomendada #5 do hunt é "registrar em
  `cti.events`/MISP e deixar R3 cruzar" (`threat-hunting.md`, Correlação). Enquanto isso for manual,
  a correlação determinística **não enxerga o incidente**. É o problema das "duas camadas que não se
  conhecem" (`00-arch §1`) com consequência de domínio direta.
- **MISP oficial (C02) é read-only por construção** (14 tools, 0 escrita, teste que falha o build se
  adicionarem tool — `C02.md §1,5.1`) — padrão forte, **mas dormente e não instala limpo**
  (`mcp[cli]` 2.x quebra o import). Não é drop-in. Em contraste, o **MISP MCP vendorizado do baseline
  é read/write/destrutivo** (`delete_event`, `delete_user`, `add_attribute`, `publish_event` —
  visível nas tools e em CAP-13): escrever "fonte de verdade" por um MCP destrutivo sem gate é risco
  de governança; no SmartRecruta a criação do evento MISP foi gate **manual de fato**.
- **OpenCTI como fonte de verdade NÃO é viável** sem adotar o XTM One inteiro: o "MCP oficial do
  OpenCTI" **não existe no OpenCTI** — é endpoint de um produto fechado (XTM One, 5 serviços),
  read/write direto no grafo vivo, **sem draft-review para clientes MCP** (`C03.md:22,24,35`). A
  escolha do baseline de um **STIX-lite em Postgres** (OpenCTI sem Elastic) está **certa** — não
  perseguir o MCP do OpenCTI.

**Ação Fase 4:** eleger `cti.*` como fonte de verdade única e **fazer o output de investigação
fluir para `cti.events`** (fecha o loop para R3/PIR-5); MISP como espelho de compartilhamento, com
caminho de escrita **separado e com gate** (CAP-13/CAP-14); não adotar OpenCTI/XTM One.

---

## LOW

### L1 — Skill monolítica (125 ln, 7 fluxos) sem roteamento negativo (CAP-12).
4 relatórios do Grupo A convergem em `Do not use when:` como contrato de ativação (CV-9). O baseline
tem 1 skill cobrindo domínio/IP/hash/URL/e-mail/brand/ator sem critério negativo. Ganho de higiene
barato; não é transformador. **Ação:** ao decompor, exigir trigger negativo — mas CV-8 avisa:
composição precisa de **mecanismo** (caminho + carregamento + contrato), não só referência textual.

---

## INFORMATIONAL

### I1 — CAP-30 (eval de trajetória) é a categoria certa, mas prematura; o valor de análise que o SmartRecruta mostra é um PROCEDIMENTO de caça real (que o A04 não tinha).
Do ponto de vista do analista, construir scoring de trajetória estilo SABER/CTI-REALM **antes de a
pipeline rodar ponta-a-ponta** é gold-plating. O `threat-hunting.md` do BV é, ele próprio, um
procedimento de caça materialmente **superior** ao bundle SOC do A04 — onde "hunt" aparece 18× e
**0 vezes** como procedimento nas skills-folha (`A04.md §1`). O ativo a preservar é esse
procedimento (hipóteses → sinais ordenados por força → queries → contenção), não um harness de eval.
Trazer CAP-30 só quando houver trajetórias reais a avaliar.

---

## Resposta ao briefing Q5 — maior impacto real × teatro

- **Maior impacto operacional para o BV:** **CAP-22 (despachar as arestas já coletadas)** empatado
  com **CAP-23 (decay calculado na leitura)**. CAP-22 destrava PIR-6 sem nova fonte ("ligar o que já
  chega"); CAP-23 é o que separa um sinal de reputação vivo de um aterro onde todo IOC que o banco já
  viu pesa igual para sempre — e a config já existe. Grounded no caso: o que o SmartRecruta mais
  precisava era **fechar o loop investigação→`cti.events`** (M3), para R3/PIR-5 dispararem sozinhos.
- **Teatro:** o **engine formal de contradição (CAP-40, B03)** e **eval de trajetória (CAP-30)** no
  estado atual de maturidade. Ambos resolvem problemas que, hoje, o analista resolve melhor à mão —
  e consomem esforço que PIR-6 quebrado e o loop aberto pedem primeiro.
