# Relatórios e artefatos de hunting por modalidade

Data: 2026-11-27 · Ticket: #11 (`hunt-reports`, mapa #1) · Ticket dependente: #24, "Relatórios e artefatos investigativos por modalidade" · Etapa: pesquisa. Este documento não decide nada.

Rótulos: `[FATO]` (lido na fonte primária nesta sessão), `[DOC]` (documentação oficial do produto), `[EXTERNO]` (terceiro ou resumo de busca), `[INFERÊNCIA]`, `[HIPÓTESE]`. Nenhum dado de `cases/` aparece aqui. Os relatórios do harness foram lidos só em estrutura (títulos de seção).

---

## 1. Pergunta

Que exemplos concretos e públicos existem de relatórios de threat hunting, dossiês, estruturas de evidência, timelines, grafos, matrizes ATT&CK, resultados de consulta e análises comportamentais? E como cada modalidade de hunting pede outputs e representações diferentes? A pergunta vale só para o delta sobre a T6 (issue #11; base OP-G1, OP-G2, T6 §3.1–3.5).

## 2. Já coberto pela pesquisa anterior

O que já está em `docs/research/th-harness-evolution/` e não se repete aqui:

- **Formatos e esquemas** (T6 §2, §3.3): Navigator v4.5 (`unscored` ≠ `0`), Attack Flow 2.0 e CLI, DeTT&CT (5 dimensões, `score_logbook`), Timesketch (sketch, story, DFIQ, `SearchHistory`, conclusões com `automated`), STIX 2.1 (observed-data, sighting, note, opinion), CASE/UCO, PROV-O, TheHive, IRIS (execution record de IA), Splunk ES e SecOps (hunt como tipo de caso; veredito ternário como contraexemplo).
- **Estrutura de dois relatórios publicados** (T6 R9-05, R9-06): The DFIR Report (seções por tática, Indicators atômicos e calculados, Detections, timeline e Diamond como imagem) e os templates de Zeltser (CTI report, IR brief derivado, "What We Don't Know", confiança no padrão ICD-203).
- **Tipologia de outputs** (T6 §3.2): 21 tipos pedidos reduzidos a 5 artefatos de estado (A1 Caso, A2 Plano, A3 Ledger, A4 Interpretação, A5 Saídas) e 4 vistas, mais a matriz de varredura (`hit` / `sem hit` / `sem visibilidade` / `não executado`), o registro de descarte, a nota de handover e a ficha de hipótese.
- **Vistas, públicos e anti-invenção** (T6 §3.4–3.6): 12 vistas com o gerador e os cuidados de cada uma, 7 públicos, 10 regras contra template que induz invenção.
- **Taxonomia de modalidades** (T1 §3.1): das 17 modalidades, só hypothesis, baseline e M-ATH (PEAK) e TTP-based (MITRE "V") têm método próprio; as outras são gatilho, escopo, técnica, modo temporal ou nível de indicador. Descritor em facetas (`gatilho`, `raciocinio`, `nivel`, `superficie`, `escopo`, `tecnica`, `execucao`) com restrições: `raciocinio = hipotese` exige critério de refutação, `raciocinio = baseline` exige data dictionary, `nivel = ioc` sozinho rebaixa o caso a `enriquecimento`.
- **Entregáveis PEAK e handover TaHiTI** (T1 P8, P9): incidente, documentação, detecção, gaps, ideias novas, readout; handover para IR, DE, CTI e VM.
- **Linha de base do harness** (T6 §3.0): `templates/case/relatorio.md` é um relatório de enriquecimento de IOC (5 seções). Os três relatórios de hunt reais têm 8, 10 e 9 seções e nenhum segue o template. Convergiram para conclusão no topo, escopo, achados por classe, descartados, lacunas e, num deles, "hipóteses avaliadas". Citam zero `E-NNNN`.

**Delta desta pesquisa:** (a) um acervo de exemplos concretos, cada um com modalidade, público, seções, anexos e ligação afirmação → evidência; (b) a relação modalidade → output, que a T6 deixou implícita (a T6 agrupou por *tipo de documento*, não por *modalidade*).

## 3. Achados

Cada exemplo traz: **modalidade** (no vocabulário de facetas da T1 §3.1.3), **público**, **seções**, **anexos** e **ligação afirmação → evidência**. Os IDs `X-nn` servem para citar o exemplo no ticket #24.

### 3.1 Registros e relatórios de hunt executado

**X-01. CISA/USCG AA25-212A: hunt proativo sem achado de intrusão.** `[FATO]` https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-212a (2025-07-31)
- Modalidade: `raciocinio = hipotese` ("determinar se um ator esteve presente"), `superficie = telemetria-interna`, gatilho a pedido do dono do ambiente. Público: o dono do ambiente e o setor (advisory TLP:CLEAR).
- Seções: Summary; Technical Details (Overview, Key Findings, Additional Findings); Mitigations; Validate Security Controls; Version History; Appendix com o mapeamento ATT&CK (Tabelas 1–9).
- O resultado negativo é explícito: CISA "did not identify evidence of malicious cyber activity or actor presence". E o limite de visibilidade também: o registro de eventos "was insufficient for this analysis", os logs de estação Windows "were not being forwarded", e isso "prevented CISA from performing thorough behavior and anomaly-based detection".
- Como o hunt negativo vira entregável: cada *finding* passa a ser um **risco de higiene ou de visibilidade** (Details + Potential Impact), ligado a técnicas ATT&CK no texto e mitigado com referência aos CPGs da CISA e ao NIST.
- Ligação à evidência: nenhuma por ID. Achados em prosa e um teste de credencial descrito como "controlled security validation exercise" com permissão.
- `[INFERÊNCIA]` É o melhor exemplo público de **hunt negativo bem relatado**: ausência de ameaça declarada junto com o limite de visibilidade que a qualifica, e o gap de telemetria tratado como entregável. Também mostra o defeito que a T6 §3.1 apontou (resumo que diverge da enumeração): o sumário lista seis riscos e o detalhe tem cinco títulos.

**X-02. Rapid7 MDR, registro de Threat Hunt.** `[DOC]` https://docs.rapid7.com/services/mdr-threat-hunting/
- Modalidade: `gatilho = intel`, `nivel = ioc` a `ttp`, `execucao = ad-hoc`. Público: cliente de MDR.
- Campos: nome, status, publicado, concluído, **Time Range** (janela pesquisada), Owner, **Source** (a intel que motivou); contadores de IOCs, Queries e Investigations; aba Overview com Description e **Threat Brief** (por que foi priorizado); Queries com a **log source** de cada uma e o botão "Run in Log Search"; aba IOCs.
- Hunt negativo: "No investigations linked to this Threat Hunt", e o contador 0 "indicates that the hunt completed without actionable findings".
- Ligação à evidência: hunt → queries (reexecutáveis) → investigações vinculadas. Não há campo de hipótese, ATT&CK nem narrativa de achados.
- `[INFERÊNCIA]` É o registro mínimo de um **IOC sweep / hunt por intel**: janela, fonte da intel, queries com fonte de log e um desfecho contável. A biblioteca de hunts com filtro por status e "findings" funciona como um índice de cobertura de hunting.

**X-03. Microsoft Sentinel, Hunts.** `[DOC]` https://learn.microsoft.com/en-us/azure/sentinel/hunts (atualizada em 2026-11-17)
- Modalidade: três pontos de partida nomeados, que coincidem com gatilhos da T1: "Suspicious behavior", "New threat campaign" e "Detection gaps" (este último pelo mapa ATT&CK filtrado por técnicas que têm hunting query).
- Objeto: hunt com nome, descrição (onde "verbalizar a hipótese"), owner, status e **estado da hipótese**. Abas Queries (clones isolados das queries da biblioteca), Bookmarks e Entities.
- Evidência: o **bookmark** "preserve[s] the specific row results, KQL query, and time range that generated the result", com coluna de tempo do evento, mapeamento de entidades, ATT&CK, tags e notas. As entidades do hunt são derivadas dos bookmarks e deduplicadas.
- Saídas: incidente a partir de bookmarks, analytics rule a partir de query (fica em "Related analytics rules") e IOC para TI. Métricas: hipóteses validadas, incidentes criados e regras criadas.
- `[INFERÊNCIA]` É o exemplo de produto mais próximo do par A3/A4 da T6: a evidência carrega a query e a janela que a produziram, e a entidade é uma vista derivada da evidência, não um registro à parte. A doc diz "validate or invalidate"; os valores exatos do enum de estado não aparecem no texto (UNVERIFIED).

**X-04. PEAK: entregáveis e Hierarchy of Detection Outputs.** `[FATO]` https://www.splunk.com/en_us/blog/security/key-threat-hunting-deliverables-with-peak (Marrone, 2023-08-25); https://www.splunk.com/en_us/blog/security/peak-turning-hunts-into-detections.html (Bianco, 2023-07-26)
- Os seis entregáveis já estão na T1 (P9). O delta são dois critérios de redação:
  - a documentação do hunt deve permitir que "someone other than you should be able to recreate your results", com "queries executed, data results, and even screenshots";
  - o readout executivo deve "highlight whether you proved or disproved the hunt".
- Hierarquia de saídas de detecção, da que exige mais atenção humana para a que exige menos: **Reports → Dashboards & Visualizations → Analytics in Code → Signatures & Rules**. Regra de escolha: se você não colocaria o resultado na frente de um analista de SOC como alerta, a saída é report ou dashboard. Um hunt pode gerar saídas em vários níveis.
- Critério de hunt negativo: "a hunt with no findings can still succeed if you would have detected the activity had it been present".
- `[INFERÊNCIA]` O handover para detecção tem **nível** (report, dashboard, code, rule), não só destino. E o critério de sucesso do hunt negativo é um teste de visibilidade: "teríamos visto se estivesse lá?". Isso casa com o `refuted exige visibilidade comprovada` da T6 P9.

**X-05. Datadog Security Labs, hunt em CloudTrail.** `[FATO]` https://securitylabs.datadoghq.com/articles/following-attackers-trail-in-aws-methodology-findings-in-the-wild.md (2023-10-11)
- Modalidade: `raciocinio = hipotese` ("each hunt starts with a hypothesis ... confirmed or rejected against real data"), `superficie = telemetria-interna` (cloud audit), `nivel = ttp`. Público: defensores de AWS.
- Seções: Goals; Findings (uma subseção por comportamento, com evento CloudTrail de exemplo); **Detection Opportunities** (SQL de CloudTrail Lake, agrupado em indicador atômico e comportamento); How Datadog can help (8 regras de Cloud SIEM existentes); Annex IOCs com **janela de observação** (2023-08-06 a 2023-09-07).
- Evidência: o evento bruto de exemplo por achado, e uma tabela "chamada de API → pergunta que o atacante responde" para a fase de enumeração. Não relata falso positivo nem resultado negativo.
- `[INFERÊNCIA]` Relevante porque o banco vai ter Datadog: é o formato **achado → evento de exemplo → oportunidade de detecção → regra existente** para hunt em log de cloud.

### 3.2 Relatórios de inteligência com hunting acoplado (CTI → TH)

**X-06. Microsoft Defender XDR, analyst report de threat analytics.** `[DOC]` https://learn.microsoft.com/en-us/defender-xdr/threat-analytics-analyst-reports (2026-05-26)
- Sete tipos de relatório, cada um uma modalidade de gatilho: **Activity** (campanha, com timeline e attack chain), **Actor**, **Core threat**, **Technique**, **Tool**, **Vulnerability** e **OSINT** (preview: resumo de fonte aberta com IOCs extraídos automaticamente e ATT&CK mapeado).
- Seções comuns: Executive summary; Overview, com subseções que variam por tipo (Actor tem "Tools and TTPs" e "Attribution"; Vulnerability tem "Impacted technologies"); **Detections/Hunting queries**; MITRE ATT&CK techniques observed; Recommendations; References; **Change log**.
- Separação entre detecção e hunting: as queries de hunting servem para "behaviors that couldn't be dynamically assessed to be malicious"; alertas genéricos vêm marcados como passíveis de disparo por atividade não relacionada.
- Fonte de terceiro "identified clearly as such". O relatório vem com abas dinâmicas sobre o ambiente do leitor (Related incidents, Impacted assets, Endpoints exposure, Recommended actions), que no tipo OSINT "might not yet contain data".
- `[INFERÊNCIA]` Dois padrões úteis. (1) O **tipo de relatório define as subseções do Overview**: seção condicional por modalidade, como a T6 §3.6 regra 4 propõe. (2) O relatório separa a **inteligência genérica** (analyst report) da **exposição do leitor** (abas sobre o ambiente). É a mesma divisão entre a caracterização portátil e a execução no terreno do "V" do MITRE (T1 P3).

**X-07. Microsoft Threat Intelligence, Storm-0501 (cloud ransomware).** `[FATO]` https://www.microsoft.com/en-us/security/blog/2025/08/27/storm-0501s-evolving-techniques-lead-to-cloud-based-ransomware/
- Modalidade: ator/campanha. Corpo organizado por **fase** (on-premises → pivot → Entra ID → Azure, com subseções por tática), três figuras de attack chain, Mitigation and protection guidance, **tabela Tactic × Observed activity × Microsoft Defender coverage**, threat analytics e **Hunting queries** (5 KQL).
- As queries de anomalia vêm com instrução de triagem: "look for uncommon behavior, such as sign-ins from newly seen IP addresses", e o desvio pode ser "legitimate administrator action or malicious". As queries de **exposição** (contas Global Admin, storage sem imutabilidade) aparecem ao lado das de comportamento.
- `[INFERÊNCIA]` A tabela tática × atividade observada × cobertura é uma **matriz de cobertura por campanha**: o público vê, por etapa do ataque, se tem detecção. As queries de exposição mostram que um relatório de ator gera dois tipos de hunt, o de comportamento e o de "estou exposto?".

**X-08. Google Threat Intelligence Group, UNC6384 (PRC-nexus, diplomatas).** `[FATO]` https://cloud.google.com/blog/topics/threat-intelligence/prc-nexus-espionage-targets-diplomats (2025-08-25)
- Seções: Overview; uma por estágio do ataque e por artefato de malware; Attribution; Conclusion; Appendix IOCs (File Hashes, Certificate Fingerprints, Network, **Host Indicators**); YARA Rules (2).
- Figura de attack chain. Nenhum mapeamento ATT&CK nem query de hunting no texto: o hunting fica no produto ("SecOps has also been updated with relevant intelligence, enabling defenders to hunt"). Os IOCs ficam numa coleção GTI que exige cadastro.
- Confiança em linguagem: "attributes" para UNC6384, "believed to be associated with" para TEMP.Hex, "likely" para o propósito. Não há escala formal.
- `[INFERÊNCIA]` Contraexemplo para o harness: o relatório de malware/campanha **terceiriza o hunting para a plataforma**. Sem a plataforma, o leitor fica com IOCs e YARA (nível baixo da Pirâmide), sem hipótese caçável de comportamento.

**X-09. CISA #StopRansomware: Medusa (AA25-071A).** `[FATO]` https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-071a (atualizado em 2026-08-18)
- Seções: Advisory at a Glance; Technical Details (por fase: Initial Access, Persistence and Discovery, Stealth, ...); Indicators of Compromise; MITRE ATT&CK Tactics and Techniques (uma tabela por tática: Technique Title, ID, **Use**); Incident Response; Mitigations; **Validate Security Controls**; Version History; Appendix: comandos do ator.
- IOCs em tabela com descrição por indicador, data só no título ("Updated Aug. 18, 2026"), aviso "Some of these indicators may be legitimate", e **STIX XML/JSON** para download em duas versões datadas.
- Validate Security Controls: um processo de 6 passos que começa por escolher uma técnica ATT&CK do advisory e testar o controle "at scale, in a production environment".
- `[INFERÊNCIA]` Um advisory de ator chega ao defensor como três entregáveis acionáveis: o **pacote de IOC versionado** (máquina), a **tabela de técnica com "Use"** (o comportamento caçável) e o **roteiro de validação de controle** (o gap de detecção). É o formato de entrada natural de um hunt intelligence-driven.

**X-10. Elastic Security Labs, série Linux persistence.** `[FATO]` https://www.elastic.co/security-labs/sequel-on-persistence-mechanisms
- Modalidade: TTP-based, por técnica. Cada técnica tem: descrição e ID ATT&CK; "Persistence through ..." (reprodução com a ferramenta PANIX, eventos gerados, attack chain); **tabela de cobertura de detecção** por categoria (File, Process, Network, Syslog); "Hunting for ..." em prosa, com link para a hunt no repositório `detection-rules/hunting/`.
- `[INFERÊNCIA]` É o par **receita de hunt + pacote de detecção** por técnica, com emulação como evidência de que a regra dispara. O artigo não traz resultado de hunt em ambiente real: é família 1 da T6 §3.1 (receita), não família 2 (registro).

**X-11. The DFIR Report, repositório Sigma-Rules, e Red Canary Threat Detection Report.** `[EXTERNO]` (resultado de busca, páginas não abertas) https://github.com/The-DFIR-Report/Sigma-Rules ; https://redcanary.com/threat-detection-report/
- DFIR Report: as regras que nascem das investigações ficam num repositório próprio (GPL-3.0), e o relatório aponta para o arquivo da regra. O handover de detecção é um **artefato versionado fora do relatório**, ligado a ele por caminho.
- Red Canary: a seção de cada técnica cobre por que o adversário a usa, as fontes de dado que a mostram ("visibility"), a coleta, as oportunidades de detecção, os testes Atomic Red Team e a mitigação. A metodologia admite o **viés de visibilidade** da própria fonte. As páginas do Red Canary chegaram truncadas ao WebFetch, então a estrutura exata ficou sem verificação.

### 3.3 Dossiês de entidade, infraestrutura e ator

**X-12. Team Cymru, validação da infraestrutura do "Cluster A" (ShinyHunters).** `[FATO]` https://www.team-cymru.com/post/validating-shinyhunters-cyber-threat-actors-infrastructure (2026-08-05)
- Modalidade: `escopo = entidade` (infraestrutura), `superficie = fontes-externas`, gatilho = relatório de terceiro (validação, não descoberta).
- Seções: por que importa; "Filter methodology"; **uma seção por IP ou artefato** (pDNS, certificado, telemetria de pares); perfil de alvos; "What passive observation adds"; **Analytic caveats**; **Hunting guidance** (as queries usadas, reexecutáveis); IOCs.
- Cadeia de pivô explícita: semente (ASN e padrão de nome do relatório de origem) → query → 3 IPs → um excluído como hospedagem compartilhada → filtro de quatro critérios (registrar, nameserver, visto nos últimos 30 dias, A record) → pivô por certificado → artefato que casa com **outro** cluster.
- Confiança e escopo: "not a reattribution"; "context, not attribution evidence"; janela pDNS de 30 dias declarada, e o limite da API (30 dias por busca) também.
- `[INFERÊNCIA]` É o melhor exemplo público de **dossiê de entidade com proveniência de pivô**. O critério de inclusão é declarado antes do resultado, o descarte vem com motivo e o artefato que contradiz a hipótese é relatado. Falta um ID por evidência, mas a sequência semente → query → resultado → filtro é reconstruível.

**X-13. Hunt.io, clusters de infraestrutura de APTs iranianos.** `[FATO]` https://hunt.io/blog/iranian-apt-infrastructure-state-aligned-clusters (byline 2026-03-04; o front matter diz 2026-11-25)
- Seções: perfis de ator com contagens de IP, host e hash; "Infrastructure Patterns Observed" (estudo de caso de pivô); "How to Track These Actors" (HuntSQL); recomendações de monitoração; IOCs; conclusão.
- Pivô apresentado como cadeia semente → query → resultado, com o texto da query (HuntSQL sobre `certificates` e `httpv2`).
- Tabelas de IOC sem ASN nem first/last seen: as datas ficam em prosa. Nenhum ATT&CK. Confiança mista: "high-confidence infrastructure clustering pivots" ao lado de "likely" e "appears".
- `[INFERÊNCIA]` Contraste útil com X-12. Mesmo gênero, mas as datas de observação fora da tabela e a confiança afirmada sem critério tornam o dossiê não reexecutável por janela. Para o harness, o dossiê de entidade precisa de `first_seen`/`last_seen` e da fonte **por linha**.

**X-14. MITRE ATT&CK, página de software S0531 (Grandoreiro).** `[FATO]` https://attack.mitre.org/software/S0531/ (v1.2, modificada em 2024-04-11)
- Cabeçalho com ID, tipo, plataformas, versão, criado e modificado. A tabela Techniques Used tem as colunas Domain, ID, Name e **Use**, e cada "Use" termina com citação numerada para a lista de References (ex.: T1115, "Grandoreiro can capture clipboard data from a compromised host." [3]). Há camada Navigator para download (`S0531-enterprise-layer.json`).
- Algumas linhas não têm citação.
- `[INFERÊNCIA]` É o formato canônico de **dossiê de ator ou software**: cada afirmação de comportamento é uma linha com técnica e referência. O dossiê já nasce como camada Navigator. É também o ponto de partida natural de um hunt TTP-based sobre um trojan bancário brasileiro, desde que se lembre a T1 §1.1.7: Grandoreiro infecta o **cliente**, então a maioria dessas técnicas não é caçável na telemetria do banco.

### 3.4 Fraude e canal do cliente

**X-15. Cleafy, PixPirate.** `[FATO]` https://cleafy.com/cleafy-labs/pixpirate-a-new-brazilian-banking-trojan (publicado em "3/2/23")
- Seções: Key points; Introduction; Technical Analysis (Password Stealer, **ATS landed on Pix System**, SMS Hijack, Code Protection, C2); Conclusion; Appendix IOCs (5).
- O fluxo de fraude é parcial: identificação da UI do app-alvo, leitura do saldo, valor = "balance available * 0.95", e depois "single steps" sem detalhe. Não há timeline, ATT&CK Mobile nem sinal de detecção para o banco. A evidência são 15 figuras (telas, código, painel do C2).

**X-16. Zimperium zLabs, PixRevolution.** `[FATO]` https://zimperium.com/blog/pixrevolution-the-agent-operated-android-trojan-hijacking-brazils-pix-payments-in-real-time (2026-03-11)
- Seções: Executive Summary; Why PIX?; How Victims Get Infected; The Social Engineering Trap; **"A Five-Act Heist"** (fluxo de infecção até a vítima descobrir a perda); o que o torna diferente (agent-in-the-loop, independente de banco); Scale and Impact; MITRE ATT&CK (tabela); IOCs (só link para GitHub).
- Tabela de 10 apps com a marca imitada e o tipo, sobre 14 amostras. Defesa voltada a MDM e BYOD, sem lista de sinais para o time de fraude do banco.

**X-17. Pizzolato et al., "A Taxonomy of Pix Fraud in Brazil".** `[FATO]` https://arxiv.org/abs/2511.20902 (2025-11-25)
- Taxonomia de 15 golpes Pix em três pilares (motivação, meio, execução) e quatro categorias (engenharia social por autoridade; por reembolso ou urgência; interação física; software e acesso remoto, a "mão fantasma"). Inclui entrevistas com profissionais de três bancos brasileiros.
- Não liga cada categoria a sinais de detecção. Comportamento transacional e limites dinâmicos aparecem só como trabalho futuro. MED e DICT não são mencionados.

`[INFERÊNCIA]` sobre X-15 a X-17: os relatórios públicos de fraude contra cliente bancário brasileiro são **relatórios de malware do lado do dispositivo**. Nenhum dos três traz o que um hunt de fraude no banco precisaria entregar: a jornada da vítima traduzida em **sinais do canal digital** (sessão, dispositivo, padrão transacional, conta destino) e o resultado medido nesses sinais. `[HIPÓTESE]` Esse formato existe só em material interno de bancos e de fornecedores antifraude, e não é público. O ticket #24 vai ter de desenhá-lo sem modelo externo.

### 3.5 Artefatos estruturados publicados (receitas, catálogos, camadas, timelines)

Coletados por um subagente de pesquisa, que leu os arquivos primários via `gh api` e raw.githubusercontent.com. Os rótulos são dele.

**X-18. HEARTH: Flames × Embers × Alchemy.** `[FATO]` https://github.com/THORCollective/HEARTH
- Contagem: Flames (hipótese) 522, Embers (baseline) 77, Alchemy (modelo) 69.
- **A modalidade não muda o esquema.** As três categorias usam o mesmo front matter e o mesmo corpo (`## Why`, `## References`). O que muda é o prefixo do ID (H/B/M), o `category` e o conteúdo do texto. Até a Ember B001 tem um campo chamado `hypothesis`.
- A geração atual (H523, B077, M075, de 2026) tem `title`, `required_data_sources` (telemetria com event IDs e tabelas), `false_positive_notes` e `notes`, com "pernas" da caça e KQL embutido. No conteúdo a modalidade aparece:
  - B077 pede "baseline … for 30 days", e o FP central é a variação legítima;
  - M075 pede modelar "the per-principal distribution … alert on a principal that departs from its own established shape".
- Template atual (`Kindling/Hunt-Template.md`): `status` (current|stale|retired), `related_hunt_ids` e `detection_queries[{platform, description, query}]`. Nenhum campo de resultado ou de escopo executado. É catálogo de ideias, não registro.
- `[INFERÊNCIA]` Evidência contra a hipótese de que cada modalidade precisa de um esquema próprio *na receita*. A diferença entre as modalidades fica no **resultado**: o baseline entrega distribuição e known-benign, o modelo entrega limiar e avaliação, a hipótese entrega veredito. O HEARTH não guarda resultado, por isso não precisou diferenciar.

**X-19. OTRF ThreatHunter-Playbook, `170105-LSASSMemoryReadAccess`.** `[FATO]` https://github.com/OTRF/ThreatHunter-Playbook/tree/master/docs/hunts/windows/170105-LSASSMemoryReadAccess
- `metadata.yaml` com id, title, hypothesis, collaborators, datas, platform, `attack_mappings` e `datasets` (com link para Security-Datasets).
- Notebook nesta ordem: Hypothesis, Technical Context, Offensive Tradecraft, Pre-Recorded Security Datasets, Analytics I–IV (cada um com a tabela Data source / Event Provider / Relationship / Event, mais a lógica em SQL e em Pandas), Known Bypasses, False Positives, Hunter Notes, **Hunt Output** (Type | Link, ex.: Sigma Rule → SigmaHQ), References.
- Camada de cobertura `docs/hunts/windows/attack_navigator.json`: `score: 1` por técnica coberta, e a `metadata` lista os IDs dos notebooks que a cobrem.
- `[INFERÊNCIA]` Dois padrões. A **camada Navigator que aponta para o artefato** (célula → notebook) é a única ligação célula → evidência por campo estruturado, fora o comentário em texto do X-20. E a seção **Hunt Output tipada** é um handover de detecção dentro da receita.

**X-20. ATT&CK Navigator, camadas publicadas.** `[FATO]`
- Camada oficial de grupo (https://attack.mitre.org/groups/G0007/G0007-enterprise-layer.json, layer 4.5, ATT&CK 20): legenda de 3 cores (usado pelo grupo / por campanha atribuída / ambos). O `comment` de cada técnica traz o procedimento com citação inline "(Citation: …)". A ligação à evidência é por texto, sem `links[]`.
- Amostras do repositório (`mitre-attack/attack-navigator/layers/samples/`): `Bear_APT.json` é uma camada de presença com cor fixa, comentário e um item de legenda; `heatmap_layer.json` (formato 3.0) tem só score aleatório, sem legenda.
- DeTT&CT (`navigator_layer.py`): legendas explícitas para detecção (0 = Forensics/Context; 1–5 de Basic a Excellent), visibilidade (1–4) e % de fontes de dados disponíveis. A `metadata` por técnica traz score, localização e comentário.
- Não foi encontrado advisory da CISA com JSON de Navigator anexo. O Decider da CISA exporta camada `[EXTERNO]`.
- `[INFERÊNCIA]` Uma camada publicada tem sentido só com legenda. A mesma cor significa "usado pelo ator" numa camada, "coberto por hunt" em outra e "visibilidade 3" na de DeTT&CT. A camada gerada pelo harness precisa declarar a semântica do `score` na legenda e na `metadata` da camada.

**X-21. Attack Flow, corpus do CTID.** `[FATO]` https://github.com/center-for-threat-informed-defense/attack-flow/tree/main/corpus (41 flows; release v4.1.0, 2026-10-14)
- Exemplos nomeados: Black Basta, Conti (3 versões), SolarWinds, SWIFT Heist, NotPetya, Equifax, CISA AA22-138B, Ivanti, Turla. A página `docs/example_flows.rst` publica cada flow em `.afb`, STIX `.json`, `.dot`/PNG e `.mmd`.
- "Conti CISA Alert": 18 actions (com `tactic_id`/`technique_id`), 7 assets, 7 conditions em texto livre (`pattern` nulo) e 3 operadores OR. "Black Basta": 38 actions, todas com `confidence: "certain"`, e observáveis STIX como nós.
- **A fonte é citada só no nível do flow** (`external_references`), nunca por nó. A geração por IA marca cada objeto com Confidence = "AI Generated" e pede validação item a item (`docs/generation.rst`) `[DOC]`.
- `[INFERÊNCIA]` O Attack Flow serve como **vista de campanha ou incidente**, não como registro de evidência. Se o harness gerar flows, a ligação nó → `E-NNNN` precisa ir num campo próprio (ex.: `external_references` por action), porque o corpus não tem precedente disso.

**X-22. Plaso e Timesketch: colunas de timeline.** `[DOC]` https://github.com/log2timeline/plaso (docs/sources/user); https://github.com/google/timesketch (docs/guides/user/import-from-json-csv.md)
- l2tcsv: 17 campos fixos (`date,time,timezone,MACB,source,sourcetype,type,user,host,short,desc,version,filename,inode,notes,format,extra`).
- Saída `dynamic` (padrão do psort): `datetime,timestamp_desc,source,source_long,message,parser,display_name,tag,store_number,store_index`, com extras como hash, `yara_match` e `file_entropy`.
- Mínimo para importar no Timesketch: `message`, `datetime` (ISO 8601) e `timestamp_desc`.
- Não foi encontrada *story* exportada publicamente. O mais próximo é o notebook `Stolen_Szechuan_Sauce_Analysis.ipynb` `[FATO]`, organizado por **perguntas** ("initial entry vector?", "Was malware used?", "what time?") contra o servidor demo.
- `[INFERÊNCIA]` O `timestamp_desc` (que relógio é este: criação, modificação, coleta) é o campo que falta para separar o horário do evento do horário da coleta, o cuidado que a T6 §3.4 pede na timeline. Três colunas (`datetime`, `timestamp_desc`, `message`) mais `evidence_ref` são um mínimo importável no Timesketch.

**X-23. DFIQ.** `[FATO]` https://github.com/google/dfiq (6 scenarios, 30 facets, 90 questions)
- Cada approach tem `notes.covered` e `notes.not_covered`, e `steps[]` com `stage` (collection|processing|analysis) e `type` (ForensicArtifact|command|opensearch-query|pandas). Q1001 lista no `not_covered` outros browsers, FS não-NTFS e USN rotacionado.
- `[INFERÊNCIA]` É o melhor modelo estrutural para o **escopo de um resultado negativo**. A T6 já o cita (P7). O delta é o exemplo concreto de `not_covered` preenchido.

**X-24. PEAK baseline e M-ATH.** `[DOC]`
- "Baseline Hunting with the PEAK Framework" (Bianco, 2023-07-11, https://www.splunk.com/en_us/blog/security/peak-baseline-hunting.html): "Your baseline consists of the data dictionary, statistical descriptions, and field relationships", e "include a list of these known-benign outliers". Janela de 30–90 dias.
- Exemplo trabalhado em observabilidade (Hodgkinson, 2024-08-20, "Observability Meets Security: Build a Baseline To Climb the PEAK"): APM de `POST /auth/login`, P50 75 ms, P99 242 ms, cerca de 3,5 M requests; o detector proposto é a taxa horária contra a mesma hora das 4 semanas anteriores, com alerta acima de 3σ. Não mostra dicionário preenchido nem lista de known-benign.
- M-ATH de DGA (Fetterman, 2023-09-12; `splunk/PEAK/dictionary_dga_classifier` `[FATO]`): o notebook tem os estágios push data → modelo → apply → "Review and Interpret Results" (limiar ajustável, padrão 60%) → Evaluation (matriz de confusão) → Enrich. O post declara os dados de treino e a acurácia (cerca de 96%) e **não** relata achado confirmado.
- `[INFERÊNCIA]` O entregável de baseline é um **artefato reutilizável sobre a fonte**, não um relatório sobre ameaça: dicionário, distribuições e known-benign. O do M-ATH é um **modelo com limiar e avaliação**. Nenhum dos dois tem veredito de hipótese. O exemplo de APM é relevante para o banco porque usa observabilidade de API, o tipo de dado que o Datadog guarda.

**X-25. CTID Sensor Mappings e Mappings Explorer.** `[FATO]` https://github.com/center-for-threat-informed-defense/sensor-mappings-to-attack ; https://github.com/center-for-threat-informed-defense/mappings-explorer
- Sensor Mappings (ATT&CK v13.1, último commit 2025-06-21): um CSV por sensor (Auditd, CloudTrail, OSQuery, Sysmon, WinEvtx, Zeek), com `EVENT ID → ATT&CK DATA SOURCE/COMPONENT`. Em `sensor-comparison-heatmap.json`, o **score é o número de sensores que cobrem a técnica** (1–6), e o comment lista os eventos por sensor.
- Mappings Explorer (ex.: AWS, ATT&CK 16.1): 497 `mapping_objects` com `score_category` (protect/detect/respond), `score_value` (minimal/partial/significant), `comments` justificando o score e **`references[]` para a documentação do controle**. Há 10 objetos `non_mappable`.
- `[INFERÊNCIA]` São os dois exemplos públicos de **relatório de cobertura com justificativa por célula**. O Mappings Explorer é o único em que cada célula de cobertura tem referência, e ainda declara o que não é mapeável. Para o banco, o CSV de CloudTrail é a ponte direta para o hunt em log de cloud.

**X-26. DeTT&CT sample-data.** `[FATO]` https://github.com/rabobank-cdc/DeTTECT (`techniques-administration-endpoints.yaml`)
- Por técnica: `detection[]` e `visibility[]` com `applicable_to`, `location`, `comment` e `score_logbook[{date, score, comment}]`. Exemplo: T1001 com visibilidade 1 em 2021-06-08 e 2 em 2021-09-22, e o comentário "Connected the Internal DNS DeTT&CT data source to Splunk".
- `[INFERÊNCIA]` Mostra o histórico de cobertura como **diário de mudanças de telemetria**: cada subida de score tem data e a ação que a causou. É o formato em que um hunt que revelou gap (X-01) se fecha quando a fonte é ligada.

## 4. Matriz modalidade × artefatos

`[INFERÊNCIA]` Síntese dos exemplos da §3 sobre os artefatos de estado da T6 (A1–A5). A coluna "núcleo" é o artefato sem o qual o relatório daquela modalidade não responde à pergunta. "Desfecho" é a forma do resultado. A última coluna diz o que o harness já tem (T6 §3.0, T1 §3.4).

| Modalidade (faceta da T1) | Pergunta que o output responde | Núcleo (obrigatório) | Vistas que valem | Evidência mínima por afirmação | Desfecho | Handover típico (nível PEAK, X-04) | Exemplos | Harness hoje |
|---|---|---|---|---|---|---|---|---|
| **Hipótese de TTP** (`raciocinio=hipotese`, `nivel=ttp`) | o comportamento X ocorreu no terreno Y na janela Z? | ficha de hipótese (ABLE, critério de suporte e refutação) + tabela hipótese → queries → resultado | camada Navigator (técnica caçada × veredito, unscored ≠ 0); árvore de processos ou cadeia de eventos quando houver achado | query record (texto, fonte, janela, contagem) + evento de exemplo (X-03 bookmark, X-05) | `supported / refuted / inconclusive / not_tested` por hipótese, com o "teríamos visto?" (X-04) | analytics ou regra com teste (X-10, X-11); gap de telemetria | X-01, X-03, X-05, X-10, X-18 (Flames), X-19 | só no análogo externo (`dork-threat-hunt` §1), sem veredito tipado |
| **IOC / inteligência** (`gatilho=intel`, `nivel=ioc`) | os indicadores da intel aparecem no ambiente ou nas fontes? | **matriz de varredura** IOC × fonte × janela → `hit / sem hit / sem visibilidade / não executado` | tabela; nenhuma outra vista é essencial | resposta bruta com hash por célula `hit`; para `sem hit`, a query e a janela | contagem por estado + feedback de qualidade da intel | bloqueio (SOC), IR, MISP sighting, **intelligence feedback** | X-02, X-09 (pacote STIX versionado como entrada) | `iocs.csv` + `relatorio.md` atual (enriquecimento, não varredura) |
| **Anomalia / baseline** (`raciocinio=baseline`) | o que é normal nesta fonte, e o que foge disso? | **data dictionary + estatística de baseline** (população, janela, distribuição) + lista de outliers com explicação benigna/maligna | distribuição de frequência; comparação com baseline; heatmap | a query de agregação e a janela; o outlier com os eventos que o compõem | baseline publicado + outliers triados; known-benign registrado | dashboard ou report (níveis baixos do PEAK); tuning; hipóteses novas | X-07 (queries de anomalia com instrução de triagem), X-24, X-18 (Embers, Alchemy) | ausente |
| **Entidade / infraestrutura** (`escopo=entidade`) | o que se liga a esta entidade, com que confiança, em que janela? | **dossiê de entidade** com cadeia de pivô (semente → query → resultado → filtro → descarte) | grafo de entidades (aresta com evidência e confiança); mapa de infraestrutura | por relação: fonte, query, `first_seen`/`last_seen`, por linha (X-12 sim, X-13 não) | relações com confiança; descartes com motivo; "não é atribuição" quando couber | MISP (só validado), bloqueio, outros casos | X-12, X-13, Sentinel Entities (X-03) | parcial: `cti-investigation`, pivôs do `dork-threat-hunt` §4 sem cadeia registrada |
| **Superfície externa / exposição** (`gatilho=exposicao`, `superficie=fontes-externas`) | o que de nós está exposto e o que foi explorado? | inventário de achados por classe (`achados / sem resultados / não executada`) + risco e dono por achado | tabela por classe; "estou exposto?" (X-07, queries de exposição) | URL/captura com hash; data de indexação ou coleta | achado → risco → mitigação mapeada (X-01 usa CPG) | dono do ativo, VM, jurídico/LGPD; **hunt de exploração** como gatilho interno | X-01 (finding → impacto → mitigação), X-07 | `dork-exposure-audit` (descoberta, sem ligação a hunt de exploração) |
| **Fraude / canal do cliente** (`superficie=canal-cliente`) | a fraude descrita ocorre nos nossos canais, e como reconhecê-la? | **jornada da vítima → sinais do canal** (sessão, dispositivo, transação, conta destino) + tabela de marcas e artefatos imitados | timeline da jornada (colunas `datetime`, `timestamp_desc`, `message`; X-22); tabela de marcas | do lado externo: captura, amostra, domínio; do lado interno: evento de sessão ou transação (sem exemplo público) | casos confirmados e padrões de sinal; lacuna de visibilidade do canal | antifraude, takedown, comunicação ao cliente | X-15, X-16, X-17 (todos do lado do dispositivo); nenhum exemplo público do lado do banco | `dork-threat-hunt` caça o lado externo (phishing, apps falsos) |
| **Ator / campanha** (`gatilho=ator|campanha`) | quem, com que TTPs e infraestrutura, contra quem, quando, e o que caçar por causa disso? | **dossiê de ator/campanha**: tabela técnica → "Use" → referência (X-14); IOCs versionados; janela da campanha | camada Navigator do ator; Attack Flow; timeline; tabela tática × atividade × cobertura (X-07) | uma referência por linha de técnica; ACH e duas fontes independentes para atribuição (`AGENTS.md`) | atribuição com confiança e hipóteses concorrentes; **pacote de hipóteses caçáveis** derivado | backlog de hunt (T1 P2), validação de controle (X-09), MISP | X-06, X-07, X-08, X-09, X-14, X-20 (camada de grupo), X-21 | `cti-investigation` fluxo Ator (só pesquisa, sem pacote de hipóteses) |
| **Gap de detecção / cobertura** (`gatilho=gap-deteccao`) | o que conseguimos ver e detectar, e onde está o buraco? | **matriz de cobertura** fonte × técnica × (visibilidade, detecção, hunt com data e veredito) | camada Navigator de cobertura; heatmap DeTT&CT | por célula: quem mediu, quando (`score_logbook`), com que teste | gaps priorizados; um `inconclusive` não conta como cobertura (T6 §3.4) | backlog de detecção; dono da telemetria | X-01 (gap de log como achado), X-03 (hunting por técnica sem cobertura), X-07, X-11 (Red Canary), X-19 (camada), X-25, X-26 | ausente |

**Transversal a todas as modalidades** `[INFERÊNCIA]`:

- **Hunt negativo** não é uma modalidade. É um desfecho possível de qualquer linha. Os exemplos convergem em três elementos: a declaração de ausência com escopo (X-01, X-02), a limitação de visibilidade que a qualifica (X-01) e o teste "teríamos visto?" (X-04). Sem os três, o negativo não é publicável.
- **Query record** (texto, fonte, janela, contagem) é a evidência mínima comum. Aparece em X-02 (query + log source), X-03 (bookmark com query e janela), X-05 (SQL), X-12 e X-13 (queries de pivô). Só os relatórios de malware ou campanha (X-08, X-15, X-16) não o têm, porque não caçam em ambiente.
- **O tipo de relatório escolhe as subseções** (X-06). É evidência externa a favor das seções condicionais por faceta (T6 §3.6 regra 4; OP-G1). O que varia é o bloco de resultado; a receita pode ter um esquema só (X-18).
- **Toda camada ou matriz declara a semântica do score.** A mesma cor significa "usado pelo ator" (X-20), "coberto por hunt" (X-19), "nº de sensores" (X-25) ou "visibilidade 3" (X-26). Sem legenda e `metadata`, a vista engana.
- **A ligação célula → evidência é rara.** Os únicos exemplos públicos com referência por célula ou por nó são o Mappings Explorer (`references[]`, X-25), a camada do OTRF (célula → notebook, X-19) e a camada de grupo do ATT&CK (citação em texto, X-20). O Attack Flow cita só no nível do flow (X-21). O harness não tem precedente pronto para ligar `E-NNNN` a célula ou nó e vai ter de definir o campo.


## 5. Implicações para o ticket dependente (#24)

São insumos para o protótipo. Nenhuma é decisão.

1. **O eixo que seleciona o entregável é a faceta, não o `tipo` do caso.** `[INFERÊNCIA]` Na §4, o núcleo muda com `raciocinio` (hipótese → ficha + veredito; baseline → data dictionary + outliers), com `nivel` (ioc → matriz de varredura), com `escopo` (entidade → dossiê com cadeia de pivô) e com `superficie` (canal do cliente → jornada → sinais). O `tipo` atual (`incidente|hunt|exposicao|enriquecimento|osint`) não distingue nenhum desses pares. X-06 mostra um fornecedor que faz exatamente isso: o tipo de relatório define as subseções. Há um contrapeso: o HEARTH (X-18) usa um esquema só para hipótese, baseline e modelo, e funciona porque guarda a **receita** e não o resultado. `[INFERÊNCIA]` A diferença entre as modalidades fica no bloco de resultado. O cabeçalho e o plano podem ser comuns.
2. **Os núcleos são poucos e se repetem.** `[INFERÊNCIA]` Oito modalidades se apoiam em cinco núcleos: ficha de hipótese com veredito, matriz de varredura, baseline, dossiê de entidade/ator e matriz de cobertura. Isso confirma a T6 §3.2 (estado + vistas) e dá ao #24 uma lista curta para escolher "dois ou três entregáveis" a prototipar.
3. **Candidatos naturais para o protótipo, pelo critério "tem exemplo público e o harness já tem o dado":** `[INFERÊNCIA]`
   - a **matriz de varredura** (X-02; o harness já tem `iocs.csv` e o ledger);
   - o **dossiê de entidade com cadeia de pivô** (X-12; o harness já tem `plan.json`, `results.jsonl` e `triage.jsonl` do `dorkctl`);
   - o **relatório de hunt com veredito por hipótese e seção de negativo** (X-01, X-04; os três relatórios de hunt já convergiram para algo próximo).
   A baseline e a matriz de cobertura dependem de telemetria interna (Q-01 a Q-04) e não têm dado no harness hoje.
4. **O hunt negativo precisa de forma própria no template.** `[INFERÊNCIA]` Três campos, tirados de X-01, X-02 e X-04: a declaração de ausência com escopo e janela, a limitação de visibilidade e a resposta a "teríamos visto?". Sem eles, o template empurra o negativo para "nada encontrado", que a regra de `AGENTS.md` já chama de *inconclusivo* no caso dos dorks.
5. **O handover tem nível, além de destino.** `[INFERÊNCIA]` A nota de handover da T6 (destino + dono) ganha um campo da hierarquia PEAK (report, dashboard, code, rule; X-04). Para o SOC, o leitor do handover precisa saber se recebe uma regra ou um report a revisar.
6. **Toda evidência de hunt carrega a query e a janela que a produziram.** `[INFERÊNCIA]` O bookmark do Sentinel (X-03) é o modelo mais direto, e o `results.jsonl` do `dorkctl` já faz isso para dorks. O #24 pode usar essa regra como teste de aceitação dos protótipos.
7. **Fraude não tem modelo público do lado do banco.** `[HIPÓTESE]` O #24 vai ter de desenhar a vista "jornada da vítima → sinais do canal" sem referência externa, e ela depende de saber onde moram os logs do canal digital (W-02, Q-04). Uma alternativa é deixar a modalidade de fraude fora dos protótipos até essa resposta chegar.
8. **Relatórios de vendor com hunting acoplado são entrada, não modelo de saída.** `[INFERÊNCIA]` X-06 a X-10 servem de **gatilho** (intel → hipótese) e de formato de importação: tabela técnica → "Use", IOCs em STIX versionado, queries. Não são modelo do relatório que o harness entrega, porque não têm resultado em ambiente. O protótipo pode ter um "importador de relatório de intel" como contrapartida do entregável.


9. **As vistas geradas precisam de legenda e de campo de referência definidos no próprio protótipo.** `[INFERÊNCIA]` X-20 e X-25 mostram que nenhuma convenção pública liga célula a ID de evidência de forma uniforme. A `metadata` por técnica do Navigator e o `external_references` por objeto do Attack Flow são os pontos de encaixe disponíveis.

## 6. Limitações e pendências

- **Nada foi executado.** Notebooks, Attack Flow, DeTT&CT e Plaso foram lidos em fonte ou documentação. Nenhuma camada foi aberta no Navigator e nenhum flow no Builder.
- **§3.5 veio de um subagente.** As contagens (41 flows, 522/77/69 hunts no HEARTH, 497 mapeamentos AWS) e as citações de X-18 a X-26 são dele e não foram reconferidas nesta sessão.
- **Páginas resumidas por modelo.** O WebFetch devolve um resumo das páginas. As citações literais de X-01 a X-17 vêm desses resumos e não foram cotejadas com o HTML bruto. A contagem "seis riscos × cinco títulos" do X-01 vem desse resumo.
- **Não abertos.** Red Canary: as páginas chegaram truncadas e X-11 depende de resultado de busca. Repositório The-DFIR-Report/Sigma-Rules: só via busca. Story exportada do Timesketch e servidor demo. Template de relatório do Wiz (exige cadastro). Coleção GTI de IOCs do X-08 (exige cadastro). Amostra do relatório Cyber Hygiene da CISA (não encontrada).
- **Sem exemplo público:**
  - relatório de hunt de **fraude do lado do banco** (sinais de canal digital, contas destino);
  - relatório de hunt negativo de vendor (Elastic, Red Canary, THOR) com escopo explícito: o único é o X-01, de governo;
  - advisory com JSON de Navigator anexo;
  - story exportada do Timesketch.
- **Viés de amostra.** Os exemplos são de quem publica: governo, vendors e comunidade. Relatórios internos de hunt de bancos não são públicos, e o formato deles pode ser diferente. A amostra também pende para Microsoft e Google, por causa do contexto SecOps.
- **Datas conflitantes.** Hunt.io (X-13) tem byline de 2026-03-04 e front matter de 2026-11-25. A data do Cleafy (X-15) é ambígua ("3/2/23").
- **Pendente para o #24:**
  - definir o campo de ligação `E-NNNN` → célula/nó nas vistas (§5 item 9);
  - escolher se a modalidade de fraude entra no protótipo (§5 item 7);
  - conferir os valores exatos do estado de hipótese do Sentinel se o protótipo for comparar escalas de veredito (X-03).
