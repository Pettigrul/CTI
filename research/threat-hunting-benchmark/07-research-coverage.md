# 07 — Cobertura da pesquisa (registro de tarefas)

> Checkpoint vivo. Atualizado conforme os relatórios chegam.
> Regra: toda referência tem relatório OU registro explícito de indisponibilidade.
> Regra: "despachado" ≠ "concluído". Só vira CONCLUÍDO com arquivo em disco verificado.

## Fases

| Fase | Entrega | Estado |
|---|---|---|
| 1 — Auditoria do workspace | `00-current-architecture.md` | **CONCLUÍDA** (502 ln, baseline congelado 2026-10-13) |
| 2 — Investigação externa (33 relatórios / 30 referências únicas) | `projects/*.md` | **CONCLUÍDA** — 33/33 em disco, verificados |
| 3 — Consolidação e revisão crítica | `01-capability-catalog.md` + `reviews/*` | catálogo CONCLUÍDO (1.115 ln); 6/7 revisões concluídas; evaluation em curso |
| 4 — Gap analysis | `02-gap-analysis.md` + `08-hunting-lifecycle-assessment.md` | pendente |
| 5 — Arquitetura-alvo, roadmap, evals | `03`, `04`, `05`, `06` | pendente |

## Lição aprendida da pesquisa anterior

A pesquisa `research/cti-benchmark/` (mesma data) registrou 12 de 22 tarefas como
"despachado" e tem **`projects/` vazio** — nenhum relatório foi persistido. A sessão
terminou antes dos subagents gravarem.

Mitigações aplicadas nesta pesquisa:
1. Instrução explícita de **gravar o arquivo antes de concluir** no briefing comum.
2. Caminho absoluto do destino em cada prompt (não relativo).
3. Verificação em disco (`ls`/`wc -l`) antes de marcar CONCLUÍDO nesta tabela.
4. Agrupamento em menos agentes com mais escopo cada, reduzindo pontos de falha.

## Desenho do despacho — por que 15 agentes e não 30

O enunciado pede uma tarefa independente por referência. Cumpri a **granularidade de
relatório** (30 relatórios, um por ID) mas agrupei em 15 pesquisadores onde a comparação
exige contexto compartilhado. Motivo: três implementações de Velociraptor MCP avaliadas por
três agentes isolados produzem três descrições e **zero comparação**; um agente que lê as
três produz o veredito comparativo, que é o entregável de valor. O mesmo vale para o
ecossistema Sigma (corpus/lib/CLI) e para links repetidos.

Links repetidos no enunciado, resolvidos por perspectiva (sem duplicar leitura):
- `elastic/example-mcp-app-security` → **B04** (aplicação de investigação) + **C03** (camada MCP)
- `Justice-Hammer/threat-hunting-detections` → **B05** (organização de hunts) + **D07** (hunt→detecção)

## Registro de tarefas — 33 relatórios (30 referências únicas)

| ID | Referência | Categoria | Agente | Estado |
|---|---|---|---|---|
| A01 | OTRF ThreatHunter-Playbook — metodologia | Metodologia | 1 | despachado · **prioridade máxima** |
| A02 | OTRF ThreatHunter-Playbook — `.github/skills` | Agent Skills | 1 | despachado · **prioridade máxima** |
| A03 | briiirussell/cybersecurity-skills | Agent Skills | 2 | despachado |
| A04 | sivolko/Security-Skills — threat-hunter | Agent Skill | 2 | despachado |
| A05 | Masriyan/Claude-Code-CyberSecurity-Skill | Agent Skills | 3 | despachado |
| A06 | UnitOneAI/SecuritySkills | Skill bundle | 3 | despachado |
| B01 | pravo-collab/agentic-threat-hunting | Harness multiagente | 4 | despachado · **prioridade máxima** |
| B02 | joanne-j-m/SentinelOps | Harness agentic | 5 | despachado |
| B03 | bbrookhart/secure-agentic-soc | Harness — segurança | 5 | despachado · **prioridade alta** |
| B04 | elastic/example-mcp-app-security — app | Aplicação agentic | 6 | despachado |
| B05 | Justice-Hammer/threat-hunting-detections — hunts | Biblioteca de hunts | 7 | despachado |
| C01 | Microsoft Sentinel MCP (docs) | MCP server (doc) | 8 | despachado |
| C02 | CrowdStrike/falcon-mcp | MCP server | 8 | despachado |
| C03 | elastic/example-mcp-app-security — MCP | MCP server | 6 | despachado |
| C04 | elastic/mcp-server-elasticsearch | MCP server | 6 | despachado |
| C05 | wagonbomb/megaraptor-mcp | MCP server | 9 | despachado |
| C06 | hdyrawan/agentic-velociraptor-mcp | MCP server | 9 | despachado · **prioridade alta** |
| C07 | socfortress/velociraptor-mcp-server | MCP server | 9 | despachado |
| C08 | kousen/OsqueryMcpServer | MCP server | 9 | despachado |
| D01 | SigmaHQ/sigma | Corpus de detecção | 10 | despachado |
| D02 | SigmaHQ/pySigma | Biblioteca | 10 | despachado · **prioridade alta** |
| D03 | SigmaHQ/sigma-cli | Ferramenta CLI | 10 | despachado |
| D04 | elastic/detection-rules — hunting | Corpus de hunts | 11 | despachado |
| D05 | splunk/security_content | Detection as Code | 12 | despachado · **prioridade alta** |
| D06 | Azure-Sentinel — Hunting Queries | Corpus de hunts | 11 | despachado |
| D07 | Justice-Hammer — hunt→detecção | Pipeline de detecção | 7 | despachado |
| D08 | yuval14/Cybersecurity-Detection-Engineering | Metodologia | 12 | despachado |
| E01 | OTRF/Security-Datasets | Dataset | 13 | despachado · **prioridade máxima** |
| E02 | simbianai/cyber_defense_benchmark + arXiv 2604.19533 | Benchmark | 13 | despachado · **prioridade máxima** |
| E03 | redcanaryco/atomic-red-team | Emulação | 14 | despachado |
| E04 | splunk/attack_range | Laboratório | 14 | despachado |
| E05 | mitre/caldera | Emulação | 14 | despachado |
| E06 | arXiv 2610.09007 (Sigma-Hunter) | Artigo | 15 | despachado |

## Referências que exigem verificação de existência

Registradas antecipadamente porque o enunciado as cita como certas e elas podem não existir.
Instrução dada aos pesquisadores: **verificar e reportar a verdade, nunca substituir em
silêncio**.

| Referência | Risco | Instrução dada |
|---|---|---|
| `A02` — `.github/skills` no OTRF | pode não existir nessa branch/caminho | verificar via tree API; se ausente, reportar e procurar no repo/irmãos, declarando |
| `B01` — pravo-collab/agentic-threat-hunting | repo pessoal, pode estar privado/404 | se 404, reportar como achado; **não substituir** |
| `B05`/`D07` — Justice-Hammer | repo pessoal pequeno | dimensionar as conclusões ao tamanho real |
| `D08` — yuval14 | repo pessoal, pode estar privado/404 | idem |
| `E02` — arXiv **2604.19533** | ID pode estar errado ou inventado | confirmar que resolve E que corresponde ao benchmark; se não, declarar |
| `E06` — arXiv **2610.09007** | idem | idem; busca substituta deve vir rotulada como substituta |

## Revisores da Fase 3 (a disparar após os 33 relatórios)

| Revisor | Entrega | Regra |
|---|---|---|
| Threat Hunting Methodology Reviewer | `reviews/methodology-review.md` | revisor ≠ pesquisador original |
| Detection Engineering Reviewer | `reviews/detection-engineering-review.md` | idem |
| Telemetry & SIEM Reviewer | `reviews/telemetry-review.md` | idem |
| AI Harness Architecture Reviewer | `reviews/harness-architecture-review.md` | idem |
| AI Security Reviewer | `reviews/security-review.md` | idem |
| Evaluation Reviewer | `reviews/evaluation-review.md` | idem |
| Evidence Reviewer | `reviews/evidence-review.md` | idem |

Findings em CRITICAL / HIGH / MEDIUM / LOW / INFORMATIONAL.
CRITICAL e HIGH são revisitados antes da consolidação final.
Divergência irresolvível: registrar interpretações concorrentes + evidência faltante.
**Proibido forçar consenso artificial.**

## Limitações já conhecidas desta pesquisa

1. **Nenhum projeto externo é executado.** Inspeção estática apenas — decisão de segurança,
   não limitação de ambiente. Capacidades que só se comprovam em execução ficam `UNVERIFIED`.
   Isso é especialmente restritivo para os benchmarks (E02) e para os MCP de Velociraptor
   (C05–C07), onde a política de execução só se prova empiricamente.
2. **Nenhuma adversary emulation é executada** (E03, E04, E05). Avaliação de esquema e
   arquitetura apenas. Não há endpoint, lab, nem telemetria gerada nesta auditoria.
3. **C01 é documentação**, não repositório. Toda capacidade fica `[DOC]`, com incerteza
   declarada. Produto em evolução: comportamento documentado pode mudar.
4. **Nenhum ambiente de SIEM/EDR real disponível** para validar as integrações. A avaliação
   de C01, C02 e C03–C04 é de contrato e documentação, não de comportamento observado.
5. **Licenciamento** de corpora (D04 Elastic, D05 Splunk, D06 Microsoft) condiciona reuso e
   é avaliado por leitura de licença, não por parecer jurídico.
6. O baseline da Fase 1 reusa e **re-verifica** achados do baseline de CTI
   (`research/cti-benchmark/00-current-architecture.md`). Dois achados foram re-confirmados
   independentemente nesta auditoria (grafo sem arestas; `entity_techniques` nunca escrita →
   view do PIR-6 vazia por construção). A contagem de LOC divergiu do documento anterior
   (3.366 em `src/` nesta medição, por `wc -l` sobre os 13 arquivos) e vale a medição nova.


---

## Incidente de execução — limite de sessão em 2026-10-13 ~14:35 (-03)

Registrado por exigência de transparência: **não afirmar que uma investigação foi executada
se ela não foi.**

### O que aconteceu

14 dos 15 pesquisadores foram terminados por erro de API (HTTP 429, limite de sessão da
conta, reset anunciado para 18:10 -03). A maioria foi interrompida **no momento exato da
escrita** — as últimas linhas de trabalho registradas eram "Now writing the report",
"All evidence gathered. Writing Report 1", "Now writing C02".

### Estado no momento da interrupção

**21 de 33 relatórios persistidos** (A01, A02, A03, A04, A05, B01, B02, B04, B05, C01,
C02, C03, C05, D01, D02, D03, D04, D05, D07, E03, E06).

**12 ausentes:** A06, B03, C04, C06, C07, C08, D06, D08, E01, E02, E04, E05.
Entre eles, 3 de prioridade declarada alta/máxima: **B03** (política de segurança de
harness), **C06** (política de execução de Velociraptor), **E01/E02** (datasets e benchmark).

### Ação tomada

Os agentes interrompidos **retêm o contexto da pesquisa**. Em vez de re-investigar (custo
alto e risco de divergir dos achados originais), os 8 agentes com relatórios pendentes
foram **retomados** com instrução estrita: não re-pesquisar, não re-buscar, gravar o
relatório imediatamente a partir da evidência já em contexto, salvando um arquivo antes de
começar o próximo, e marcar `UNVERIFIED` qualquer seção sem evidência em vez de ir buscá-la.

Ordem de escrita imposta por prioridade: C06 antes de C07/C08; E01 antes de E02; B03
imediatamente; E04 antes de E05.

### Consequência metodológica

Relatórios escritos após retomada podem ter **menos verificação de segunda passada** que os
21 primeiros — alguns agentes foram interrompidos justamente durante a checagem de citações
(o pesquisador de D04/D06 estava validando números de linha). Isto é registrado como
limitação de confiança, não corrigido silenciosamente. O **Evidence Reviewer** da Fase 3
recebe instrução de amostrar preferencialmente os relatórios desta segunda onda.

### Mitigação que funcionou e a que não funcionou

| Mitigação | Resultado |
|---|---|
| Caminho absoluto em cada prompt | funcionou — os 21 salvos foram no lugar certo |
| Instrução de gravar antes de concluir | **insuficiente** — o limite atingiu durante a escrita, não antes |
| Agrupar em 15 agentes em vez de 33 | funcionou parcialmente — agentes com 2+ relatórios salvaram o primeiro e perderam o resto |
| Verificação em disco antes de marcar CONCLUÍDO | **essencial** — foi o que revelou que 21 (não 8, como as notificações sugeriam) haviam sido salvos |

Lição para futuras pesquisas desta escala: **um relatório por agente** reduz perda por
interrupção, ao custo da profundidade comparativa. Com múltiplos relatórios por agente, a
instrução deve ser "salve cada arquivo imediatamente após redigi-lo", nunca "escreva todos
e salve ao final".


---

## Limitação metodológica do desenho de despacho — correlação intra-autor

Descoberta pelo **Detection Engineering Reviewer**, não prevista no desenho original.
Registrada aqui porque afeta a leitura de confiança de TODO o catálogo.

### O problema

Agrupei 33 relatórios em 15 pesquisadores para ganhar profundidade comparativa (ver
"Desenho do despacho"). O custo não antecipado: **relatórios irmãos não são evidência
independente.** Quando dois relatórios do mesmo autor concordam, isso não é corroboração —
é a mesma leitura expressa duas vezes.

### Mapa de autoria (para leitura de confiança)

| Agente | Relatórios | Consequência |
|---|---|---|
| 1 | A01, A02 | concordância entre eles é intra-autor |
| 2 | A03, A04 | idem |
| 3 | A05, A06 | idem |
| 4 | B01 | independente |
| 5 | B02, B03 | intra-autor |
| 6 | B04, C03, C04 | intra-autor (3 relatórios) |
| 7 | B05, D07 | intra-autor |
| 8 | C01, C02 | intra-autor |
| 9 | C05, C06, C07, C08 | intra-autor (4 relatórios) — inclui a comparação 3-vias de Velociraptor |
| 10 | D01, D02, D03 | intra-autor (3 relatórios) |
| 11 | D04, D06 | intra-autor |
| 12 | D05, D08 | intra-autor |
| 13 | E01, E02 | intra-autor |
| 14 | E03, E04, E05 | intra-autor (3 relatórios) |
| 15 | E06 | independente |

**Apenas 2 dos 33 relatórios (B01, E06) são leituras isoladas.** Os demais compartilham autor
com ao menos um outro.

### Regra imposta às fases seguintes

1. No `01-capability-catalog.md`, nunca escrever "corroborado por X e Y" quando X e Y vêm do
   mesmo agente. Marcar como **fonte única** com a classificação de confiança correspondente.
2. Concordância que **cruza fronteira de autor** vale mais e deve ser marcada explicitamente.
   Exemplo identificado pelo revisor: D07 ↔ D01/D02 é a única travessia de autor na série D.
3. Os revisores da Fase 3 **são** a fonte de independência do desenho: cada revisor lê
   relatórios que não escreveu. É por isso que a Fase 3 não é opcional.

### Honestidade sobre o trade-off

O agrupamento entregou valor real que 33 agentes isolados não entregariam: a comparação
3-vias de Velociraptor (C05/C06/C07), a conclusão de complementaridade Elastic × Sentinel
(D04/D06), a correção de premissa do schema do Splunk (D05→D08). Mas o ganho veio com
correlação de evidência que eu não sinalizei ao tomar a decisão. Em pesquisa futura desta
escala, o desenho correto é: **agrupar para comparar, e então designar um segundo autor
independente para as conclusões de maior consequência.**


---

## Resolução do risco de confiança da segunda onda — o aviso foi RETIRADO

O incidente de 14:35 gerou a hipótese de que os 12 relatórios da segunda onda (A06, B03, C04,
C06, C07, C08, D06, D08, E01, E02, E04, E05) teriam verificação de segunda passada reduzida, já
que um pesquisador foi interrompido **durante** a validação de números de linha. Instruí o
Evidence Reviewer a amostrar essa onda preferencialmente.

**Resultado: a hipótese não se sustentou.** O Evidence Reviewer amostrou a segunda onda a **100%**
(12 de 12) e encontrou **13 de 13 citações de linha exatas** nos relatórios de maior risco
(D04/D06/C04/B03), com apenas **2 derivas de uma linha em todo o corpus** (D01, B01). A
interrupção durante a validação de citações **não produziu dano mensurável**.

O aviso de confiança reduzida para a segunda onda é, portanto, **retirado**. Ele foi uma precaução
proporcional no momento em que foi registrado e está sendo removido porque a evidência o
contradiz — não porque deixou de ser conveniente.

## Veredito de integridade do corpus

| Verificação | Resultado |
|---|---|
| **Fabricação** | **ZERO instâncias** em ~900 candidatos de caminho resolvidos, mais nomes de função, campos, versões, datas e citações textuais |
| Controle anti-viés de amostragem | 8 relatórios de primeira onda não sinalizados por outros revisores foram amostrados de propósito, para que "zero fabricação" signifique algo |
| arXiv 2604.19533 | **existe e corresponde** (v3, Cyber Defense Benchmark) — verificado por API + backlink bidirecional |
| arXiv 2610.09007 | **existe e corresponde** (v1, Sigma-Hunter) |
| 4 repos de risco de existência | todos existem e são públicos |
| `.github/skills` no OTRF (A02) | **existe** na branch default; a negativa universal de A02 (404 nos 10 repos irmãos) confirmada |
| `mitre/caldera` | 301 → `apache/caldera`, como E05 relata |
| Classe de defeito dominante | **sumário-versus-enumeração**: 7 ocorrências, 6 autores, enumeração sempre correta, total curto em 1–3 |

### Correções obrigatórias para as fases seguintes

| # | Correção | Origem |
|---|---|---|
| 1 | **46 perfis DFIR**, não 45 (C06/C07, repetido 7+ vezes; contradito pelo filesystem e pela doc do próprio projeto). Nenhuma conclusão inverte | Evidence H-1 |
| 2 | **D04 é aritmeticamente exata** — todos os números reproduzidos, inclusive onde o parse ingênuo do revisor errou e D04 acertou. A crítica de *rotulagem* (falta o caveat exato-vs-indicativo) permanece; a inexatidão implícita **não**. Formulação correta: *"o defeito de D04 é epistêmico, não aritmético"* | Evidence, corrigindo telemetry-review |
| 3 | `skipped_abilities`/`reason_id` é **E05 §8.5c**, não E03 | methodology-review |
| 4 | **33 modificadores** pySigma, não 32 | detection-eng-review |
| 5 | A bifurcação internals × tradecraft é a contribuição mais original **do projeto A01**, não "do corpus" | methodology M-05 |
| 6 | As strings `data_source` "Sysmon EventID 1" / "4688" / "ProcessRollup2" **não estão evidenciadas em D05** (D05 cita `4663`); `ProcessRollup2` só aparece como exemplo CQL em C02 | telemetry-review |
| 7 | A06 enumera **14** padrões e diz 13 — o erro **já propagou** para harness-architecture e security reviews | Evidence |
| 8 | D06 recenseou o glob `*.yaml`, não o corpus: **5 arquivos sem extensão são YAML de hunting reais** | Evidence |

### A afirmação mais consequente do corpus NÃO está re-verificada

`tags: ["mordorDataset"]` em **2067/2067** registros do Security-Datasets, sem rótulo por evento
(E01). É a base da conclusão de que **precision/recall por evento é impossível** com esse corpus.

- Fonte **única** (agente 13). E01 e E02 são irmãos ⇒ o uso do corpus OTRF por E02 **não corrobora**.
- O Evidence Reviewer **não conseguiu verificar** (exigiria ~0,5 GB de download).
- **Regra:** nenhum desenho de eval pode tratar isto como estabelecido. Deve constar como
  `single-source, não re-verificado`, com a checagem barata que o resolveria nomeada em
  `05-evaluation-strategy.md`.

### Relatórios não avaliados pelo Evidence Reviewer

A01, A03, A04, A05, B02 — **NÃO AVALIADA**. A01 e A04 carregam conclusões de metodologia de alto
peso (a bifurcação; o melhor contrato de planejamento do corpus). A ausência de verificação
independente desses dois é a maior lacuna de garantia restante nesta pesquisa.
