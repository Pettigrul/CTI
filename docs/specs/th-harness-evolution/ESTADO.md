# Estado da evolução do harness de threat hunting

Ponto de retomada entre sessões. Uma sessão nova lê este arquivo, depois o mapa ([issue 1](https://github.com/Pettigrul/CTI/issues/1)), e segue o §5 sem pedir contexto ao operador. Atualize este arquivo a cada ticket fechado, entrega feita ou problema encontrado.

## 1. Regras de condução (resumo da diretiva de 2026-11-27)

Diretiva na íntegra: [`diretiva-2026-11-27.md`](diretiva-2026-11-27.md).

- **Autonomia técnica.** O agente resolve os tickets de decisão sem sessão de grilling com o operador, registra as premissas para revisão posterior e avança. Só aciona o operador por decisão impeditiva, contradição insolúvel, ação sensível que exija autorização ou mudança substancial do destino.
- **O mapa vai até a avaliação.** Etapas A (mapa) → B (spec) → C (planejamento) → D (implementação) → E (revisão e validação) → F (avaliação de capacidade). Nada é "entregue" sem evidência de que o harness exerce a capacidade.
- **Limites.** Nenhum ambiente real, nenhuma credencial real sem autorização, nenhuma escrita em SIEM, nenhuma publicação automática de detecção, nenhum dado sensível a serviço externo, nada destrutivo, nenhuma remoção de capacidade sem análise de compatibilidade, nenhum merge em branch protegido (`main`) nem release, nenhuma dependência comercial paga.
- **Paralelismo** só entre atividades independentes; nunca duas decisões paralelas sobre o mesmo contrato.

## 2. Operação do tracker

- O `GITHUB_TOKEN` exportado pelo `with-env.sh` está **inválido** (2026-11-27). Rode `unset GITHUB_TOKEN` antes de `gh`: a conta `Pettigrul` do keyring funciona.
- Tickets de decisão continuam com o rótulo `wayfinder:grilling`, mas são resolvidos de forma autônoma. A resolução é um comentário com as seções **Decisão**, **Alternativas e trade-offs**, **Premissas** e **Consequências para outros tickets**.
- Pesquisas rodam em subagente com worktree isolado e ficam em branches `research/*`, nunca mergeadas.
- Trabalho do harness na branch `reorganiza-harness`. Nada vai para `main` sem autorização.

## 3. Etapa corrente

**Etapas A, B e D concluídas (2026-11-28).** A Etapa C (uma issue por entrega) foi dispensada pela diretiva de implementação de 2026-11-28: a implementação correu numa issue única, [Etapa D](https://github.com/Pettigrul/CTI/issues/38), atualizada por entrega. O que existe e como demonstrar está no §3.1; os gaps que ficaram estão no `docs/ROADMAP.md` (H-16 a H-18: smoke em sessão real, métricas com LLM e revisão dos gabaritos, conferência contra tenant real). O ticket 31 (teste real no agy) segue aberto como `hook-pre-tool`/H-8.

### 3.1 O que a Etapa D entregou

| Entrega | Onde | Demonstração |
|---|---|---|
| Fundação: ledger append-only (flock, cadeia `prev`, N1/N2 com `--override`), vocabulário, evento normalizado, filtro comum estrito | `scripts/cti/`, `cases.py add\|evidencia\|render\|ledger\|importar-legado` | `tests/test_ledger.py` |
| Motor de logs (stdlib e DuckDB com paridade), 13 mapas, COUNT-FIRST, envelope de dado não confiável | `scripts/motorctl`, `scripts/cti/motor/` | `motorctl ingerir\|perfil\|consulta\|bruto` |
| 31 técnicas no catálogo, todas executáveis, e 14 receitas | `knowledge/curado/tecnicas.yaml`, `scripts/cti/motor/tecnicas/` | `motorctl tecnica`, `kbctl analitica` |
| Fontes SIEM só leitura (SecOps, Datadog, arquivo, mock com 16 perfis) com a forma comum traduzida para UDM Search e Datadog, e sonda de cobertura | `scripts/fonte`, `scripts/cti/fonte/`, `scripts/cti/sonda.py`, `knowledge/curado/fonte/mock-perfis.yaml` | `fonte executar mock --perfil buraco`; `fonte sonda` |
| Reconstrução de intrusão (21 chaves, grafo, árvore, lateral, identidade, ATT&CK, escopo C15, Mermaid) | `cases.py reconstruir`, `scripts/cti/reconstrucao/` | `--propor` com semente |
| Detecção offline (gates G1–G6, YARA-L e Datadog desabilitados; `lint`, `estado`, `pacote` de handover, `descartado`) | `scripts/detctl` | `testado-offline` no demo |
| Ciclo, grounding, relatório por blocos, revisão isolada, ACH | `cases.py proximo\|check\|relatorio\|pacote\|revisar\|ach` | — |
| Conhecimento (16 cartões, com golpe do Pix, mão fantasma e conta mula), índice entre casos, backlog e handover, disponibilidade com `doctor --smoke` | `scripts/kbctl`, `cases.py relacionados\|backlog\|handover\|disponivel` | `doctor.sh --smoke claude --plano` |
| 14 skills com ficha e validador; bloco gerado no `AGENTS.md` | `.agents/skills/`, `scripts/skills_check.py` | `doctor` |
| Avaliação por gabarito (4 cenários, braço roteirizado e ingênuo, mutações, IC por bootstrap, D8 com repetições) | `scripts/avaliar.py`, `evals/` | `bash evals/demo.sh` (≈36 s): roteirizado PASS com 0 erro grave; ingênuo FAIL com 7 erros graves |

| Ticket | Estado | Observação |
|---|---|---|
| [Modalidades de hunting e sua taxonomia](https://github.com/Pettigrul/CTI/issues/2) | fechado | aprovado pelo operador em 2026-11-27; ADR 0001 |
| [Vocabulário de confiança, veredito e resultado](https://github.com/Pettigrul/CTI/issues/3) | fechado | ADR 0002; spec §3 (R-V1..R-V11) |
| [Contrato de fonte de telemetria com descoberta de capacidades](https://github.com/Pettigrul/CTI/issues/14) | fechado | ADR 0003; spec §6; protótipo em `prototipos/` |
| [Modelos de cadeia de ataque, estados epistêmicos e formatos de artefato de intrusão](https://github.com/Pettigrul/CTI/issues/35) | fechado | branch `research/attack-chain-models` |
| [Chaves de correlação, grafos de proveniência e escopo de comprometimento em telemetria](https://github.com/Pettigrul/CTI/issues/36) | fechado | branch `research/attack-chain-correlation` |
| [Em que camada mora cada regra](https://github.com/Pettigrul/CTI/issues/29) | fechado, emendado | ADR 0005 com força padrão revista pelo **ADR 0006 (especialista no controle: avisar, pedir confirmação, registrar; sem travas)**; spec §14; execução nas issues 30–33 (30, 32, 33 fechadas; 31 aguarda sessão real do agy) |
| [Artefatos de engenharia de detecção e validação offline](https://github.com/Pettigrul/CTI/issues/26) | fechado | ADR 0004; spec §13; o orquestrador removeu a exceção de `consulta-hunt` que contrariava C13 |
| [Reconstrução de cadeia de ataque: capacidade, composição e grafo de intrusão](https://github.com/Pettigrul/CTI/issues/37) | fechado | ADR 0007; C15; spec §4 (R-G1..R-G7); protótipo `prototipos/grafo_intrusao/` |
| [Representação do estado da investigação](https://github.com/Pettigrul/CTI/issues/13) | fechado | ADR 0008 (`ledger.jsonl`); spec §5; protótipo `prototipos/ledger/` |
| [Conhecimento especializado e como chega ao agente](https://github.com/Pettigrul/CTI/issues/21) | fechado | ADR 0009 (`knowledge/`, `kbctl`); spec §10; rascunho por subagente revisado |
| [Consciência de telemetria: cobertura, qualidade e suficiência](https://github.com/Pettigrul/CTI/issues/17) | fechado | ADR 0010 (sonda de cobertura); spec §8; protótipo `prototipos/cobertura/` |
| [Catálogo de técnicas analíticas e de correlação](https://github.com/Pettigrul/CTI/issues/15) | fechado | ADR 0011 (31 técnicas, `knowledge/curado/tecnicas.yaml`); spec §7; rascunho por subagente revisado (Denominador fundido com o de #17) |
| [Ciclo investigativo adaptativo](https://github.com/Pettigrul/CTI/issues/18) | fechado | ADR 0012 (`cases.py proximo`, gatilhos); spec §9; protótipo `prototipos/ciclo/` |
| [Grounding](https://github.com/Pettigrul/CTI/issues/25) | fechado | ADR 0015 (G-1..G-9); spec §12; protótipo `prototipos/grounding/` (7/7 falhas, 0 falso positivo depois de unidade = parágrafo) |
| [Modo leve e modo completo](https://github.com/Pettigrul/CTI/issues/28) | fechado | ADR 0018 (formalismo proporcional à afirmação); spec §9 |
| [Motor de processamento e análise de logs](https://github.com/Pettigrul/CTI/issues/16) | fechado | ADR 0013 (DuckDB embutido + oráculo stdlib); spec §6; protótipo `prototipos/motor/` (paridade nos hashes) |
| [Mapa de skills especializadas e sua profundidade](https://github.com/Pettigrul/CTI/issues/20) | fechado | ADR 0014 (14 skills em dois eixos); spec §10; emenda no 21 (`kbctl capacidade`, `analitica`) |
| [Arquitetura de agentes](https://github.com/Pettigrul/CTI/issues/19) | fechado | ADR 0017 (agente único, revisão isolada); spec §9; R-A1 alinhada ao ADR 0018 |
| [Interoperabilidade CTI↔TH](https://github.com/Pettigrul/CTI/issues/22) | fechado | ADR 0020 (backlog de abstracts, handover); spec §11 |
| [Conhecimento entre casos](https://github.com/Pettigrul/CTI/issues/23) | fechado | ADR 0019 (índice estruturado fora do git); spec §10; protótipo `prototipos/entre_casos/` (só contagens) |
| [Relatórios e artefatos investigativos por modalidade](https://github.com/Pettigrul/CTI/issues/24) | fechado | ADR 0016 (blocos calculados); spec §12; handover e TLP alinhados aos ADRs 0019/0020 |
| [Disponibilidade de capacidades por runtime e por caso](https://github.com/Pettigrul/CTI/issues/34) | fechado | ADR 0022 (calculada e medida por `doctor --smoke`); spec §10 |
| [Como medir que o harness faz huntings melhores](https://github.com/Pettigrul/CTI/issues/27) | fechado | ADR 0021 (gabarito pontuado sobre o ledger, `scripts/avaliar.py`, K-1..K-10); spec "Avaliação". Próximo ADR livre: 0023 |

Os demais tickets abertos estão no mapa. A fronteira se consulta com a query de `docs/agents/issue-tracker.md` §"Wayfinding operations".

## 4. Premissas assumidas (revisão em lote pelo operador)

Cada premissa aponta para o ticket que a assumiu.

- **P-01** ([mapa](https://github.com/Pettigrul/CTI/issues/1)): a diretiva de 2026-11-27 redesenha o destino para incluir implementação e avaliação; o item "a implementação" saiu de **Fora de escopo**.
- **P-02** (Reconstrução de cadeia de ataque): a abrangência transversal justifica ticket de decisão próprio, que bloqueia os nove tickets afetados para evitar decisões paralelas conflitantes.
- **P-03 a P-06** ([Vocabulário](https://github.com/Pettigrul/CTI/issues/3)): três rótulos do `AGENTS.md` mantidos; ICD 203 como escala de julgamento; override do vendor só na skill; `tentativa-contida` como veredito próprio.
- **P-26.1 a P-26.8** ([Detecção](https://github.com/Pettigrul/CTI/issues/26)): sobretudo P-26.1 (`udm.proto` compila em catálogo de campos), P-26.3 (matcher VRL ≈ Logs Explorer, experimental).
- **P-29.x** ([Camadas](https://github.com/Pettigrul/CTI/issues/29), numeradas P-07 a P-15 no ticket): sobretudo P-08 (`permissions.ask` no agy) e P-13 (perfis `externo`/`interno` expressáveis nos 4 runtimes).
- **P-07 a P-09** ([Contrato de fonte](https://github.com/Pettigrul/CTI/issues/14)): primeira entrega executa só `arquivo` e `mock`; biblioteca em Python; principal só como rótulo de papel.

## 5. Próximos passos

1. **Etapa C:** decompor `contratos.md` §7 (RF-01 a RF-28) em issues de implementação, uma por entrega incremental, com dependências nativas no GitHub, a mudança correspondente no `AGENTS.md` (`contratos.md` §8), testes e aceite. Ordem: vocabulário e ledger → `cases.py` núcleo → kbctl → fonte → motor (fundação) → sonda → grafo → ciclo → disponibilidade → check/grounding → relatório → agentes → entre casos → CTI↔TH → detecção → skills → avaliação. Marcar o que pode correr em paralelo.
2. Premissas abertas para revisão do operador: as P-xx de cada resolução (lista no §4 e nos comentários dos tickets).
3. Toda decisão nova segue o ADR 0006 e entra em `contratos.md` §6 se mexer em contrato.

## 6. Problemas encontrados

- **Glossário truncado (corrigido na Etapa B).** Nos tickets 19, 24 e 27, scripts usaram `open(p,"w").write(open(p).read()+…)`: o `open` de escrita esvazia o arquivo antes da leitura, e cada commit deixou só a seção nova. Achado pela revisão de coerência e restaurado a partir do commit c0e0e3a mais as seções posteriores (107 termos). Regra: ler o arquivo numa variável antes de abri-lo para escrita.

- **Bugs achados pela avaliação ponta a ponta (corrigidos na Etapa D, commit 8a68ad9).** Filtro com chave desconhecida contava o store inteiro em silêncio; `reconstruir` quebrava com lacuna de janela em texto; `--propor` ignorava a semente (2,3 MB numa chamada); 4697 caía em `outro`; 1102 com dois nomes; nome de fonte `winsec` fixo; `cobertura` verificada aceita por declaração em `--params`; léxico de negativa sem "ausência de evidência". Cada um tem teste em `tests/test_regressoes.py` ou `tests/test_ledger.py`.
- **Teste da extensão do pi desatualizado pelo ADR 0006** (esperava negar urlscan público; agora pede confirmação). Corrigido.
- `GITHUB_TOKEN` inválido no ambiente (ver §2). Não bloqueia.
- Push por SSH falha (sem chave no agente). Use HTTPS com a credencial do `gh` (comando no §7).

## 7. Diário

- 2026-11-27 — Diretiva de autonomia recebida. Glossário e ADR 0001 versionados. Mapa atualizado (destino, notas, fora de escopo). Criados os tickets 35, 36 (pesquisa) e 37 (decisão de reconstrução de cadeia de ataque).
- 2026-11-27 — Resolvidos Vocabulário (ADR 0002) e Contrato de fonte de telemetria (ADR 0003, protótipo de mock executado: 5 caminhos). Spec central criada em `docs/specs/th-harness-evolution.md`. Push por HTTPS (`git -c credential.helper='!gh auth git-credential' push https://github.com/Pettigrul/CTI.git reorganiza-harness`), porque o SSH não tem chave no agente.
- 2026-11-27 — Resolvidos 26 (ADR 0004) e 29 (ADR 0005), com rascunho por subagente revisado. Etapa D antecipada no que já estava decidido: guard falha fechado, deny fora do hook nos 4 runtimes, urlscan só `private` no servidor; `tests/test_guard.py` (11 testes) entra no `doctor`; `doctor` OK. Issues 30, 32 e 33 fechadas. `.codex/hooks.json` e `.codex/hooks/` apareceram não versionados (criados às 20:21, não por esta sessão); não foram tocados.
- 2026-11-27 — Operador: "não quero travas; uso por especialista em ambiente controlado". ADR 0006 revê o 0005: guard sem fail-closed (falha e argumento fora do padrão viram `ask`), urlscan volta a aceitar as três visibilidades com padrão `private` e confirmação nas outras, perfis e sandbox opcionais. Memória `no-guardrail-locks` gravada.
- 2026-11-27 — Pesquisas 35 e 36 concluídas. Resolvidos 37 (ADR 0007, C15, grafo de intrusão), 13 (ADR 0008, ledger; o protótipo achou colisão do campo `tipo`), 21 (ADR 0009, rascunho de subagente; número do ADR corrigido de 0008 para 0009; cartão ganhou `latencia_tipica`) e 17 (ADR 0010, sonda; o protótipo corrigiu `sem-campo` × `populacao-parcial`). Comentários "Herdado" postados nos dependentes.
- 2026-11-27 — Resolvidos 15 (ADR 0011), 18 (ADR 0012), 25 (ADR 0015, protótipo de grounding) e 28 (ADR 0018). Depois 23 (ADR 0019, índice entre casos; protótipo sobre os 6 casos reais imprimiu só contagens: 204 entidades, 21 em mais de um caso), 20 (ADR 0014; frase de modo leve corrigida), 22 (ADR 0020), 19 (ADR 0017; R-A1 restringida ao que o ADR 0018 exige), 24 (ADR 0016; handover e TLP alinhados), 16 (ADR 0013; protótipo reexecutado sem DuckDB) e 34 (ADR 0022). Falha de script no 16 fez o fechamento sair antes do commit; corrigido no commit seguinte, sem perda.
- 2026-11-27 — Resolvido 27 (ADR 0021). Etapa A concluída. Névoa do mapa registrada como dissolvida. ROADMAP H-5 e H-6 marcados como decididos.
- 2026-11-27 — Etapa B. `contratos.md` (arquivos, campos obrigatórios do ledger, comandos, vocabulário, força das regras N0–N4, RF-01..RF-28, mudanças no `AGENTS.md` por entrega) e spec §16 (NF-01..NF-16). Revisão de coerência independente: 55 achados (7 bloqueantes), todos tratados. Ficou registrada em [`revisao-coerencia-etapa-b.md`](revisao-coerencia-etapa-b.md). Decisões de consolidação em `contratos.md` §6, e emendas em 16 ADRs. Catálogo C1–C15 com IDs estáveis na spec §2. Glossário restaurado.
- 2026-11-28 — Diretiva de implementação ("chega de planejamento"). Etapa C dispensada; Etapa D numa issue única (38). Fundação escrita na sessão principal; motor, técnicas, fontes, reconstrução, detecção, ciclo/relatório, conhecimento, skills e avaliação por subagentes em paralelo, integrados e revisados aqui. Limite de uso derrubou 6 agentes no meio; retomados sem perda. A avaliação ponta a ponta achou 7 bugs em ferramentas de outros agentes, corrigidos com regressão. Suíte: 481 passed, 17 skipped; paridade DuckDB 157 passed; `doctor` OK.
- 2026-11-28 — Gaps H-12 a H-15 fechados por três agentes em paralelo, integrados aqui: mock com 16 perfis e forma comum traduzida para SecOps/Datadog (§6.18), `detctl lint|estado|pacote|descartado` (§6.17), cartões de fraude Pix/mão fantasma/conta mula, `avaliar.py` com IC por bootstrap e D8. Técnicas `comparacao.*` implementadas (31/31). `doctor --smoke <runtime>` com MCP falso e controle positivo, testado contra runtime falso; a execução real usa a conta de LLM do operador e não foi feita (H-16).
