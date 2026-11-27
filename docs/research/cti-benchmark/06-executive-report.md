# 06 — Relatório executivo

> Auditoria arquitetural do ecossistema de CTI do Banco BV contra 22 projetos externos.
> Fundamentada no código (baseline congelado), investigação passiva, 22 relatórios individuais e
> 5 revisões críticas independentes. Correções de integridade da Fase 3 aplicadas.

## 1. Diagnóstico geral do projeto atual

O `CTI-pipeline/` (~5k linhas, Python stdlib + Postgres) é **engenharia determinística de CTI de
qualidade alta**: ontologia IntelMQ, grafo STIX-lite relacional, 7 regras de correlação com `motivo`
auditável, score explicável, e a invariante disciplinada de que **o LLM só acrescenta, nunca filtra**.
O raciocínio mora no código, não na documentação (comentários citam incidentes, bench e vieses medidos).

A camada "agêntica" é uma skill procedural de 125 linhas sobre 8 MCP servers no harness do Claude
Code. **As duas camadas não se conhecem** — e a Fase 3 concluiu que isso é **separação saudável**, não
dívida: fundir importaria fail-open e não-determinismo num pipeline cujo valor é auditabilidade.

**Maturidade:** pipeline determinística **Alta** (mas nunca rodou ponta-a-ponta); modelo de dados
**Alto**; uso de LLM **Alto** no escopo estreito; arquitetura agêntica **Inicial**; avaliação
**Inicial** (11 testes, zero eval); segurança de IA **Inicial** (boas políticas em prosa, um P0 real).

## 2. Principais descobertas externas

- **Nenhum dos 22 projetos é adotável como software** — todos têm lock-in, bus factor 1, ou licença
  bloqueante (B01/B05/B06 sem licença; B02/B03 CC BY-NC + código fechado; D01/D02 lock-in Azure/Docker).
  O valor está nos **padrões**, reimplementáveis sobre o stack atual.
- **"Forma perfeita, substância ausente"** em 3 repos independentes (A05/A06/A04): conformidade de
  formato 100%, conteúdo quebrado (48% das skills de A06 importam módulo inexistente).
- **"Mock prova invocação, não efeito"** em 2 casos verificados (C02/C04): teste mockado mascara bug
  de contrato que deixaria dado vazio em produção.
- **Único dataset adotável direto:** CTI-Bench/CTI-ATE (via B06), métricas recomputadas e confirmadas.

## 3. Capacidades já contempladas (não reabrir)

ATT&CK resiliente à reestruturação do upstream (baseline **à frente** — `defense-evasion` sumiu e
projetos que cravam quebram); LLM aditivo que nunca filtra (baseline **à frente** — B01 dá veredito
sobre mock); confiança de modelo lida com alarme (baseline **à frente** — B01/B04/A02 emitem e
ignoram); "resultado vazio é inteligência"; dedup por hash semântico; **valores** de decay; STIX-lite
relacional (decisão correta — Neo4j seria regressivo); threat hunting procedural (**à frente** do
bundle SOC do A04).

## 4. Principais lacunas

1. **[Critical] MCP MISP expõe `delete_user`/`delete_event` ao LLM** sem gate (P0 de segurança).
2. **[Critical] Os PIRs não cobrem fraude ao CLIENTE** — o caso real (SmartRecruta) não encaixa em
   nenhum dos 6.
3. **[Critical] Zero regressão** das 9 armadilhas conhecidas; o produto (`asm_join`) sem teste.
4. **[Critical/op] A pipeline nunca rodou ponta-a-ponta.**
5. **[High] Grafo sem arestas** — `_stix_rel` coletado e descartado; PIR-6 retorna silêncio.
6. **[High] Decay é config sem código.**
7. **[High] As camadas não se integram** — o agente não lê o que a pipeline sabe.

## 5. Oportunidades de maior impacto — ver §8 (Top 10).

## 6. Problemas arquiteturais relevantes

O principal **não** é falta de sofisticação — é o oposto: o risco é **over-engineering**. Três
revisores convergiram em REJEITAR Neo4j, LangGraph e inspect_ai/Docker. O grafo se conserta ligando
o que já chega (resolução na coleta → `entity_techniques`), não trocando de banco. O multiagente não
se justifica por qualidade (B06: ganho é do modelo, não da decomposição). A arquitetura-alvo é
**evolutiva e mínima**.

## 7. Arquitetura-alvo (resumo; detalhe em `03-target-architecture.md`)

Preservar a pipeline batch. Ligar as arestas do grafo. Adicionar decay, 3 PIRs de fraude ao cliente,
e um **seam read-only de MCP sobre `cti.*`** (a única integração de alto valor e baixo acoplamento).
MISP read-only + caminho de escrita separado com gate estrutural. Envelope de proveniência para
conteúdo não confiável. Grafo/ReAct **só** na investigação sob demanda, com parada determinística.

## 8. Top 10 recomendações priorizadas

| # | Recomendação | Classe | Sev/Prio | Finding |
|---|---|---|---|---|
| 1 | MISP MCP → read-only (remover tools destrutivas) | REPLACE | P0 | SEC-01/02 |
| 2 | Regressão das 9 armadilhas + testes do produto | BUILD | P0 | EVAL-F1 |
| 3 | Rodar a pipeline ponta-a-ponta (Postgres local) | BUILD(op) | P0 | ESTADO.md |
| 4 | Ligar as arestas do grafo (destrava PIR-6) | IMPROVE | P1 | ARCH-F1/CTI-H2 |
| 5 | 3 novos PIRs para fraude ao cliente | BUILD | P1 | CTI-C1 |
| 6 | Decay (estrutura; manter valores do baseline) | BUILD | P1 | CTI-H1 |
| 7 | MCP read-only sobre `cti.*` (o seam) | BUILD | P1 | ARCH-F2 |
| 8 | Envelope de proveniência p/ conteúdo não confiável | BUILD | P2 | SEC-04 |
| 9 | Caminho de escrita MISP com gate estrutural | ADAPT | P2 | SEC-03/CAP-14 |
| 10 | Job de revalidação de dependências externas | BUILD | P2 | SEC-05/CAP-17 |

## 9. Quick wins (baixo esforço, alto retorno)

- MISP read-only (#1) — S, elimina o P0.
- Decay (#6) — S, a estrutura é pequena e os valores já estão certos.
- Roteamento negativo na skill (`Do not use when:`) — S, o padrão mais acionável do Grupo A.
- Fechar `acao` num enum — S, destrava o grounding da saída do LLM.

## 10. Roadmap — ver `04-roadmap.md` (P0→P3 com aceite e rollback).

## 11. Decisões que exigem aprovação humana

- **Trocar vs podar o MCP MISP** (#1): usar o oficial (dormente, não instala limpo) ou remover tools
  do vendorizado. Trade-off de manutenção.
- **Infra da pipeline**: Postgres homelab (US$0) × RDS AWS (~US$15/mês) — decisão em aberto no ESTADO.md.
- **Sinais dos novos PIRs** (#5): definir limiares que não gerem ruído exige dado real de produção do BV.
- **Qualquer escrita em MISP de produção** e **qualquer ação ativa contra alvo adversário** (fora do
  escopo desta auditoria — papel do CSIRT com autorização formal).

## 12. Riscos e incertezas

- **Nada foi executado** nos projetos externos (decisão de segurança) — todo "Implemented" externo é
  por leitura estática. As conclusões de runtime são inferência.
- **Incidente de método:** a API do GitHub devolveu o repo errado 3×; mitigado (verificação de
  identidade; os pesquisadores detectaram todas). Registrado em `07`.
- **Uma métrica externa contraditória** (B02 ~85% × F1 0,09): dataset aproveitado, conclusões descartadas.
- **O caso SmartRecruta** aterrou as recomendações em incidente real — mas a investigação foi passiva;
  a engenharia reversa do adversário permanece com o CSIRT.
- **Confiança nas evidências:** Alta para o baseline (código+linha), Média-Alta para os externos
  (leitura estática), Baixa onde marcado [DOC]/Unverified.

---

### Respostas diretas (A–I da missão)

**A. Maturidade?** Pipeline determinística Alta (não operada ponta-a-ponta); camada agêntica Inicial;
avaliação e segurança de IA Iniciais. Engenharia de base sólida, superfície agêntica imatura.

**B. O que já está contemplado?** ATT&CK resiliente, LLM aditivo, confiança lida, "vazio é sinal",
dedup semântico, STIX-lite relacional, valores de decay, hunting procedural — vários **à frente** dos externos.

**C. Lacunas mais importantes?** P0 de segurança no MISP MCP; PIRs não cobrem fraude ao cliente; zero
regressão; pipeline nunca rodou; grafo sem arestas; decay sem código.

**D. 10 melhores oportunidades?** §8 — lideradas por MISP read-only, regressão, operar a pipeline,
ligar o grafo e os novos PIRs.

**E. Padrões a incorporar?** Roteamento negativo (CAP-12); governança de escrita idempotente (CAP-14);
edge tipada observed/inferred (CAP-21); scorer determinístico-first + grounding (CAP-32/33); "o modelo
mede, o código decide" formalizado (CAP-03); revalidação de dependências (CAP-17).

**F. Tecnologias externas que valem adoção?** Praticamente nenhuma inteira — só o **dataset CTI-Bench**.
Todo o resto é padrão reimplementado. REJECT explícito: Neo4j, LangGraph, inspect_ai/Docker, multiagente.

**G. Arquitetura-alvo?** Evolutiva e mínima: preservar a pipeline, ligar o grafo, 1 seam read-only,
MISP read-only + escrita com gate, envelope de proveniência, grafo só sob demanda. `03`.

**H. Ordem?** P0 (segurança+regressão+operar) → P1 (grafo, PIRs, decay, seam) → P2 (proveniência,
gate, revalidação) → P3 (evals, contradição). `04`.

**I. Hipóteses a validar antes de mudar?** Que os limiares dos novos PIRs não geram ruído (exige dado
real); que o LLM-judge calibra (r vs oráculo humano); que o teste barato de seleção-de-ferramenta
basta antes do eval de trajetória completo; que ligar as arestas resolve o PIR-6 na prática (rodar).
