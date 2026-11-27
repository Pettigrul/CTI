# 04 — Architecture Opportunity Map

Mapa de alternativas arquiteturais, **sem decisão**. Cada eixo traz as alternativas, o que as frentes encontraram a favor e contra, as dependências e o que precisa ser respondido antes de escolher. Uma recomendação preliminar aparece só quando a evidência converge; ela continua aberta à `wayfinder`.

Princípio que atravessa as frentes R1, R2, T2, T4, T5 e T8 `[INFERÊNCIA]`: **o LLM propõe, o código dispõe, conta e registra**. O `dorkctl` já é esse padrão no harness (plano → execução determinística → zero inconclusivo → triagem → evidência com hash). Quase toda alternativa abaixo é uma variação sobre *onde* esse limite fica.

```mermaid
flowchart LR
  subgraph Agente["Agente (4 runtimes)"]
    SK[Skills + references]
    LLM[Raciocínio]
  end
  subgraph Determ["Componentes determinísticos"]
    GW[Gateway / wrapper de query]
    AN[Motor analítico]
    KB[Catálogos compilados<br/>dorkctl · detctl · telemetria]
    CK[cases.py check<br/>grounding · vocab · resultado]
  end
  subgraph Estado["Estado do caso"]
    LG[ledger.jsonl]
    RAW[raw/sha256]
    VW[Vistas geradas<br/>relatório · navigator · timeline]
  end
  subgraph Fontes
    SIEM[SecOps · Datadog]
    LOC[Logs fornecidos]
    EXT[Enriquecimento externo]
  end
  LLM -->|plano tipado| GW
  GW --> SIEM & LOC
  GW -->|resultado tipado| LG
  GW --> RAW
  LLM --> AN --> LG
  LLM --> KB
  LG --> VW
  CK --> LG & VW
  EXT --> LG
  REV[Revisor isolado] -->|objeções| LG
  LG -.só evidência.-> REV
```

O diagrama mostra uma combinação possível, para dar vocabulário. Não é a arquitetura escolhida.

---

## E1. Como o agente acessa o SIEM

| Alternativa | A favor | Contra | Fonte |
|---|---|---|---|
| **A. MCP remoto oficial** (SecOps 70 tools, Datadog 478) | read-only imposto no servidor; IAM/RBAC; audit nativo; sem segredo local | sem stats, retrohunt, `test_rule`, raw search, `:validateQuery` (SecOps); `execute_code` no `core` (Datadog); zero não tipado; papéis de admin na doc do Google; limites instáveis | T3 §1.1.1, §1.1.4–5 |
| **B. MCP local de fornecedor** (`google/mcp-security`) | completo; código aberto | sem read-only; escrita que neutraliza detecção; tenant nos argumentos e padrão de terceiro | T3 §1.1.2, T8 R11-04 |
| **C. Wrapper / gateway próprio** sobre SDK e API | contrato de 9 elementos de propósito; zero tipado; teto, orçamento, pseudonimização, audit | código para manter; v1alpha do Chronicle; credencial no posto | SHERLOCK (R1-02), T3 O2, T8 P2 |
| **D. Híbrido**: A para explorar, C para a execução que vira evidência | ergonomia + rigor onde importa | duas superfícies, duas trilhas de auditoria; a fronteira "exploração × evidência" precisa ser imposta | T3 O3 |
| **E. Sem acesso vivo**: o operador exporta, o harness analisa localmente | não depende de credencial; nada sai do posto além do que já sai | latência humana; sem pivô iterativo | T4 §1.4, R1 [REC. PRELIMINAR] |

- **Dependências:** Q-01 (acesso), Q-02 (papéis), Q-03 (egress para o LLM), OP-J3 (a política precisa expressar allowlist e limites antes de A, B ou D).
- **Trade-off central:** confiar no controle do fornecedor (A) ou no próprio código (C). Em A, read-only é garantido por quem é dono da API, mas o zero continua não tipado e a evidência depende do formato do fornecedor. Em C, tudo é imposto pelo harness, ao custo de manter código.
- **Recomendação preliminar:** começar por E e pelo SIEM simulado (OP-B1, OP-I1), que não dependem de nenhuma resposta, e decidir entre A, C e D quando Q-01 a Q-03 estiverem respondidas. B só com fork e allowlist. `[REC. PRELIMINAR]`

## E2. Representação dos dados

| Alternativa | A favor | Contra |
|---|---|---|
| **A. Schema canônico completo** (OCSF ou UDM) | um só vocabulário | o mapa UDM↔OCSF perde dados (Tenzir); as plataformas já normalizam; o harness consulta, não ingere |
| **B. Nativo por plataforma** | sem tradução | o raciocínio e o eval ficam presos a cada plataforma |
| **C. Envelope de evidência + camada fina de entidades** (~15 campos: host, user, ip, processo, hash, domínio, url, tempo…) com normalização na hora da query (estilo ASIM) | bruto preservado (`raw`, `hash`, `source_ref`, `transformations`); entidades comparáveis entre fontes; barato | a camada fina precisa de mapeamento por fonte (OP-C2) |

- **Fonte:** T4 §1.1.1–3, §1.4, P1–P3; ASIM (T4-04); OCSF `raw_data_hash` (T4-01).
- **Recomendação preliminar:** C. A evidência converge entre as frentes T4 e T6. `[REC. PRELIMINAR]`

## E3. Onde mora o estado do caso

| Alternativa | A favor | Contra |
|---|---|---|
| **A. Markdown como hoje** + colunas | legível; zero migração | não verificável por código além do que o `check` já faz; observado e interpretado misturados |
| **B. `ledger.jsonl` append-only + vistas geradas** | verificável; reexecutável; base de eval; `supersedes` para correção | migração; a leitura humana depende das vistas |
| **C. SQLite ou DuckDB por caso** | consulta rica; serve também de store de logs (OP-B1) | binário no git; diff ilegível |
| **D. Plataforma externa** (TheHive, IRIS, Timesketch, OpenCTI) | UI e colaboração prontas | servidor para operar; perde a portabilidade entre 4 agentes; dado sai do posto |

- **Fonte:** T6 §3.2 (5 artefatos de estado + 4 vistas), P2–P6; R2 P8.
- **Restrição transversal:** `cases/` vai para o GitHub hoje (T8 L-11). Qualquer alternativa que acrescente dado de SIEM ao caso depende de Q-05.
- **Recomendação preliminar:** B para estado, C só como store de trabalho fora do git, se Q-05 permitir. `[REC. PRELIMINAR]`

## E4. Especialização de agentes

| Alternativa | A favor | Contra |
|---|---|---|
| **A. Generalista + skills + componentes determinísticos** (hoje) | portável nos 4 runtimes; nenhuma divisão mostrou ganho | contexto do investigador acumula |
| **B. Pipeline de agentes especializados** (triagem → hunter → analista → relator) | separação aparente de responsabilidades | nenhuma referência mostrou ganho; custo; o handoff perde detalhe; difícil nos 4 runtimes |
| **C. A + revisor isolado** (só vê ledger e tese) | único ganho medido: AIDA F1 0,958 × 0,744 | custo (~34k tokens por alerta no AIDA); vira teatro se vazar o raciocínio |
| **D. A + leitor em quarentena** (sem tools, lê conteúdo não confiável e devolve JSON revalidado) | contém injeção vinda de log ou de página | um passo a mais; não impede manipulação texto→texto |

- **Fonte:** R2 §1.5; R5-01, R5-12; Vigil `critic` e quarentena; SHERLOCK análise final sem tools; T8 §1.1.7.
- **Recomendação preliminar:** A + C, com D como opção para o modo telemetria. `[REC. PRELIMINAR]`
- **Em aberto:** como C se implementa igual nos 4 runtimes: o suporte a subagente isolado no Codex, no pi e no agy não foi verificado nesta pesquisa (ver `08-agents-skills.md` §4).

## E5. Conhecimento: como chega ao agente

| Alternativa | A favor | Contra |
|---|---|---|
| **A. Prosa em skills e references** | barato; portável | envelhece; o modelo pode não consultar |
| **B. Catálogos compilados + CLI de consulta estreita** (`dorkctl`, `detctl`, registro de telemetria) | determinístico, citável, barato em tokens, com `source_commit` | build e atualização periódica; licenças mistas |
| **C. MCP de conhecimento** (por exemplo, `mitre-mcp`) | integração nativa | a versão atual não expõe a camada v18+; superfície de tools a governar |
| **D. RAG vetorial** | cobre texto livre | não determinístico; difícil de citar; nenhuma referência de hunting mostrou ganho |

- **Fonte:** T5 P1–P4, §1.1.1–2; precedente `google-dorking`; R1 P15 (conhecimento gerado do inventário real).
- **Recomendação preliminar:** B para conhecimento estruturado (ATT&CK, Sigma, LOL\*, telemetria) e A para método. `[REC. PRELIMINAR]`

## E6. Analítica

| Alternativa | A favor | Contra |
|---|---|---|
| **A. LLM lê os eventos e decide** | flexível | o contexto não cabe; "amostra e generaliza" (T7-11); o silêncio é lido como saúde |
| **B. Funções nativas do SIEM** (YARA-L `window.*`, entity graph; Datadog New Value, Anomaly…) | roda onde o dado está | plataforma-específica; algumas exigem regra criada (escrita) |
| **C. Motor local determinístico** (DuckDB + funções: stacking, beaconing, raridade…) | reprodutível; testável; serve ao eval | duas implementações (local × SIEM) podem divergir |

- **Recomendação preliminar:** B e C, com o LLM escolhendo a técnica e interpretando o resultado agregado. A como anti-padrão. `[REC. PRELIMINAR]`

## E7. Conteúdo de detecção

| Alternativa | A favor | Contra |
|---|---|---|
| **A. Sigma como intermediário único** | portável; corpus grande | backend Datadog arquivado; SecOps preso ao pySigma 1.x; correlação limitada |
| **B. Nativo** (YARA-L e regra Datadog) | expressividade total; validação na API | sem portabilidade; validação só online e com escrita |
| **C. Sigma opcional + nativo como saída**, com `sigma.matching` para teste offline | testa offline o que é portável; nativo onde precisa | dois caminhos |

- **Fonte:** T5 §1.1.4–6; T4 §1.1.5–6; T3 §1.1.9 (bugs que compilam em regras oficiais).
- **Recomendação preliminar:** C, e o harness para em `review` (OP-H1). `[REC. PRELIMINAR]`

## E8. Onde as regras são impostas

| Alternativa | A favor | Contra |
|---|---|---|
| **A. Prosa em `AGENTS.md` e skills** | barato | o modelo esquece; não auditável |
| **B. Hook PreToolUse (`guard.py`)** | os 4 agentes; já existe | só vê a chamada, não o resultado; hoje falha aberto e não cobre Bash nem Web |
| **C. Dentro da tool** (gateway, `dorkctl`) | vê chamada **e** resultado; impõe teto e tipagem | só vale para as tools próprias |
| **D. No `cases.py check`** | pega o que escapou; verifica o artefato final | depois do fato |
| **E. No fornecedor** (IAM, `mcp_write`, Data RBAC) | não depende do harness | granularidade do fornecedor; Viewer ≠ só leitura |

- **Leitura:** as camadas são complementares, não alternativas. A pergunta para a `wayfinder` é **qual regra mora em qual camada**. Exemplos: "vazio ≠ benigno" em C + D; read-only em E + B; urlscan privado em B (já está).
- **Fonte:** T8 §1.4 (alternativas A–F de arquitetura de segurança); T3 §1.1.10.

## E9. Avaliação

| Alternativa | A favor | Contra |
|---|---|---|
| **A. Benchmark público** | comparável | contaminado; não mede hunting em UDM ou Datadog; licenças |
| **B. Eval próprio com replay e SIEM simulado** | mede o harness real; fixtures do banco | construção; fidelidade limitada |
| **C. Só gates de caso** (Fase 0) | mede todo caso real; barato | mede forma, não acerto |
| **D. Ferramenta de eval de terceiros** (inspect, promptfoo, `claude plugin eval`) | infraestrutura pronta | não carregam hooks nem `.mcp.json`; nenhuma cobre os 4 runtimes; SaaS não serve para TLP:AMBER |

- **Recomendação preliminar:** C já, B em fases, A só como controle de contaminação. `[REC. PRELIMINAR]`

---

## Dependências entre eixos

```mermaid
flowchart TD
  Q[Q-01..Q-05<br/>acesso · papéis · egress · dados no git] --> E1
  Q --> E3
  VOC[OP-A2 vocabulário] --> RES[OP-A3 resultado tipado]
  RES --> E1
  RES --> CK[OP-A1 grounding]
  E3 --> RES
  E3 --> E9
  E2 --> E1
  E5 --> E1
  E8 --> E1
  E4 --> E9
```

- O que **não depende** de nenhuma resposta do banco: OP-A1, A2, A3, A5, A7, B1, D1, D2, E1–E3, F1, F3, I1 (Fases 0–2), I2, J1, J2.
- O que **depende**: E1 (acesso), J5–J7 (papéis e egress), C1 e C2 (quem conhece as fontes), E4 (onde moram os logs do canal digital).

## Riscos arquiteturais que atravessam os eixos

1. **Gate fora do caminho obrigatório.** O Hecate publica o que reprova a própria política (R1 §1.9). Toda regra em código precisa estar no caminho que o agente não pode pular.
2. **Formalismo que trava hunts curtos.** Hipótese-objeto, ledger e cobertura podem tornar um hunt de 20 minutos num inventário. Precisa haver um modo leve.
3. **Divergência entre os 4 runtimes.** Cada componente novo (hook, subagente, tool) precisa existir igual no Claude Code, no Codex, no pi e no agy, ou declarar onde não existe.
4. **Dado de SIEM no git e no transcript.** Qualquer acesso vivo muda o perfil de dado do repositório (T8 L-6, L-11).
5. **Dependência de fornecedor instável.** O MCP remoto do SecOps é recente e a API do Chronicle é v1alpha.
