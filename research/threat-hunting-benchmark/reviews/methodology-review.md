# Threat Hunting Methodology Review — Phase 3

**Reviewer role:** hypothesis-driven hunting practitioner. I wrote none of the reports audited here.
**Date:** 2026-10-13.
**Object of review:** the reports, and the methodology claims they make about their subjects — not the
external projects themselves.

Severity is calibrated so that **CRITICAL** means a downstream phase reading the catalog would reach a
materially wrong conclusion. Every finding is labelled **[SUBSTANCE]** (a claim about hunting
methodology) or **[RELIABILITY]** (a claim about how well a report supports its own judgment).

---

## 1. Executive Summary

**There is a defensible consolidated hunting lifecycle derivable from this corpus, and it is narrower
than any single report implies.** Thirty references produce a corpus in which the *Plan* stage is
encoded five separate times, the *Execute* stage exists only as transport (C-series MCP) or as
scheduled detection (D05), and the *Report* stage — the stage that decides whether hunting compounds —
is implemented by exactly one artifact in the whole corpus, a four-hunt personal repository (B05). A01,
the designated primary methodology reference, says this about itself in its own README. Sixteen other
reports say it about their own subjects. That convergence is the strongest result in this review and it
crosses every author boundary.

**Hypothesis quality is the corpus's weakest link, and the weakness is structural, not accidental.**
A01's hypothesis contract — the sentence form *"A threat actor might use [behavior] for [outcome]"*,
ATT&CK optional, and an explicit ban on time windows, environment scope and data sources at hypothesis
time — is a well-reasoned design for a *portable, reusable* hypothesis. It is also, by construction,
incapable of producing a *falsifiable* one, because three of the four things a refutation criterion
needs (window, population, the telemetry that would have to be silent) are the three things it forbids,
and no later stage in the chain reclaims any of them. I defend the deferral and reject the
non-reclamation.

**Exactly one artifact in the corpus clears a falsifiability bar.** B05's `HUNT-0008` states two
adversary design choices, names four invariants that must survive a rebuild, and adds a failure
criterion — *"any rule that pins a value we observed once is worse than no rule, because it creates
false confidence"* — which its own repository then violated and corrected three days later (D07 §10.3).
That is a hypothesis specific enough to be violated, a violation observed in the wild, and a logged
correction. It is n=1, it sits in a 23-commit single-author repository, and it is not in any
methodology reference.

**The best-solved methodology question in the corpus is outcome handling, and it is not solved by
A01.** A04 (`sivolko/Security-Skills → threat-hunter`) mandates a three-value verdict
(confirmed / refuted / inconclusive) with "inconclusive" explicitly legitimated when telemetry cannot
answer, and separately mandates distinguishing *"no results"* from *"no visibility"* — *"these have
very different implications for Act"*. A05 carries the same trinary independently
(POSITIVE / NEGATIVE / INCONCLUSIVE plus a disposition). A03 encodes three terminal artifact types
(rule / documented dead-end / coverage gap). A01 and A02 carry none of this: the THP skill chain is
unidirectional with no verdict step at all. A catalog that ranks references by "methodology quality"
on A01's basis inverts the truth on the question that matters most.

**Visibility gaps are treated as a deliverable by four references and validated by none.** A04 kills
the hunt in Prepare on *"we don't log that"* and schedules deliberate blind-spot hunts; A03 makes
"telemetry gap + ingestion backlog" one of three mandatory artifacts; A01's data-source skill separates
*Gaps* from *Assumptions* with a thrice-repeated disclaimer that schema ≠ data flowing; A06 carries
Palantir ADS's "Blind Spots and Assumptions". Every one of these is a planning-time assertion about an
environment nobody inspected. B01 is the corpus's demonstration of the inverse failure: four silent
fallbacks that make *"0 threats in real traffic"* indistinguishable from *"3 threats in fabricated
data"*.

**On report reliability:** the corpus is unusually disciplined. FACT/DOC/INFERENCE tagging is applied
consistently, "what I could not verify" sections are present and specific, and several reports visibly
refuse the framing the brief handed them (B01 scores 17 of 20 hunting criteria as absent and declares
its own subject non-transferable; B03 states before grading that the hunting rubric is the wrong
instrument for its subject). Four reliability problems: one internal contradiction in A01's hypothesis
paragraph; a single-source finding elevated to a corpus-wide superlative by the review mandate rather
than by A01; a systematic incentive in the common brief to promote prose conventions to "architectural
patterns"; and — the one with the widest reach — **the Phase-2 rubric itself has no row for
falsifiability, null-result semantics, or gap-as-deliverable**, so silence on those questions across 30
reports means "not asked", not "not present", and every report that raised them did so unprompted
(M-10b). That last point cuts both ways and mostly in the corpus's favour: it means the findings this
review leans hardest on were volunteered, not harvested.

---

## 2. Method and what you read

**Read in full, by me:** `07-research-coverage.md` (first, as instructed), `_researcher-brief.md`,
`00-current-architecture.md` (§3.3 invariants and §7 reusable assets), `projects/A01.md` (786 ln),
`projects/A02.md` (983 ln), and the methodology-bearing sections of `A03`, `A04`, `A05`, `A06`, `B05`,
`D07`, `E01`, `E03`, `E05`, `D01`, `D04`, `D05`, `D06`, `D08`, `E04`, `E06`, `C01`, `C02`, `C05`,
`C06`. I also read the sibling `reviews/detection-engineering-review.md` in full, to avoid duplicating
its scope and to check for conflicts with it (none found; two cross-references noted).

**Read by delegation, with verbatim quotes and line numbers returned to me:** `B01.md` (1,705 ln),
`B02.md` (1,844 ln), `B03.md` (2,605 ln). I briefed the readers on the intra-author correlation rule
and asked them to answer "absent" explicitly rather than infer. Their quotes are attributed below as
such.

**Authorship map applied throughout** (from `07-research-coverage.md`): agent 1 = A01+A02;
agent 2 = A03+A04; agent 3 = A05+A06; agent 4 = B01; agent 5 = B02+B03; agent 7 = B05+D07;
agent 8 = C01+C02; agent 9 = C05–C08; agent 10 = D01+D02+D03; agent 11 = D04+D06; agent 12 = D05+D08;
agent 13 = E01+E02; agent 14 = E03+E04+E05; agent 15 = E06. **Only B01 and E06 are isolated reads.**
No agreement between siblings is counted as corroboration anywhere in this review; every
cross-author crossing is named explicitly.

**Not done:** I executed nothing, cloned nothing, and did not re-research any external project. I made
no WebFetch calls — the one candidate (re-verifying the canonical PEAK definition) turned out to need
no adjudication, because three different authors independently state the same canonical form (§6.1).
That non-fetch is recorded in §7.

**Second-wave caveat inherited:** `07-research-coverage.md` records that A06 and E01 were among 12
reports lost to a session limit and rewritten from retained context with reduced second-pass
verification. Both are load-bearing in this review (A06 for the composition experiment, E01 for the
ground-truth ceiling). I flag the dependency rather than discount the content.

---

## 3. Findings

### M-01 · CRITICAL · [SUBSTANCE] — The corpus is a *Plan*-stage corpus. No reference implements the Execute or Report stage of a hunt, and the convergence on this crosses every author boundary

A01 states the lifecycle and then withdraws two thirds of it, in the project's own words
[A01 §6.1, quoting `README.md` and `docs/intro.md` verbatim]:

> **Plan** … **Execute** — Apply the plan by running queries, analyzing results, and iterating as
> assumptions are tested … **Report** — Capture outcomes regardless of results, including findings,
> false positives, visibility gaps, and follow-on actions.

> "While the framework spans the full hunting lifecycle, the work in this repository currently
> concentrates on **formalizing the planning stage**."

A02 then quantifies it against its own 23-sub-stage grid: **10 of 23 sub-stages covered, all 10 in
Plan**, with Execute and Report scored ❌ across the board, and two of them *forbidden* rather than
merely absent (`"Do NOT determine whether the behavior is suspicious or anomalous"`,
`"You MUST NOT execute queries or validate results in this skill"`) [A02 §6, §9]. A02 is agent 1's
second report, so that is one reading expressed twice — but the same verdict arrives from every other
author:

| Report | Author | Execute / Report verdict, verbatim or near |
|---|---|---|
| B01 | 4 (isolated) | `"Não existe 'planning agent' — nem em código, nem no README"`; graph is a DAG with **0 `add_edge`, 0 cycles**; `"produz relatório de incidente, não documentação de hunt"` |
| A03 | 2 | Verdict is per *hit*, not per hypothesis; `"não há declaração de cobertura negativa estruturada"` |
| A04 | 2 | `"para-se exatamente no ponto onde a execução começaria"` — zero queries in the whole skill directory |
| A05 | 3 | `"Para um hunt real falta tudo que toca dados: conector, schema, execução, validação"` |
| A06 | 3 | No hunting skill at all; hunting is a *composition* of three skills whose triggers never mention it |
| D01 | 10 | 140 pre-formulated hunting hypotheses; `"não há campo para plano de investigação, consulta de pivot ou critério de encerramento"` |
| D04 | 11 | 143 hunts, 246 queries; hunt→next-step is explicitly out of scope ("pivot into the UI") |
| D05 | 12 | `type: Hunting` is a saved search that `"nunca alerta e nunca pontua risco"`; `"N/A — não há loop de hunting interativo … ou geração de hipótese assistida"` |
| C01, C02 | 8 | Hypothesis formulation `"não é função do servidor"`; no hunt state, no hunt memory, no eval |
| C05, C06 | 9 | Transport. `"A metodologia que existe está em prompts, não em código executável"`; no hunt artifact persisted |
| E04 | 14 | `"Attack Range não faz hunting. Ele produz o substrato"` |
| B02 | 5 | `"[FATO] **Não existe workflow de threat hunting neste projeto.**"`; `investigation_plan` is 1–2 free-text sentences, `"Nunca é estruturado, nunca é testado, nunca é reavaliado"` |
| B03 | 5 | `"é um **harness de triagem de alertas**, não uma plataforma de threat hunting … o fluxo é **alert-driven e reativo**, não hipótese-driven"` — despite an agent literally named *Threat Hunter* emitting `hunt_summary` |
| B05 | 7 | The **only** persisted hunt record in the corpus: four hunts |

**Why CRITICAL:** the single most likely downstream error is to read "A01 encodes Plan → Execute →
Report" as a lifecycle the corpus supports, and then to build a gap analysis against a three-stage
baseline that no reference has ever instantiated. The defensible baseline is one stage deep. The
consolidated model in §4 is written to make that unmistakable.

---

### M-02 · CRITICAL · [SUBSTANCE] — Falsifiability is n=1, it lives outside the methodology references, and A01's hypothesis contract cannot produce it by construction

A01's contract, verbatim from the template [A01 §6.4; A02 §5 skill 2]:

- Title: *"A threat actor might use [attack behavior] for [outcome]."*
- Explanation: 1–4 sentences, including *"what observable system or behavioral effects would be
  expected if the activity occurred"*
- ATT&CK: **optional**, *"Do not force a mapping if uncertain."*
- And the ban: *"Do NOT define time windows, environment scope, data sources, or constraints in this
  step. Those details are defined later when the hunt is assigned to a specific environment."*

The ban is the problem. A02 then establishes that the deferral is never collected:
**no file in the 13-file skill set mentions a time window anywhere except in that prohibition**
[A02 §13 W8; `grep -il 'time window\|temporal'` → only the prohibition], the final blueprint template
has no time field, and the chain is a unidirectional DAG with `"nenhum caminho de volta declarado"`
[A02 §6]. So the hypothesis is portable and permanently untestable: it names a behavior and an expected
observable, and nothing downstream ever binds it to a window, a host population, or a statement of what
silence would mean.

The legacy corpus is no better. A01's own reading of the 26 hunts [§6.4]: all follow
*"Adversaries might be <action> in my environment"*, and

> "nenhuma declara **critério de refutação**, **janela temporal**, **população de hosts** ou **o que
> contaria como evidência negativa**. O que as torna testáveis na prática é a seção
> `Pre-Recorded Security Datasets` … **Isso é validação de detecção, não teste de hipótese em ambiente
> real.**"

E01 — a different author (agent 13), so this is a genuine crossing — independently closes the escape
hatch that the datasets provide: the Security-Datasets corpus carries **no per-event label**, only a
declaration of which technique was executed, the only label-shaped field is `"tags": ["mordorDataset"]`
present in 2067/2067 records, there is **no benign corpus and no negative label**, and therefore

> "✅ **Pode provar**: 'o sistema produziu alguma detecção para a técnica T' … ❌ **Não pode provar**:
> 'o sistema encontrou os eventos maliciosos certos e não inventou outros'."

So the one thing that made THP's hypotheses look testable can only ever answer *"did it fire?"* — never
*"would silence have meant anything?"*.

Against that, the single artifact that clears the bar, from B05 §6.2 [`HUNT-0008 ## Hypothesis`]: it
names two adversary design choices (scatter, per-build name rotation), predicts that neither defeats
detection, names **exactly four invariants that must survive a rebuild** (layout shape, config key
names, persistence lineage, protocol handshake), and adds the corollary

> "any rule that pins a value we observed **once** is worse than no rule, because it creates false
> confidence"

— which D07 §10.3 then shows was violated by two Suricata rules in the same commit, invalidated by a
real operator rotation three days later, and corrected on 2026-09-02 with the lesson logged *against
the hypothesis that predicted it*. That is the only closed falsification loop in thirty references.
B05 itself rates the trajectory honestly: `HUNT-0005`'s hypothesis is
`"um *premise*, não uma hipótese falsificável: 'leave durable signatures that enable identification'
has no state of the world that refutes it"`.

**Why CRITICAL:** "hypothesis-driven" is the phrase the whole benchmark is organized around. If the
catalog records it as a corpus-wide property, every later phase will assume a capability that exists
once, by accident of one author's maturation over three months, in a repository with one star.

---

### M-03 · CRITICAL · [SUBSTANCE] — The three-state outcome distinction is the best-solved methodology question in the corpus, and A01/A02 do not solve it

This is the honest-hunting question: is *hypothesis not refuted* distinguished from *hypothesis not
tested* from *telemetry absent*? Scored per reference, with the author in brackets:

| Reference | Not refuted | Not tested | Telemetry absent | Verbatim anchor |
|---|---|---|---|---|
| **A04** [2] | ✅ `refuted` → *coverage statement* | ⚠️ folded into `inconclusive` | ✅ `inconclusive` + declared gap | `"'Inconclusive' is a valid outcome if the telemetry genuinely can't answer it — say so and note the coverage gap"`; and `"Distinguish 'no results' … from 'no visibility' … these have very different implications for Act"` |
| **A05** [3] | ✅ NEGATIVE | ⚠️ | ✅ INCONCLUSIVE | `"every hunt yields a hypothesis, the query, the result (found/not-found/inconclusive), and a disposition"` |
| **A03** [2] | ✅ as artifact type | ❌ no per-hypothesis verdict | ✅ as artifact type | Step 4 three artifacts: rule / `"Documentar hunt (query, escopo, janela, conclusão)"` / `"Documentar gap + backlog de ingestão"`; but `"O desfecho é por *hit*, não por *hipótese*"` |
| **A06** [3] | ⚠️ *"Document findings whether positive or negative"* | ❌ | ⚠️ | `"Sem critério trinário formal (found/not-found/inconclusive) nem disposição nomeada"` |
| **A01 / A02** [1] | ❌ | ❌ | ⚠️ *planning-time* Gaps vs Assumptions only | A02 §6: Report sub-stages ❌ ×5; `hunt-analytics-generation` *forbids* deciding what is suspicious |
| **B05** [7] | ❌ | ❌ | ❌ | `status: closed` ×4, `outcome:` starts `"Positive."` ×4; `"A reader cannot tell whether negative hunts are not run, not written up, or not cleared for release"` |
| **D05** [12] | ✅ by content class | — | — | `type: Hunting` = *"No finding, no intermediate findings, no threat objects"* — results for a human, never an alert |
| **B03** [5] | ❌ at hypothesis level | ❌ | ✅ **in code, at indicator level** | *"indicador desconhecido é reportado como **UNKNOWN, não como benigno**"* (`src/tools/ioc.py:100-118`); plus `used_llm=False` propagated with a report caveat and confidence capped at 0.6 |
| **B02** [5] | ❌ | ❌ | ❌ | `set_status(COMPLETE)` overwrites any `FAILED` → *"**O sistema é estruturalmente predisposto a reportar sucesso**"*; and the Scout prompt *synthesises* absent log lines with no synthetic marker |
| **B01** [4] | ❌ and actively corrupted | ❌ | ❌ | `json.loads` failure path makes `"No threat detected"` classify **as a threat** because the string contains "threat" — *"o pior defeito de lógica que encontrei"* |

Three things make this finding load-bearing rather than a table.

First, **the emulation side of the corpus independently discovered the same three states and gave them
a taxonomy of cause.** E03 §10.3, designing a validation loop over Atomic Red Team, lists as a
requirement: *"Lógica de veredito com três estados, não dois. Um teste cujo `prereq_command` falhou não
é 'detecção falhou'; é 'teste não rodou'. Confundir os dois contamina qualquer métrica."* E05 then finds
it shipped: CALDERA's `report()` emits `skipped_abilities` where
`get_skipped_abilities_by_agent()` returns an `ability_id` plus a **`reason_id`**, with precedence when
several reasons apply — *"cobertura negativa com causa … distingue 'a detecção falhou' de 'o ataque nem
foi tentado'"*. E03 and E05 are **the same author (agent 14)**, so that is one reading expressed twice
and must not be recorded as corroboration — but it arrives at the same distinction from the attacker
side that A04 and A05 (agents 2 and 3) reach from the hunter side, and **that** crossing is real.

Second, **the only in-code implementation of "absence of information ≠ negative result" in the whole
corpus is B03's**, and its own report files it under false positives rather than under hunt outcomes:
an unknown indicator is reported as `UNKNOWN`, not benign (`src/tools/ioc.py:100-118`); non-matching
log lines are discarded rather than padded because *"padding the results with noise actively misleads
the hunter agent"*; and a run that lost its LLM carries `used_llm=False` into the state, a caveat into
the report, and a hard cap of 0.6 on confidence. That last mechanism is **B01's prescription found
implemented** — B01 (agent 4) argues from a failure that degradation must be a typed `provenance` /
`degraded` field and never a log line; B03 (agent 5) finds a project that does it. Different authors,
different subjects, same conclusion: a real crossing, and the strongest support in the corpus for
clause 10 of §5.

Third, **the baseline project already names the equivalence**, in `00-current-architecture.md` §7:
`| **Zero resultados ≠ sucesso** | run_intel.py:82-84 | hipótese não falsificada ≠ hipótese testada |`,
alongside `"Nunca falhar em silêncio"` and the rule that the LLM may only add
(`LEFT JOIN` on purpose, so *"linha ausente significa 'IA não rodou', nunca 'não é relevante'"*). I make
no recommendation about that project; I record that the mapping between an engineering invariant and a
hunting epistemic state is already written down there, and that B01's P4(f) is the same insight derived
from a failure — *"o analista não consegue distinguir '0 ameaças em tráfego real' de '3 ameaças em dados
inventados'"*, with the proposed fix being a **typed** `provenance` / `degraded` field in the output
rather than a log line.

**Why CRITICAL:** A01 is designated primary methodology reference. On the single question that separates
honest hunting from decorative hunting, A01 ranks below two skill collections that the corpus otherwise
rates as thinner. Recording A01 as the methodology spine without this correction propagates a two-state
world into every later phase.

---

### M-04 · HIGH · [RELIABILITY] — A01 §6.4 contains an internal contradiction about falsifiability, and the review mandate's compression of it is right in conclusion and wrong in attribution

A01 §6.4, one paragraph, two incompatible claims:

> "Todas seguem o padrão 'Adversaries might be <ação> in my environment' … são **falsificáveis** e têm
> escopo de ambiente implícito. Mas nenhuma declara **critério de refutação**, **janela temporal**,
> **população de hosts** ou **o que contaria como evidência negativa**."

Both halves are defensible under *different* definitions: falsifiable *in principle* (the sentence
asserts a state of the world that could be false) versus falsifiable *in practice* (there exists a
procedure whose negative outcome refutes it). A01 does not distinguish them, and the paragraph reads as
self-cancelling.

The mandate I was given states that "A01's own 26 legacy hunts reportedly do not" produce falsifiable
hypotheses. That conclusion is correct under the operational definition I defend in §5 — but A01 does
not say it. A01 says the opposite in the same breath. Downstream must record the **tension**, not
either half, and must not cite A01 as authority for "its own hunts are not falsifiable".

*Missing evidence:* none. This is a definitional dispute, not an evidentiary one, which is why §5 states
the contract explicitly rather than appealing to any report.

---

### M-05 · HIGH · [RELIABILITY] — The internals × tradecraft bifurcation is a single-source finding, and its promotion to "the corpus's most original contribution" came from the review prompt, not from A01

A01 §6.2 and §14 P1 describe the two-step research split: Step 2 researches *system internals* only
(≤5 Tavily queries, 6-section coverage checklist, *"Focus on where behavior leaks, not on detections"*,
and an explicit ban on reading the tradecraft guide); Step 3 researches *adversary tradecraft* only
(≤5 queries, its own 6-section checklist, *"Focus on effects, not signatures"*, *"Avoid naming tools
unless they reveal a distinct execution path"*, and the mirror ban). A01's own claim about it:

> "Esse é o aporte metodológico mais original **do projeto**"

— project-scoped. The reviewer mandate restates this as *"reportedly the corpus's most original
contribution"*. That escalation is not in A01.

It also cannot be tested: `grep -i "system internals"` across all 30 reports hits **A01 and A02 only** —
both agent 1. No other reference in the corpus contains an analogous bifurcation, so the superlative is
unfalsifiable from inside the corpus and the finding has no cross-author corroboration available even in
principle. Record as **single-source, uncontradicted, uncorroborable**.

(The nearest neighbours are different animals, and conflating them would be an error: A04's **ABLE**
decomposes a hypothesis into Actor / Behavior / Location / Evidence — a scoping instrument, not a
research-phase separation; A06's **ADS** separates a rule from its operational context; A01's own
"Gap vs Assumption" separates verified from assumed telemetry. None of the three separates *how the
system works* from *how it is abused*.)

---

### M-06 · HIGH · [SUBSTANCE] — The bifurcation is defensible and partially transferable, with two specific failure modes, one of which the corpus already exhibits

Taken on its merits rather than its billing, the split does real work. The failure mode it targets is
real and is visible elsewhere in this corpus: A03's hunting skill opens from the attacker side and its
three example queries carry two verifiable errors including a KQL predicate that returns zero rows
because the author's mental model of the `SigninLogs` schema is wrong — exactly what "research the
system before the adversary" is meant to prevent. The strongest internal evidence that the sequence
*works* is A01's own legacy chain in `190810-RemoteWMIExecution`: `Win32_Process.Create` runs under
`Wmiprvse.exe` → `Wmiprvse.exe` is a DCOM server → the child inherits a **network type (3)** logon
session → therefore Analytic III is a join of 4688 × 4624 `LogonType=3`. Internals → observable →
analytic, in that order, with the analytic deriving from the internals rather than from a tool name.
That is the pattern's existence proof, and it predates the skills by six years.

**Where it would fail, specifically:**

1. **It presupposes a documented system.** Both guides are search-and-synthesize over public
   documentation (Tavily, ≤5 queries, *"primary sources"* prioritized). It degrades exactly where
   hunting is hardest: undocumented cloud control planes, closed SaaS audit surfaces, proprietary
   agents, and novel tradecraft with no public write-up. A01 supplies its own evidence for the
   platform asymmetry — 13 substantive Windows internals documents against
   `docs/library/{azure,linux,macOS}/intro.md` as **7-byte stubs**, never filled, and 26/26 hunts
   `platform: Windows`.
2. **There is no reconvergence step.** Nothing in the chain forces the two halves to meet at a shared
   observable before the hypothesis is written. `hunt-focus-definition` is told to synthesize from
   three sources and select one pattern, but no step asks *"does the abused capability leak through a
   telemetry surface the internals research identified?"* — the question the WMI example answers
   brilliantly and the skill chain never poses. Combined with the absent back-edge (A02 W7: schema
   grounding can reveal the hypothesis is unobservable and there is no declared route back), the
   bifurcation can produce two good research halves and a hypothesis that no telemetry can address.

**Transferability outside Windows-centric hunting:** the *form* transfers; the *budget and checklists*
do not transfer unexamined. A01 §15 O1 proposes the CTI analogue itself — how registrars / hosting /
CDN / certificate transparency legitimately work, versus how they are abused by typosquatting /
fast-flux / bulletproof hosting — and flags the correct trade-off, that the extra turns pay off on open
investigations and are waste on point IOC enrichment. The ≤5-query budget is arbitrary (A01 says so)
and is calibrated to a well-documented OS subsystem; for a cloud control plane whose documentation is
release-noted rather than architectural, the same budget buys materially less coverage.

---

### M-07 · HIGH · [SUBSTANCE] — PEAK: structurally encoded in two references with opposite fidelity; both reports' evidence supports their own conclusions, and the canonical definition has cross-author corroboration

The mandate asks specifically about A03. A03's answer is explicit and well-anchored
[A03 §6.4, *"avaliação pedida explicitamente"*]:

> **"Veredito: codificado estruturalmente, com fidelidade factual parcial e nomenclatura incorreta."**

Evidence A03 gives for "encoded": `## Methodology — PEAK framework` at line 15 is the organizing axis;
the four step headings structure **90 of 226 lines**; each step carries distinct, non-interchangeable
operational content (hypothesis criteria / three execution patterns / three-outcome taxonomy / three
artifact types); and the closing sentence operationalizes PEAK's actual thesis —
*"The whole point of the methodology is to turn every hunt into either a rule, a documented dead-end, or
a coverage improvement"*. Evidence A03 gives for "unfaithful": the skill writes
*"PEAK (Prepare, Execute, Act, Knowledge)"* as **four** phases where canonical PEAK is
*"Prepare, Execute, and Act with Knowledge"* with Knowledge transversal; **ABLE is absent**
(grep-verified); the canonical three hunt types including **M-ATH** are absent and replaced by the
author's own three execution patterns; and **TaHiTI** appears exactly twice — in the `description`
trigger list and in `## References` — with no body text, which A03 calls *"name-drop puro"*.

So the answer to the mandate's question is: **PEAK is structurally encoded in A03's subject and TaHiTI
is name-dropped in the same file**, and A03's own evidence supports both halves. The report does not
overreach; if anything it under-sells the consequence, which it records only as a Medium risk
(*"Agente aprende definição errada de PEAK"*).

A04 — same author, agent 2, so **not** independent corroboration — is the opposite case and A04 says so:
*"É a codificação mais fiel do PEAK entre as referências desta investigação"*, verifying all four
canonical elements (three phases, Knowledge transversal, ABLE as the scoping instrument, the three hunt
types including M-ATH) and treating TaHiTI substantively, with a selection criterion between the two
frameworks (*"Where PEAK is hunt-execution-centric, TaHiTI puts more structure around the
intelligence-to-hypothesis handoff"*).

**The canonical definition itself does cross author boundaries**, which is what lets me accept the
fidelity judgment without re-fetching Splunk's page: agent 3 (A05) records PEAK and ABLE as
*"frameworks reais, citados corretamente"* in its subject's v3.0 note, and agent 12 (D08) independently
assesses a standalone PEAK restatement as faithful — *"A decomposição PEAK (Prepare/Execute/Act with
Knowledge) e os três tipos de hunt (hypothesis-driven, baseline, model-assisted) são fiéis"*, with
correct and prominent attribution to Splunk SURGe and David Bianco. Three authors, one canonical form.

**Full PEAK gradient the catalog should record** (four references, three authors):

| Reference | Author | PEAK status |
|---|---|---|
| A04 | 2 | **Structurally encoded, faithful** — 3 phases, ABLE, 3 hunt types incl. M-ATH, TaHiTI substantive |
| A03 | 2 | **Structurally encoded, unfaithful** — 4 phases, no ABLE, no M-ATH, TaHiTI name-drop |
| D08 | 12 | **Faithfully restated as a document**, with original hunt-record and metrics tables; never operationalized (zero hunts recorded) |
| A05 | 3 | **Cited correctly in a release note**; not the organizing structure of the skill |

---

### M-08 · HIGH · [SUBSTANCE] — Nothing anywhere in the corpus validates hypothesis quality, and every executable layer explicitly delegates hypothesis formulation to an unevaluated model

The methodology layers have no eval: A01/A02 — *"Zero arquivo de eval, zero caso de teste, zero rubrica,
zero métrica"*, with the author conceding *"evaluation is required for every skill"*, and the two
bundled `examples/` of the same research skill **diverging in both form and substance** with nothing
declaring which is the baseline (A02 calls this *"evidência direta de output instável"*). A03: no
`evals/`, no test prompts, no rubric, and its own field-feedback loop — the differentiator its README
advertises — has touched `owasp-audit` and `dependency-audit` only, **never** `threat-hunting`. A04: 3
commits in 21 minutes, never modified. A06: its own generated scorecard says
*"it does not execute skills against targets, so real-world accuracy and false-positive rates are
tracked as `not measured`"*, with **5 of 45** skills covered and **no** SecOps, hunting, detection or IR
skill among them.

The integration layer then hands the task to the model and says so. C01 (Microsoft Sentinel MCP):
*"Não é função do servidor. O servidor não formula hipótese; o modelo no cliente formula"*, with quality
`UNVERIFIED` and Microsoft's own caveat that *"Some models … might produce less accurate KQL queries"*.
C02 (falcon-mcp): quality `UNVERIFIED`, *"Sem framework de eval (issue #233 aberta pede exatamente
isso)"*. C05: *"delegada integralmente ao LLM"*, quality `UNVERIFIED`, *"sem eval, sem dataset, sem caso
de referência"*. That is agents 8 and 9 agreeing across an author boundary on the same structural
abdication.

E06 — one of the two isolated reads — closes the last door. The only academic attempt in the corpus to
have a model produce detection content measures something else entirely: the input already contains
*"the condition expression, selection names, field names with modifiers … and representative field
values"*, which E06 reads as *"re-serializar lógica de detecção já fornecida pelo analista em YAML no
estilo SigmaHQ"*, judged by `gpt-oss:20b` — **which is also the second-place competitor in the same
table** — with zero telemetry, no inter-judge agreement, no pre-training-contamination discussion
despite SigmaHQ being public, and a headline gap of 0.29 points on a 0–10 scale with no confidence
interval. Hypothesis *formulation* is untouched by it.

**Consequence for the lifecycle model:** the sibling detection review places hypothesis formulation in
its *"genuinely a model's job"* bucket. I agree with the allocation and add the constraint this finding
establishes: it is currently the only stage assigned to a model for which **no reference in the corpus
has any measurement instrument at all**, including the benchmark reference.

---

### M-09 · HIGH · [SUBSTANCE] — Five references treat a discovered visibility gap as a deliverable; none validates the gap claim, and two references demonstrate the cost of the inverse

Ranked by how expensive the gap is to ignore in each design:

1. **A04 — the only reference where a gap can abort the hunt.** Prepare checkbox 4 confirms
   availability **and retention**, with the rule *"A hunt that dies on 'we don't log that' should die in
   Prepare, not halfway through Execute"*; Execute checkbox 4 separates `no results` from
   `no visibility`; Act routes `inconclusive` to a declared telemetry gap; governance schedules
   deliberate hunts against blind spots — unmanaged endpoints, legacy/EOL, SaaS with no log feed —
   with the reason stated: *"This is where dwell time actually accumulates"*; and ATT&CK coverage is
   fed back *"with the date and verdict"*. A04 also reports the structural catch honestly: five of
   these highest-value items, including the availability check, the time-box and the
   no-results/no-visibility split, **exist only in `references/peak-framework.md`**, so an agent that
   loads only `SKILL.md` loses exactly the two items the text itself names as the causes of wasted
   hunts.
2. **A03 — gap as one of three mandatory terminal artifacts**: *"Faltou telemetria → Documentar gap +
   backlog de ingestão"*. Weakness A03 names itself: there is no data-availability check in Step 1, so
   the gap is discovered only at Step 4, after the query work.
3. **A01's data-source skill — the best *epistemics*, no environment contact.** The template's
   mandatory `## Gaps and Assumptions` separates **Gaps** (expected telemetry categories no available
   schema seems to represent) from **Assumptions** (planning inferences from schema names/descriptions),
   with the disclaimer repeated three times that this *"does not assert that data is currently flowing,
   complete, or retained"*, plus the anti-shortcut rule *"Do NOT search for data sources using specific
   table names"* that forces semantic discovery over recall of known tables. A01's own read is correct
   and worth preserving: it *"torna a ignorância auditável"*. It also never leaves the catalog.
4. **A06 — ADS "Blind Spots and Assumptions"** as one of nine filled components, i.e. the gap attached
   to the *rule* rather than to the hunt.
5. **B03 — the only *structural* guarantee that a gap reaches the artifact**, though not a structured
   gap object: `IncidentReport` has a mandatory caveats section whose contents are **injected by code**
   when the model omits them, and the role split forces the final agent to surface rather than close a
   gap — *"o reporter não pode buscar o que faltou; ele reporta a lacuna"*. Its enrichment prompt also
   demands *"Explicitly state where evidence is MISSING"*. Prose inside a caveat, with no taxonomy and
   no owner routing — but code-enforced prose, which is more than any methodology reference achieves.

And the doctrine-vs-implementation split inside the primary reference: A01's README promises that
*Report* captures *"findings, false positives, visibility gaps, and follow-on actions"* — while A02
scores all five Report sub-stages as absent, and the legacy corpus has
**`## False Positives` filled in 1 of 26 hunts** and `## Known Bypasses` in 4 of 26 with the cross-link
column empty in all four. The doctrine is the corpus's best statement of what a hunt should emit; the
same repository is the corpus's best demonstration of that doctrine going unimplemented.

The counter-examples are B01 and B02, from the same author boundary crossing as M-03. B02 renders a gap
as the string `"No external intel gathered"`, which — as its own report notes — says nothing about
whether the attempt failed or was never configured, while the Tavily client returns a silent `[]` on a
missing key, a missing package, or a failed call. And B01, where gaps manifest as silence by
construction: TensorFlow absent → SVM;
Zeek absent → scapy; scapy unprivileged → **hardcoded flows**; Pinecone absent → `[]` returned from the
function literally named `threat_hunt`. A default install *"executa o caminho degradado em todos os
quatro — entregando o mínimo enquanto a UI relata sucesso"*, and the only trace is one string appended
to `state.messages`. B01's prescription is the right generalization and the strongest transferable
lesson in that report: make the degradation **a typed field of the result** (`provenance`, `degraded`),
propagated to the final artifact, with synthetic mode `opt-in` and never an automatic fallback.

---

### M-10 · HIGH · [SUBSTANCE] — Every methodology rule in the corpus is honor-system prose; the only enforced rules are content rules enforced by CI, and the corpus proves the asymmetry twice

A02 states the mechanism plainly: progressive disclosure *"within this step ONLY"* and the
18 MUST / 26 "Do NOT" density are *"controle de contexto, não controle de execução — nada impede o
agente de violar. Não há validador, não há schema, não há teste."* A05's subject carries a trinary
verdict template *"não instrumentado"*; A04 prescribes *"atualizar a entrada com outcome + data após
cada hunt"* so the hypothesis library doubles as the coverage record, and A04 reports that the file is
static with no outcome field and nothing updating it; A06's role bundle mandates
*"Every unsuccessful hunt should document what was searched and why"* with
*"sem mecanismo de persistência que a torne verificável"*; D08 prescribes CI checks for a repository
with zero CI and demands *"Known blind spots, evasion paths, and retirement criteria"* per rule where
**0 of 46 rules carry any of those fields**.

Meanwhile the one place where a methodology-adjacent rule *is* enforced, it holds absolutely: D04's
validator requires `KEEP` **or** `STATS … BY` in Elastic-authored hunt queries, and 155 of 172 ES|QL
queries use `STATS … BY` — while `LIMIT`, listed in the same README's "Query Best Practices" and
**not** gated, appears in 37%. D04's own one-line conclusion is the governing principle for any
methodology contract: **"O que é validado é o que é cumprido."**

This converges with the sibling detection review's invariant 1 (*"Every field of any proposed schema
must be born with the test that enforces it"*) from the methodology side rather than the schema side.
It is the same law, reached by agent 11 for content and by A02/A04/A06/D08 for process, across four
author boundaries. The practical reading: a hypothesis contract with no validator is a wish, and
§5 below is written as checkable predicates for that reason.

---

### M-10b · HIGH · [RELIABILITY] — The Phase-2 rubric has no row for falsifiability, null-result semantics, or gap-as-deliverable; therefore silence on those questions is "not asked", not "not present" — and every report that raised them anyway did so unprompted

`_researcher-brief.md` §4 issues a fixed 20-criterion hunting rubric to all 15 researchers. Its rows
cover hypothesis formulation, hypothesis quality, ATT&CK mapping, data sources, telemetry coverage,
schemas, query construction, syntactic and semantic correctness, execution safety, pivoting, temporal
correlation, entity investigation, hypothesis re-evaluation, false positives, evidence quality,
detection generation, detection testing, hunt documentation and result reuse. It has **no row for a
refutation criterion, none for null-result semantics, and none for visibility-gap-as-output.** The
rubric is reproduced verbatim, same order and same labels, in at least B02, B03, A03, A04, A05, A06,
D01, D04, D05, D06, D08, C01, C02, C05 and E01 — i.e. it is the measuring instrument for the entire
corpus.

Three consequences, developed with evidence in §9.3:

1. **Absence of discussion is not evidence of absence in the subject.** B02 and B03 are silent on all
   three questions, and that silence is one instrument failure counted once, upstream of their author.
2. **Every report that addressed these questions volunteered them.** A04's three-value verdict and
   `no results ≠ no visibility`; A05's trinary plus disposition; A03's three terminal artifact types;
   B05's outcome-vocabulary critique; E03's three-state requirement and E05's `skipped_abilities` +
   `reason_id`; B01's typed `provenance` / `degraded` prescription; B03's `UNKNOWN, not benign`. None
   was asked for. This materially **raises** the evidential weight of M-02, M-03 and M-09 — those are
   not rubric rows being filled in, they are findings the authors chose to make.
3. **The one adjacent row, "reavaliação de hipóteses", is not a single property.** Four references
   score it for four different things: re-prompting the same agent (B02), a prompt sentence with no
   control flow (B03), a three-value verdict (A04, A05), and rule-level versioning and deprecation
   (D05). Aggregating that row across the catalog would produce a meaningless number.

A second, narrower instrument problem, recorded without resolution: B02 and B03 both operationalize
*"does not do threat hunting"* as the absence of KQL / SPL / ES|QL / VQL / Sigma strings in the tree,
verified by the same grep and tagged `[FATO]` in both. The verdict is right for both subjects on other
grounds, but the test is invalid in general and the corpus contains its own counter-example: **A04
contains zero queries and has the best hypothesis contract in the corpus.**

---

### M-11 · MEDIUM · [SUBSTANCE] — The only mechanism in the corpus that computes the host population of a hunt before execution is a security control, not a methodology artifact

Of the four fields a falsifiable hunt hypothesis needs, "host population" is the one no methodology
reference supplies and no content corpus records. It exists exactly once, as a guardrail: C06's
`velo_preview_hunt_scope` — *"'scout': estima escopo sem criar hunt; aplica `TargetAllAllowed` e
`max_hunt_clients`, expõe `exceeds_max_clients`"*. C05's `create_hunt` defaults to `paused: True` and
exposes `include_labels` / `exclude_labels` / `os_filter`, i.e. the selectors exist but nothing computes
or records the resulting denominator.

This matters because "hypothesis not refuted" is meaningless without a denominator: *not refuted across
how many hosts, of which population, for how long*. The corpus has the planning vocabulary (A04's ABLE
`Location`), the execution selector (C05/C06), and no artifact that joins them. Any downstream model
should record this as a **composition gap between a methodology reference and an integration
reference**, not as a missing capability of either.

---

### M-12 · MEDIUM · [SUBSTANCE] — Deferring the time window at hypothesis time is defensible; never reclaiming it is a defect, and the corpus contains both the best and the worst instance

The deferral has a stated rationale — A01's *restriction-with-rationale* pattern at work:
*"Those details are defined later when the hunt is assigned to a specific environment or operational
context"* — and it buys something real, a hypothesis portable across environments (A02 rates this one of
the three design decisions that make `hunt-focus-definition` the best-engineered skill of the five). The
defect is that *later* never arrives: no THP skill mentions a window, and the blueprint template has no
window field.

The best instance in the corpus is B05's, and it is a prose field in a personal repository:
*"**Time window:** 90-day lookback. ClickFix campaigns typically operate for weeks-to-months before
rotating infrastructure."* B05's own assessment — *"A **declared time window with a stated rationale** is
the single best field in the whole hunt template, and it is one of the things most hunt write-ups
omit"* — is one I endorse and promote into the contract in §5. It appears in 2 of 4 hunts, defensibly
absent from the OSINT and static-analysis ones.

At corpus scale the discipline is uneven and the numbers come from agent 11 via the sibling review:
D04 has an explicit window in 96.5% of hunts; D06 has none in 68.7% of queries. A01's legacy analytics
have **no temporal predicate at all** — joins are on `TargetLogonId` / `ProcessGuid`, and the
*"time window of 1-2 seconds"* that the hunt actually needs lives in `Hunter Notes` prose. A01 flags this
correctly as *"lacuna real"*.

---

### M-13 · MEDIUM · [RELIABILITY] — B05 and D07 carry the corpus's two best methodology artifacts, are intra-author, and describe a 23-commit repository; high evidence grade must not be read as representativeness

Agent 7 produced both. Together they contribute: the only falsifiable hypothesis with a pre-committed
failure criterion (B05 §6.2), the only documented unresolved finding with pre-committed settlement
criteria — the three *joint* criteria for infrastructure overlap, *"All three, never one alone. Until
then this stays logged and unasserted"* — and the only closed falsification loop in the corpus
(D07 §10.3). The evidence grade is the highest I saw: both reports re-derived generated artifacts
independently (B05 re-ran the Navigator-layer inversion and confirmed the committed layer is current;
D07 re-validated all 11 Sigma rules with its own parser and diffed all 11 embedded copies against the
canonical files, finding 11/11 byte-identical).

And the subject is **1 star, 0 forks, 0 issues ever, 23 commits, 211 KB, one contributor, 0 releases**,
which B05 itself puts in its second paragraph with the instruction *"Scale the claims below
accordingly"*. Both reports also name their subject's systemic weaknesses without hedging: positive-only
outcome vocabulary, no hunt reproducible from the artifact alone (every query depends on a withheld
value), CI that never reads the hunt pages, a maturity ladder never traversed, and nothing `stable`.

The catalog must therefore record two facts side by side: **highest evidence grade** and **n=1, single
author, hobby scale, intra-author pair**. The failure mode to avoid is "the corpus demonstrates
falsifiable hypothesis practice" — it demonstrates that one person did it once, four months in, after
two unfalsifiable attempts.

---

### M-14 · MEDIUM · [SUBSTANCE] — No content corpus separates hypothesis from description, so no hunt library in the corpus can be queried by hypothesis or by hunt method

D04: the three hunt methods (Hypothesis-Driven / CTI-Driven / Data-Driven) are defined in the README and
**no TOML field records which one a hunt is** — *"A classificação é prosa de README, não metadado"* — and
the hypothesis is embedded in `description` prose, *"hipóteses legítimas e específicas, mas não
parseáveis"*. D06: *"A hipótese está em `description` … Não há campo de hipótese estruturado, nem de
método de hunt"*. D01: the 140 `rules-threat-hunting/` rules are, correctly read,
*"hipóteses de hunting já formuladas e revisadas por pares"* — with the hypothesis in
`title + description + references`, no plan, no pivot (`fields:` has **zero** uses in `rules/`), and
*"não há campo para plano de investigação, consulta de pivot ou critério de encerramento"*. D05 is the
exception that proves the point: `type: Hunting` is a first-class, schema-enforced content class whose
semantics are precise (no finding, no intermediate findings, no threat objects) — the *class* is typed,
the *hypothesis* is still prose in `description`.

Agents 10, 11 and 12 reach this independently on four different corpora — three author boundaries
crossed — and it is consistent with the sibling detection review's stage-1 row. It is the corpus's
best-corroborated methodology finding after M-01.

The corollary nobody states and the catalog should: because `hunt_method` is unrecorded everywhere,
**the corpus cannot answer "how many of these hunts are hypothesis-driven"** for any of its four hunt
libraries. Any downstream count of hypothesis-driven content in D01/D04/D05/D06 would be fabricated.

---

### M-15 · MEDIUM · [RELIABILITY] — A03's two headline findings carry very different evidence grades, and the report labels them correctly; do not let the weaker one discount the stronger

A03's PEAK verdict rests on line-anchored `[FATO]` quotations plus a fetched primary source, and on
grep-verified absences (ABLE, M-ATH, TaHiTI body text). Its query-defect verdict is explicitly
`[INFERÊNCIA]` over `[FATO]` text — *"feito por leitura estática sem execução contra um SIEM"* — and the
dimension table repeats the distinction per row (`[INFERÊNCIA]` sobre L80-90, etc.). That is correct
practice, and it means the methodology half of A03 is the citable half. The report also volunteers a
finding against its own subject's self-image that no instruction asked for: the `## Authorization Check`
section that `CLAUDE.md` declares mandatory for all skills is present in 3 of 11 skills examined and
**absent from `threat-hunting`, `siem-detection` and `soc-operations`**.

One claim I would soften: A03 reports the mis-definition of PEAK as a **Medium** risk framed as *"Agente
aprende definição errada de PEAK"*. Given that the same report establishes the skill is widely
distributed (419 stars, 6 releases, plugin + marketplace manifests, mechanical Cursor/Codex adapters)
while the detect/respond family has never received field feedback, the propagation surface is larger
than "an agent learns it wrong" conveys. This is a severity calibration note, not an evidence dispute.

---

### M-16 · LOW · [RELIABILITY] — The review mandate mis-attributes the CALDERA third-state finding, and the correct attribution matters because both reports share an author

My mandate states that *"E03's report found a related third state in CALDERA (`skipped_abilities` with
`reason_id`)"*. `grep` places `skipped_abilities` in **E05.md** (CALDERA) and nowhere in E03.md. The
accurate split is: **E03 §10.3 identified the requirement** — a three-state verdict, because
*"Um teste cujo `prereq_command` falhou não é 'detecção falhou'; é 'teste não rodou'"* — and **E05 §8.5c
found it implemented** in CALDERA's `report()`, calling it *"a saída mais subestimada"* and *"o terceiro
estado de veredito … com taxonomia de causa"*, and E05 itself cites E03 §10.3 as the origin of the
requirement. Both are agent 14, so the pair is intra-author and the cross-report citation inside E05 is
a self-reference, not corroboration.

Recorded because an inherited mis-citation propagates: a later phase quoting "E03 found
`skipped_abilities`" would be unable to locate the evidence.

---

### M-17 · LOW · [SUBSTANCE] — A06 is the corpus's only negative experiment on decomposing hunting into other skills, and it fails in precisely the predicted way

A06's subject has **no threat-hunting skill**. `roles/soc-analyst/SKILL.md` declares a Threat Hunting
*engagement type* composed of `detection-engineering → log-analysis → siem-rules`. A06 calls this
*"a decisão arquitetural mais interessante do bundle e também sua maior lacuna de fidelidade"*, and the
specific failure is the right one to record: step 1 of the engagement is
*"Formulate the hunting hypothesis … **Define success criteria before querying a single log**"*, while
`detection-engineering` **has no hypothesis template and does not list hunting among its six triggers**
(the nearest is *"ATT&CK coverage gap analysis"*). So the hypothesis step is assigned to a skill that
neither advertises it nor structures it.

This is the empirical counterpart of A02's P6 trade-off (artifact-precondition descriptions are weak
triggers; pipeline skills *"provavelmente não disparam sozinhas"*) — reached by a different author
(agent 3 vs agent 1) from a different direction, which makes it a real crossing on an
agent-architecture question that bears directly on methodology: **decomposing a hunt into
detection-engineering primitives loses the hypothesis.**

Two things in A06 survive the failure and belong in the catalog: *"Define success criteria before
querying a single log"* — the corpus's only **ex ante** success criterion, which is the seed of a
refutation criterion — and the reuse rule *"Every successful hunt should produce at least one new
detection. Every unsuccessful hunt should document what was searched and why — this prevents duplicate
hunts"*, which is the same doctrine as A03's three-artifact rule, from another author.

---

### M-18 · LOW · [RELIABILITY] — The common brief's incentive structure predictably inflates prose conventions into "architectural patterns", and the methodology sections inherit it

`_researcher-brief.md` §5 declares reusable architectural patterns *"o entregável mais valioso"* and
imposes an eight-part structure (a)–(h) per pattern. Pattern sections are correspondingly the longest
in several reports, and some entries are writing conventions rather than architecture: A01's **P2**
("synthesis-only gate") is one sentence repeated in a template, with A01 conceding *"é honor-system;
sem verificação, um modelo que precise de um fato faltante vai inventá-lo e chamar de síntese"*; A02's
**P5** ("restriction + rationale") is a style rule; A02's **P6** is advice about writing a
`description` field. All three are *good* advice and none is an architecture.

The reports mostly protect themselves — every one of those entries carries an honest (f) trade-off, and
A02's P6 even records its own **negative** lesson (artifact-precondition triggers do not fire). The risk
is at consolidation: a catalog that counts patterns will over-weight A01+A02, which contribute 13
pattern entries from a single author about a project with 396 lines of prose and zero tests.
**Recommended handling:** record each pattern with an enforceability class — *enforced by code* /
*enforceable but unenforced* / *prose convention only* — and note that by that classification, of the
13 A01+A02 patterns, exactly one (P6 in A01: structured metadata + derived artifacts) was ever
mechanized, and its generator is **broken** (`os.path.join(hunts_directory, "/**/", "metadata.yaml")`
→ `/**/metadata.yaml`, verified by A01 in a one-line repro).

---

### M-19 · INFORMATIONAL · [SUBSTANCE] — The research→hypothesis discipline has a second, unconnected instance in the corpus, reached from the opposite direction and with telemetry behind it

A01's most defensible restriction is *"Do NOT determine whether the behavior is suspicious or
anomalous"*, justified in its own text because that *"requires broader environmental context beyond
adversary descriptions or schema inspection"*. It is an abstention argued from ignorance of the
environment.

D05 contains the same boundary argued from knowledge of the environment, in a production detection
corpus, and nobody connected the two. From the `description` of
`aws_bedrock_claude_possible_prompt_injection.yml` (`type: Hunting`):

> *"This is a hunting search rather than an anomaly detection because the base rate of benign matches is
> high; use it to pivot into the surrounding conversation and look for corroborating signals such as the
> phrase appearing mid-conversation rather than in an expected system/few-shot prompt …"*

That is a **base-rate justification for why this content is a hunt and not a detection** — the exact
decision A01 defers for lack of environmental context, made explicitly because the context is known.
D05's author rates it *"o melhor exemplo de qualidade de hipótese no repositório"* and I agree. Taken
together (agents 1 and 12), the corpus supports a sharper rule than either states alone: **the
hunt/detection boundary is a base-rate claim, and whoever cannot estimate the base rate must abstain
rather than guess.**

---

### M-20 · INFORMATIONAL · [SUBSTANCE] — Multiple alternative analytics per hypothesis is a visibility-robustness pattern that only one reference implements, and it is in the frozen half of the corpus

A01's legacy hunts carry **81 analytics across 26 hunts (~3.1 per hunt, up to 8)**, deliberately
covering redundant telemetry for the same behavior — Security 4688 **and** Sysmon 1 — which A01 reads
correctly as recognizing that visibility varies by organization. The 2026 skill layer caps analytics at
5 but has no notion of *redundant* coverage, and no other reference in the corpus produces more than one
analytic per hypothesis.

This is the one methodology property that directly mitigates the gap problem in M-09: if a hypothesis is
expressed over two independent telemetry surfaces, "no visibility" on one does not make the hypothesis
untestable. It exists only in content frozen in 2020, on five Windows event providers, for a technique
set at ATT&CK v10.

---

## 4. Consolidated lifecycle model, with per-stage evidence

**Build rule:** *implements* = the stage happens, and the report cites the file or mechanism where it
happens. *documents* = the stage is prescribed, with no mechanism. *forbids* = the reference explicitly
prohibits the stage. I derived the stage list from what the corpus actually separates, not from PEAK,
TaHiTI or A01's three stages — then mapped those onto it.

| # | Stage | Implements (with mechanism) | Documents only | Forbids | Nobody does |
|---|---|---|---|---|---|
| **0** | **Trigger / hypothesis sourcing** | A03 (table of 5 sources ranked by Yield × Effort); A04 (`CTI / KEV / red-team / coverage gap / noticed pattern`, with priority order *CTI relevance now > ATT&CK coverage gap > asset criticality*, repeated in two files) | A05, A06, D08 (hunt-record tables) | — | Nobody records which trigger produced a given hunt (M-14) |
| **1** | **Research — system internals** | **A01/A02 only** (`system-internals-research-guide.md`, 6 sections, ≤5 queries, cross-read ban); legacy proof in `190810-RemoteWMIExecution` | A01's 13 Windows library docs (atemporal, still useful) | — | Nothing non-Windows: `library/{azure,linux,macOS}/intro.md` are 7-byte stubs |
| **2** | **Research — adversary tradecraft** | **A01/A02 only** (`adversary-tradecraft-research-guide.md`, *"effects, not signatures"*, tool-naming discouraged) | A05 §§1,3–5 (high-quality tradecraft prose) | — | Reconvergence: nothing forces the two halves to meet at an observable (M-06) |
| **3** | **Hypothesis formulation** | A01/A02 (4-field template, sentence form, ATT&CK optional); A04 (ABLE + one testable sentence + contrasting bad example); A03 (Specific / Testable / Bounded + bad/good pair); A05 (8-field template) | A06 (assigned, never specified); D08 (hunt-record tables, zero hunts) | — | A refutation criterion, in any methodology reference (M-02) |
| **4** | **Hypothesis selection / cardinality** | A01/A02 (*"Select one … Do NOT select multiple"*); A04 (prioritized persistent backlog prescribed) | A04's `hypothesis-library.md` (10 hypotheses, 4 environments, 8/10 ATT&CK IDs accurate) | — | Any backlog that is actually persisted and updated |
| **5** | **Telemetry availability & retention check** | **A04 only**, and it is a *gate*: *"A hunt that dies on 'we don't log that' should die in Prepare"* — but lives only in `references/peak-framework.md` | A01/A02 (Gaps vs Assumptions over a schema **catalog**, explicitly not a flow/retention claim) | — | Verification against a real environment, anywhere |
| **6** | **Data-source / schema grounding** | A01/A02 (`search_tables` semantic discovery; anti-shortcut rule; 6-block analytic with Schema Grounding); A06's `log-analysis` (the corpus's only log-source → ATT&CK Data Source ID mapping: DS0028/0029/0009/0022/0024/0025/0015/0011); D05 (319 data sources with `fields:`, CIM/OCSF mappings, `data_source:` required and validated) | A03 (sources named per hunt, no availability step); D01 (`logsource` chooses a telemetry *class*) | — | Anything portable: A01's stages 3–4 are inoperative without Microsoft Sentinel |
| **7** | **Host population / scope** | **C06 only, as a safety control** (`velo_preview_hunt_scope`, `max_hunt_clients`, `exceeds_max_clients`); C05 selectors (`include_labels` / `os_filter`, `paused: True` default) | A04 (ABLE `Location`) | **A01** (*"Do NOT define … environment scope"*) | Any artifact that records the denominator (M-11) |
| **8** | **Time window** | B05 (declared lookback **with rationale**, 2/4 hunts); D04 (96.5% of hunts) | A03 (*"Bounded"* as a hypothesis criterion; *"short window"*, *"outside business hours"* in prose) | **A01/A02** (banned at hypothesis time, never reclaimed) | Temporal predicates in A01's 81 analytics — joins carry none |
| **9** | **Analytic construction** | A01 legacy (81 analytics, 13 hunts with `INNER JOIN`, up to 4); D04 (246 queries, ES\|QL-dominant, frequency/rarity gated); D06 (1,245 queries); D05 (2,186 detections, 228 `type: Hunting`); A06 (~6 parameterized-by-`let` KQL) | A05 (~32 static queries), A03 (3 examples, 2 defective) | **A01/A02 skills** (*"Do NOT write executable queries"*, SQL marked *"not executable"*) | A query derived from the hypothesis rather than written beside it |
| **10** | **Execution against telemetry** | **Nothing in the methodology corpus.** Transport exists: C05/C06 (Velociraptor hunts, `create_hunt` / `start_hunt_with_approval`), C01/C02 (Sentinel, Falcon). Scheduled execution exists: D05 (CI replay into a container, 95.4% asserted). B02/B03 execute a *pipeline*, over one alert file and a 50-line JSONL corpus respectively — no SIEM, EDR or query language in either tree | C05's 8 workflow prompts — *"o único lugar do projeto onde há metodologia"* | **A01/A02** (*"MUST NOT execute queries or validate results"*) | Any binding between a hypothesis artifact and an execution mechanism |
| **10b** | **Run-level control flow and phase validity** | **B03** — 11 phases, explicit `ALLOWED_TRANSITIONS`, `validate_transition()` raising, 4 invariants, 19 tests, *"Anything not listed here is a bug, not a feature."*; deterministic policy routing computed **before** the LLM; star topology, `MAX_SUPERVISOR_TURNS = 12`. **B02** — 4 nodes, 1 conditional edge, deterministic router, a confidence-triggered re-run loop capped at 4 passes | — | — | The corpus's best-engineered state machine governs *alert triage*; nothing comparable governs a hunt (M-01) |
| **11** | **Baselining before calling anomaly** | **A04 only** (Execute checkbox 1) | A03 Pattern C (*"Establish a baseline"*, no method) | — | B01 shows the anti-pattern in code: baseline derived from the population under test |
| **12** | **Pivoting with recorded motive** | B05/D07 (HUNT-0007's five-step chain, 3 steps scripted); D05 (`drilldown_searches`, 86.4%) | A04 (*"registrando cada pivot com o que o motivou"* — the right requirement, no mechanism); A03, A06 (pivot axes) | — | D01: pivot is **not expressable** — `fields:` has zero uses in `rules/` |
| **13** | **Verdict per hypothesis** | **A04** (confirmed / refuted / inconclusive, mandatory, with evidence); **A05** (POSITIVE / NEGATIVE / INCONCLUSIVE + disposition) | A03 (three artifact types, but verdict is per *hit*); A06 (*"whether positive or negative"*, no enum); B03 (`BENIGN_OR_FALSE_POSITIVE` as a verdict category, over an alert not a hypothesis) | — | **A01/A02: no verdict step exists** |
| **14** | **Negative-result semantics** | A04 (`refuted` → *coverage statement*; `inconclusive` → *coverage gap*; `no results` ≠ `no visibility`); A03 (documented dead-end as a required artifact); **B03, in code** (`UNKNOWN, not benign`; non-matches discarded, *"padding the results with noise actively misleads the hunter agent"*; `used_llm=False` + capped confidence; ATT&CK mapping skipped for a benign verdict) | A06 (*"document what was searched and why — this prevents duplicate hunts"*) | — | **B05: positive-only vocabulary, 4/4 `"Positive."`, `status: closed` ×4** — the only hunt log in the corpus cannot express a negative. **B02: cannot express a failed run at all** |
| **15** | **Visibility gap as deliverable** | A04 (abort-in-Prepare + blind-spot hunt cadence + ATT&CK feedback with date and verdict); A03 (gap + ingestion backlog) | A01 skills (Gaps vs Assumptions, catalog-level); A06 (ADS Blind Spots); A01 README (*"visibility gaps"* in Report); B03 (mandatory caveats section, code-injected; *"o reporter não pode buscar o que faltou; ele reporta a lacuna"*) | — | Validation of any gap claim; B05 documents **no** coverage or gap statement at all; B02 renders a gap as the string `"No external intel gathered"`, which conflates *failed* with *not configured* |
| **16** | **Hunt → detection handoff** | **D07 only**, at query-text level (constraint demotion, constraint inversion, verbatim promotion); A01 legacy (`## Hunt Output` → ~40 SigmaHQ links in 21/26 hunts, one-directional and rotting) | A03 (named handoff to `siem-detection`); A04 (*"a distinct deliverable from the IR handoff, not implied by it"*); A06 (*"Every successful hunt should produce at least one new detection"*) | **A01/A02 skills** (*"MUST NOT generate new analytics, detections, thresholds, or validation logic"*) | The **don't-promote** decision and its rationale (sibling review's finding; D07: 5 of 7 queries dropped, no record) |
| **17** | **Hunt documentation / persistence** | **B05 only** (14-key uniform frontmatter ×4, per-type schemas, generated Navigator layer re-derived and confirmed current); A01 legacy (`metadata.yaml` + `notebook.md` ×26) | A03 (report template, no store); A04 (output = one prose sentence); D08 (hunt-record tables, zero hunts) | — | A01/A02's blueprint has **no destination directory** and never produces the project's own canonical format |
| **18** | **Reuse / coverage accounting over time** | A01 legacy (ATT&CK Navigator layer, 13 techniques, v10, generator broken); B05 (generated layer, 32 techniques, current) | A04 (*"update the entry with outcome + date"* — the best idea, file is static); A06 (5-level coverage ladder, never measured); A03 (delegated to `siem-detection`) | — | Any mechanism that prevents re-running a hunt, or knows one was run |

**Mapping onto the three named frameworks.** A01's *Plan* = stages 0–9 (five independent encodings).
A01's *Execute* = stages 10–12 (nothing in the methodology corpus; transport only). A01's *Report* =
stages 13–18 (A04 and A05 for verdict semantics; B05 for persistence; D07 for handoff; nothing for
reuse). PEAK's *Prepare* ≈ 0–8, *Execute* ≈ 9–12, *Act with Knowledge* ≈ 13–18; A04 is the only
reference that touches all three, and it touches 10–12 with zero queries. TaHiTI's
intelligence-to-hypothesis handoff (stages 0–3) is described substantively in exactly one file in the
corpus (A04's `peak-framework.md`) and name-dropped in another (A03).

**The three stages where the corpus is strongest:** 13–15 (verdict semantics and gap-as-output, A04).
**The three where it is empty:** 7 (host population), 10 (execution bound to a hypothesis), 18 (reuse).

---

## 5. Hypothesis contract I would defend

Derived from what the corpus demonstrates works, not from any single reference. Each clause names its
evidence and, per M-10, **a check that could fail** — because a contract with no validator is a wish.

| # | Clause | Evidence it comes from | Failing check |
|---|---|---|---|
| **1** | **One sentence, one behavior, one outcome.** Keep A01's form *"A threat actor might use [behavior] for [outcome]"*; keep cardinality 1. | A01/A02 (*"Do NOT select multiple patterns"*), A04 (*"one testable sentence"*, with the contrasting bad example *"Check for weird cloud activity"*) | Exactly one hypothesis record per hunt; sentence parses to a (behavior, outcome) pair |
| **2** | **Anchored in something real.** The trigger is named and typed: CTI / KEV / red-team finding / ATT&CK coverage gap / observed pattern. | A04 (*"not a vague 'let's see if anything's weird'"*), A03 (5 ranked sources) | `trigger` ∈ enum, non-null; M-14 shows nobody records it today |
| **3** | **Expected observable, stated before querying.** What would be seen *if the activity occurred*, as an effect, not a signature or a tool name. | A01 (`hypothesis-template.md`), A01's tradecraft guide (*"Focus on effects, not signatures"*), A04 (ABLE `Evidence`) | Non-empty; contains no tool name unless it marks a distinct execution path |
| **4** | **Refutation criterion.** What state of the world would make this false, written as a predicate. B05's `HUNT-0008` form: name the invariants that must survive, and name the failure mode of the hunt itself. | B05 §6.2 (the corpus's only instance, with its own violation caught 3 days later, D07 §10.3); A06 (*"Define success criteria before querying a single log"*) | Non-empty, and distinguishable from clause 3 — *what I expect to see* is not *what would refute me* |
| **5** | **Time window, with rationale.** Declared at assignment time at the latest, never omitted; the rationale states why that window and not another. | B05 (*"90-day lookback. ClickFix campaigns typically operate for weeks-to-months before rotating"*), D04 (96.5%) | `window` non-null at execution; `window_rationale` non-null. A01's deferral is permitted; its non-reclamation is not |
| **6** | **Host population, as a denominator.** The asset population queried, counted, at assignment time. | C06 (`velo_preview_hunt_scope`, `exceeds_max_clients`) — the corpus's only mechanism; A04 (ABLE `Location`) | `population_count` > 0 recorded before verdict; a verdict with a null denominator is rejected (M-11) |
| **7** | **Telemetry availability *and retention* checked before analytic work, with authority to abort.** A gap found here is a *deliverable*, not a failure. | A04 (*"A hunt that dies on 'we don't log that' should die in Prepare"*; blind-spot hunt cadence) | Each named source carries `available` ∈ {verified, assumed, absent} and `retention_days`; `assumed` is legal and must be labelled (A01's Gaps-vs-Assumptions) |
| **8** | **ATT&CK mapping optional, and never forced.** | A01 (*"Do not force a mapping if uncertain"*) — rare and correct; A04 (8/10 accurate, 2 imprecise, which is what forcing produces); D08 (8 rules with no technique tag, ~23 invalid tactic tags) | If present, the ID must exist in a pinned ATT&CK snapshot; absence is never an error |
| **9** | **Verdict is three-valued and mandatory:** `refuted` / `confirmed` / `inconclusive`, where `inconclusive` means *the telemetry cannot answer this* and is legitimate. `refuted` → coverage statement. `inconclusive` → coverage gap. | A04 (*"'Inconclusive' is a valid outcome if the telemetry genuinely can't answer it"*), A05 (trinary + disposition), A03 (three terminal artifacts) | A04's own proposed constraint, which I adopt verbatim: `CHECK (verdict <> 'inconclusive' OR missing_source IS NOT NULL)` |
| **10** | **A fourth state exists and must not be folded into the third: `not_tested`, with a typed cause.** Hypothesis not refuted ≠ hypothesis not tested ≠ telemetry absent ≠ run degraded. | E05 (CALDERA `skipped_abilities` + `reason_id`, with precedence), E03 §10.3 (*"'teste não rodou'"*), B01 P4(f) (typed `provenance` / `degraded`, never a log line) and **B03 as its implementation** (`used_llm=False` propagated + report caveat + confidence capped at 0.6; `UNKNOWN, not benign`), baseline invariant *"Zero resultados ≠ sucesso"* | `outcome` ∈ {refuted, confirmed, inconclusive, not_tested}; `not_tested` requires `reason` ∈ enum; every result carries `provenance` and `degraded`; a `COMPLETE` status may never overwrite a `FAILED` one (B02's defect) |
| **11** | **No result is valid without stating what was searched and where.** A negative hunt's artifact is the query, the scope, the window and the conclusion. | A03 (artifact 2 of 3: *"query, escopo, janela, conclusão"*), A06 (*"document what was searched and why — this prevents duplicate hunts"*), B05's inverse (4/4 `"Positive."`, so the log *"cannot answer 'what did we look for and not find'"*) | A `refuted` or `inconclusive` verdict with an empty searched-scope record is rejected |
| **12** | **One artifact out, always; three legal kinds.** Rule, documented dead-end, or coverage improvement. | A03 (*"turn every hunt into either a rule, a documented dead-end, or a coverage improvement"* — PEAK's actual thesis), A04 (detection task is *"a distinct deliverable from the IR handoff, not implied by it"*) | Every closed hunt links ≥1 artifact of a declared kind; D07 shows the gap: the **don't-promote** decision is recorded nowhere |
| **13** | **Hypothesis stays separate from description, and from the query.** | D04/D06/D01 (fused in `description` → not queryable, M-14); A01's P4 (behavioral model → schema grounding → query, as three separate blocks) | `hypothesis`, `description` and `query` are distinct fields; `hunt_method` ∈ {hypothesis, cti, data} is recorded, not README prose |

**Two clauses I deliberately do not include.** (a) *A mandatory anomaly/suspicion judgment at plan
time* — A01's abstention is right and well-argued (*"requires broader environmental context beyond
adversary descriptions or schema inspection"*), and D05 shows the complementary rule: whoever **can**
estimate the base rate should state it and thereby decide hunt-vs-detection (M-19). (b) *A mandatory
ATT&CK technique* — the corpus's forced mappings are its inaccurate ones.

**What this contract costs.** Clauses 5–7 and 9–11 are environment-bound, so a hypothesis that satisfies
the full contract is no longer portable across environments — which is exactly what A01's ban was
protecting. The resolution is a two-phase record, not a single artifact: clauses 1–4, 8 and 13 are
written once and are portable (A01's design, kept); clauses 5–7 and 9–12 are bound at assignment and
belong to *that* execution of *that* hypothesis in *that* environment. A01 invented the first half and
never built the second; A04 prescribes most of the second half and has no mechanism for either.

---

## 6. Conflicts adjudicated

### 6.1 Is PEAK encoded or name-dropped? — **not a conflict; a four-point gradient, with the canonical definition corroborated across three authors**

A03 and A04 reach opposite verdicts about PEAK fidelity and are **the same author**, which would
normally leave the dispute open. It does not here, because the disagreement is about two different
subjects, and each verdict is independently anchored: A03 quotes its subject's four-phase
mis-definition verbatim and grep-verifies the absence of ABLE and M-ATH; A04 quotes its subject's
three-phase correct naming and verifies all four canonical elements. Both can be true and both are.

On the canonical definition itself — the premise both verdicts depend on — three authors agree: agent 2
(fetched splunk.com), agent 3 (A05: PEAK and ABLE *"citados corretamente"*), agent 12 (D08: the
decomposition and the three hunt types *"são fiéis"*, attributed to SURGe and Bianco). I did not
re-fetch the Splunk page; with no inter-author disagreement there was nothing to adjudicate, and the
non-fetch is recorded in §7.

**Recorded verdict:** PEAK is *structurally load-bearing* in two references and *faithful* in one of
them (M-07 table). TaHiTI is substantive in one file (A04) and a pure name-drop in another (A03) — and
A03's own report says so, which is a mark in its favour.

### 6.2 Are A01's legacy hypotheses falsifiable? — **both readings recorded; it is definitional, and §5 clause 4 is the resolution**

A01 says they are falsifiable and, in the same paragraph, that none declares a refutation criterion, a
window, a population or what negative evidence would be. Under *falsifiable in principle* the first
claim holds; under *falsifiable in practice* it does not. No additional evidence would settle it. I
adopt the operational definition and state it as a contract clause rather than resolving it by
authority. Downstream must cite the tension, not a side (M-04).

### 6.3 Which reference has the best hypothesis practice — A04 or B05? — **different objects; record both, double-count neither**

A04 has the best **contract** (ABLE, a testable-sentence rule with a contrasting bad example, a
three-value verdict, no-results≠no-visibility, availability-and-retention gate, prioritized backlog) and
**zero instances**: 3 commits, no hunt ever recorded, no query anywhere in the skill, and the
hypothesis-library file that is supposed to accumulate outcomes has no outcome field. B05 has the only
good **instance** (`HUNT-0008`) and a **bad contract**: positive-only outcome vocabulary, `status:
closed` ×4, no coverage or gap documentation anywhere, hypothesis documented twice with no schema for
either, and body-template drift such that *"a tool cannot assume the body shape; only the frontmatter is
machine-safe"*. Neither validates anything. The catalog should record them as a **prescription** and an
**existence proof**, and note that no reference in the corpus is both.

### 6.4 Does A06's hunting-by-composition work? — **the report hedges; the evidence resolves it to "no"**

A06 calls it simultaneously *"a decisão arquitetural mais interessante do bundle"* and *"sua maior
lacuna de fidelidade"*. The evidence it supplies settles it: the composed `detection-engineering` skill
has no hypothesis template and does not list hunting among its triggers, and A06's own §6 conclusion
scores the bundle **weaker than A05** precisely on *"formulação e encerramento de hipótese"*. Resolved
as a negative result — and a valuable one (M-17), because it is the corpus's only experiment on the
question.

### 6.5 A01's doctrine versus A01's implementation on gap reporting — **doctrine documented, implementation absent; both must be recorded under the same reference**

The corpus's best statement of what a hunt must emit (*"Capture outcomes regardless of results,
including findings, false positives, visibility gaps, and follow-on actions"*) and one of its clearest
demonstrations of non-implementation (`## False Positives` filled in **1 of 26** hunts; all five Report
sub-stages scored absent in A02) are the same repository. Not a conflict between reports — a conflict
inside the subject, correctly surfaced by agent 1 in both of its reports. Record as a single row with
both columns filled, never as "A01 covers Report".

### 6.6 Non-conflicts I checked and found consistent

- **E01 × A01 on validation semantics.** A01: the datasets prove an analytic is *true-positive-capable*
  and nothing more. E01 (different author): no per-event label, no benign corpus, so only
  *"detection fired / did not fire"* per declared technique is measurable. Consistent, and this is one
  of the few genuine cross-author crossings in the corpus. Record as corroborated.
- **A02 × A06 on skill-decomposition trigger failure.** A02's P6 negative lesson and A06's composition
  failure are the same mechanism found by two authors. Consistent.
- **B01 × B02 on manufactured evidence.** B01's subject falls back to hardcoded network flows while the
  UI reports success; B02's subject instructs the model to *synthesise* absent log lines with no
  synthetic marker. Two authors (4, 5), two projects, the same failure class: fabricated evidence
  presented as collected. Consistent, and a genuine crossing.
- **Sibling detection review × this review.** No contradiction found. Two cross-references: its stage-1
  row ("nobody separates hypothesis from description, or records a falsification criterion") is my M-14
  and M-02 reached from the content side; its invariant 1 is my M-10 reached from the schema side. Its
  allocation of hypothesis formulation to *"genuinely a model's job"* is one I accept with the
  constraint in M-08 attached.

---

## 7. Claims I could not verify

1. **Whether any honor-system methodology rule is actually obeyed by any model.** The entire
   Plan-stage encoding in A01/A02, A03, A04, A05 and A06 is imperative prose with no instrumentation.
   A02 states the gap precisely: there is no way to know *"se a ordem dos passos é respeitada; se o
   orçamento de 5 queries é obedecido; se o agente lê referências fora do passo autorizado; se
   'synthesis only' é cumprido; nem se o output é estável entre modelos"*. The two divergent
   `examples/` are evidence it is **not** stable. *What would settle it:* an eval with a declared input,
   a rubric and a pass criterion — which exists nowhere in the corpus.
2. **Whether A04's three-value verdict and its `no results ≠ no visibility` rule have ever been
   exercised.** The subject is 3 commits in 21 minutes with no hunt record, no license, 2 stars. The
   contract is the best in the corpus and is entirely unexercised. *What would settle it:* one recorded
   hunt using it.
3. **Whether B05's `HUNT-0008` hypothesis form is reproducible or personal.** n=1, by one author, after
   two unfalsifiable attempts, in a 23-commit repository. *What would settle it:* a second author
   producing the same form, or the same author producing it again under a declared template.
4. **The current canonical PEAK definition, by my own fetch.** Three authors agree on three phases with
   Knowledge transversal and on ABLE / M-ATH; I accepted that rather than re-fetch, because the mandate
   permits WebFetch only to adjudicate a conflict and there was none. If a later phase intends to
   publish a PEAK definition, it should fetch the primary source itself.
5. **Whether E01's no-per-event-label finding generalizes to all 113 datasets.** E01 declares its own
   basis: exhaustive analysis of **one** Windows file (2,067 records, 162 keys) plus absence checks, and
   says so. The corroborating signals (issue #67 open 17 months with 0 comments; the README's own
   contradictory *"labeled and unlabeled data"* claim) are strong but indirect.
6. **Whether A01's 81 analytics still execute.** A01 marks this as a risk, not a fact —
   `from pandas.io import json` against a pinned `pandas==2.3.3` — and explicitly did not run them.
   Also unverified: how many of the ~40 SigmaHQ provenance links still resolve.
7. **Whether the second-wave reports (A06, E01 among them) lost specific evidence.** Both are
   load-bearing here. `07-research-coverage.md` records reduced second-pass verification for reports
   written after the session-limit incident; the Evidence Reviewer is tasked with sampling them.
8. **B01's subject's behaviour.** Nothing was executed; B01's SVM training data, test-suite outcome and
   RAG efficacy are enumerated as UNVERIFIED with what-would-verify clauses, which is the right
   handling and leaves them unverified.
9. **B02's and B03's subjects' runtime behaviour**, inherited rather than resolved. B02 declares it
   never confirmed that its subject's 111 tests pass or that the pipeline completes end to end with
   valid keys; B03 declares five open items including resume-after-real-process-restart (its tests use
   `MemorySaver`, not `SqliteSaver`), all LLM-path behaviour, and the real false-positive/false-negative
   rate of its subject's nine injection heuristics. **B02's code provenance is unresolved by its own
   statement** — 23 of 30 recent commits are by a different author than the repository owner.
10. **Whether the corpus's silence on falsifiability is subject-level or instrument-level, per
    reference.** M-10b establishes that the rubric never asked. For the 15 or so reports that use the
    rubric and say nothing, I cannot distinguish "the subject has no refutation criterion" from "the
    researcher was not asked to look". *What would settle it:* one targeted re-read per reference for
    that single question — cheap, and the only way to turn M-02 from "n=1 found" into "n=1 exists".

---

## 8. What the consolidated catalog should record

**Per reference, four fields that this corpus makes separable and that a single "hunting capability"
flag would destroy:**

| Field | Values | Why |
|---|---|---|
| `lifecycle_stages` | the stage numbers from §4 | "Supports threat hunting" is false for every reference; "implements stages 0–9" is true for A01 |
| `stage_mode` | `implements` / `documents` / `forbids` | A01/A02 *forbid* stages 9–10; that is design, not absence, and must not be scored as a gap |
| `outcome_states` | `1` / `2` / `3` / `4` | A04 = 3, A05 = 3, A03 = 3 (per artifact, not per hypothesis), A01/A02 = 0, B05 = 1 (positive only), B01 = corrupted |
| `enforcement` | `enforced_by_code` / `enforceable_unenforced` / `prose_only` | Per M-10 and M-18. Almost everything methodological in this corpus is `prose_only` |

**The hypothesis contract (§5) as 13 rows**, each with its evidence reference, its failing check, and a
phase marker (`portable` for clauses 1–4, 8, 13; `environment_bound` for 5–7, 9–12). Clause 4
(refutation criterion) must be recorded as **satisfied by exactly one artifact in the corpus**,
`B05 HUNT-0008`.

**Four single-source findings, flagged as such, with no corroboration available even in principle:**
the internals × tradecraft bifurcation (A01+A02, agent 1 — nothing else in the corpus mentions it);
`velo_preview_hunt_scope` as the only host-population mechanism (C06, agent 9); CALDERA's
`skipped_abilities` + `reason_id` (E05, agent 14, with E03's requirement from the same author);
`HUNT-0008`'s falsifiable form (B05, agent 7).

**Six cross-author crossings, which are the corpus's real corroboration and should be marked as
worth more:** A01 × E01 on what pre-recorded datasets can prove (agents 1, 13); A04/A05 × E03/E05 on
the three-state verdict, reached from the hunter and the attacker side (agents 2, 3, 14);
**B01 × B03 on degradation provenance** — B01 prescribes a typed `provenance`/`degraded` field from a
failure, B03 finds it implemented (`used_llm=False` + caveat + confidence cap) in a different project
(agents 4, 5); A02 × A06 on skill-decomposition trigger failure (agents 1, 3);
D01 × D04 × D06 × D05 on hypothesis-fused-into-description (agents 10, 11, 12); C01 × C02 × C05 on the
executable layer delegating hypothesis formulation to an unevaluated model (agents 8, 9).

**One instrument-level caveat that qualifies every row of the catalog** (M-10b): the Phase-2 rubric
measured 20 properties and never asked about a refutation criterion, null-result semantics, or
gap-as-deliverable. Catalog rows for those three properties must carry `not_asked` as a distinct value
from `absent`, and the "reavaliação de hipóteses" row must not be aggregated — four references score
it for four different properties.

**Three things that must never be recorded as present:**
a falsification criterion in any methodology reference (M-02); a verdict step in A01/A02 (M-03); a
count of "hypothesis-driven hunts" in D01/D04/D05/D06 — `hunt_method` is unrecorded in all four, so any
such count would be fabricated (M-14).

**Two inherited citation corrections:** the CALDERA third state is in **E05 §8.5c**, not E03 (E03 §10.3
states the requirement) — M-16; and A01 claims the internals × tradecraft split is the most original
contribution **of its project**, not of the corpus — M-05.

**The corpus's single best-evidenced methodology result**, to be recorded as the headline: a hypothesis
specific enough to be violated (`HUNT-0008`'s *"never pin a value you have seen once"*), violated by two
rules in its own shipping commit, invalidated three days later by a real operator rotation, and
corrected on 2026-09-02 with the lesson logged against the hypothesis that predicted it. One author,
one repository, one star, n=1 — and the only place in thirty references where hypothesis-driven hunting
visibly closed its loop.

---

## 9. Appendix — B02 and B03 (agentic SOC/hunting harnesses)

*B02 and B03 share an author (agent 5). Their agreement is one reading expressed twice and is not
counted as corroboration anywhere above. Quotes below are verbatim from the reports, with the line
numbers their reader returned.*

### 9.1 B02 — `joanne-j-m/SentinelOps`

**Reality.** Exists; static inspection only; 114 KB / 36 files; **0 releases, 0 CI, no license**,
1 star, dormant since 2026-05-24 [B02 L61-78]. Provenance unresolved and declared so: 23 of the 30
most recent commits are by a different person, and B02 infers *"uma **cópia/re-upload do trabalho de
outro autor**"* [L82-92], closing with *"A procedência do código não pôde ser resolvida."* [L1842-1844].
Verdict **EXPERIMENTAL / PROTOTYPE**.

**Lifecycle.** *"[FATO] **Não existe workflow de threat hunting neste projeto.**"* [L494]. What exists
is a four-node linear triage chain `supervisor → scout → analyst → reporter` with **one** conditional
edge, routed by a deterministic Python function, *"não é o LLM que roteia"* [L146-150]. The Plan step
exists as a field and is discarded: `investigation_plan` is *"uma frase de 1-2 sentenças em texto
livre … Nunca é estruturado, nunca é testado, nunca é reavaliado"* [L499]. The iteration loop is real
(`confidence < 0.6 AND loop_count < 3`, max 4 passes) and is **not** hypothesis re-evaluation —
*"apenas reexecuta o Scout com a instrução genérica 'Look deeper for additional evidence patterns'"*
[L511] — and it inflates severity by construction: `+0.10 * loop_count` on `anomaly_score`, so
*"o simples ato de investigar de novo aumenta a severidade, sem qualquer nova evidência"* [L332-336].
B02 lists *"Autonomous threat hunting"* among 11 README claims it finds unsupported by the code
[L1769-1771].

**Hypothesis.** Absent as an object — *"Não há objeto 'hipótese' no schema"* [L499-500]. No refutation
criterion, no time axis at all (*"Não há eixo de tempo nos dados"* [L509]), no data-source concept
(*"A única entrada é o texto do alerta"* [L502]), no definition of negative evidence.

**Outcome with nothing found.** The distinction is never posed. The system is structurally unable to
report a null or failed run: `set_status(COMPLETE)` fires whenever `invoke()` returns without raising,
*"**sobrescrevendo** qualquer `JobStatus.FAILED`"*, so *"**O sistema é estruturalmente predisposto a
reportar sucesso**"* [L570-577]. The only zero-result handler is the string
`"No external intel gathered"`, and B02 correctly notes it conflates *failed* with *not configured*
[L1118-1124]. Worse, missing evidence is **manufactured**: the Scout prompt instructs
*"If no log lines are present in the input, synthesise what the logs would look like"*, with
*"sem nenhum marcador de que são sintéticas"* [L268-285]. This is B01's degradation pathology again, in
a different project, found by a different author — a genuine crossing (agents 4 and 5) on the one
question that matters most for null results.

**Visibility gap.** Not a deliverable; documented as silent failure. One real telemetry source, L7 HTTP
[L719]; the `fields` dict where Falco puts the useful metadata is *"declarado e nunca lido"* [L759-763];
and the UI asserts delivery that cannot have occurred [L1170-1176].

**Reliability.** Strong, with a dedicated *"Alegações encontradas como NÃO SUSTENTADAS pelo código"*
section — 11 numbered items, each with `file:line` — so README credulity is not a risk here; the inverse
is. Six declared limitations, and the Omium call-out is a model of calibration:
*"Classifiquei como **UNVERIFIED** em vez de afirmar que está quebrado."* Two tagging defects worth
recording: absence judgments are tagged `[FATO]` on grep evidence when the claim is conceptual
(*"não há threat hunting"* depends on an operationalization the report never justifies — see §9.3), and
one runtime mechanism (`set_status` overwriting `FAILED`) is tagged `[FATO]` although nothing was
executed, against the report's own stated rule.

### 9.2 B03 — `bbrookhart/secure-agentic-soc`

**Reality.** Exists; **one commit** (2026-08-14), 0 releases, 0 issues, 0 stars, 615 KB; MIT asserted in
`pyproject.toml` and README badge with **no `LICENSE` file** and `license = None` from the API
[L76-106]. *"artefato de portfólio/demonstração publicado de uma só vez … nenhuma das propriedades de
segurança foi validada por qualquer parte além do autor"* [L110-116].

**Category, stated before grading** [L344-349]: *"este projeto é um **harness de triagem de alertas**,
não uma plataforma de threat hunting. Ele usa o vocabulário de hunting (o agente … se chama 'Enrichment
/ Threat Hunter', produz `hunt_summary` e `pivot_suggestions`), mas o fluxo é **alert-driven e
reativo**, não hipótese-driven."* That is the correct call and it is the right place to make it.

**Lifecycle — the strongest *encoding* in the corpus, for the wrong lifecycle.** 11 phases, an explicit
`ALLOWED_TRANSITIONS` matrix, `validate_transition()` raising `InvalidStateTransition`, 4 model
invariants, 19 tests, with the docstring *"Anything not listed here is a bug, not a feature."*
[L319, L1230-1234]. Plan/Execute/Report map cleanly onto deterministic routing → triage+enrichment →
reporter, all implemented. Hypothesis re-evaluation, however, is **a prompt string, not control flow**:
the enrichment prompt demands *"Note any contradiction between triage's hypothesis and the evidence"*
and *"Explicitly state where evidence is MISSING"*, but *"o sistema **não reabre a triagem** … não há
loop de reavaliação estrutural"* [L394]. The graph is a star with no agent→agent edges and a
`MAX_SUPERVISOR_TURNS = 12` ceiling.

**Hypothesis.** Not first-class; the "hypothesis" is the triage verdict, structured as a frozen
`TriageResult` (severity + category + confidence + rationale + `suggested_techniques`). One field is
genuinely notable and is the corpus's only *verification-obligation* semantics:
`suggested_techniques` is documented as *"Candidate ATT&CK technique IDs for the hunter to verify"*
[L383]. It obliges verification; it defines no falsification. No time window (*"a correlação é por
relevância lexical, não por proximidade no tempo"* [L392]), one data source (a 50-line JSONL corpus),
no entity graph.

**Outcome with nothing found — three artifacts that matter, none connected to hypotheses.**

1. **A coded insufficient-data state:** *"**indicador desconhecido é reportado como UNKNOWN, não como
   benigno**"* [`src/tools/ioc.py:100-118`; L395, L1352-1353]. This is the only place in the corpus
   where *"absence of information ≠ negative result"* is enforced **in code** rather than prescribed in
   prose. B03 records it under "false positives" and never connects it to hunt outcomes.
2. **Principled zero-result handling:** non-matches discarded at `relevance > 0.0` because
   *"padding the results with noise actively misleads the hunter agent"*, plus an absolute consumer-side
   floor `MIN_LOG_RELEVANCE = 0.12` justified by *"an analyst reading a ransom-note log line under an
   impossible-travel alert will draw the wrong conclusion"* [L528, L536-539]. B03's own words in pattern
   P12 are the only statement in either report that a null result is a *valid* answer:
   *"'nenhum resultado' torna-se uma resposta válida e informativa"* [L2024-2026]. Related and correct:
   ATT&CK mapping is **skipped** for a benign verdict, because *"mapear um falso positivo de VPN
   corporativa a uma técnica de adversário é pior que não mapear"* [L384].
3. **Degraded-run provenance, implemented:** `used_llm=False` is propagated into the state, the report
   adds a caveat, and triage confidence is **capped at 0.6**, so *"a degradação enviesa o run em direção
   à revisão humana em vez de produzir um veredito autônomo de aparência confiante"* [L1844-1858].
   **This is exactly B01's prescription (typed `provenance` / `degraded`, never a log line) found
   implemented in another project by another author** — agents 4 and 5, a real crossing, and the
   strongest support in the corpus for §5 clause 10.

What B03 does **not** have: any representation of "insufficient telemetry" as a *hunt* outcome. Its
third states (`HALTED`, `REJECTED`, turn-limit) are failure states, not analytic ones, and the report
does not note the absence.

**Visibility gap.** Not a first-class deliverable, but two partial surrogates: a **mandatory caveats
section** in `IncidentReport`, with caveats and key findings *injected by code* when the model omits
them [L399, L1978-1980]; and the role separation that forces the reporter to report a gap rather than
close it — *"o reporter não pode buscar o que faltou; ele reporta a lacuna"* [L1630-1632]. No structured
gap object, no taxonomy, no owner routing.

**Reliability.** The best tagging discipline of the two: explicit legend, per-sentence tags, and a
22-row table testing documentation claims against code with verdicts including four **UNSUPPORTED**
(the unenforced per-principal call ceiling; the injection⇒HITL guarantee broken on the `R-020` path;
the "offline" claim broken under `SOC_EMBEDDING_BACKEND=ollama`; the MIT claim). It re-derives
quantitative claims instead of trusting them (109 tests derived statically, matching the README
exactly) and has a dedicated UNVERIFIED section. Four calibration problems I would record:
(i) *"Reavaliação de hipóteses | **Presente e genuína**"* is inflated — the entire evidence is two
sentences in a prompt string, and the same report argues elsewhere that prompt-level controls are
*"a camada mais fraca de três"*; (ii) *"Qualidade das hipóteses … estruturada e defensável"* carries no
tag at all; (iii) two matching integers are used to infer documentation reliability for a README the
report admits it read selectively; (iv) *"disciplina acima da média"* on ATT&CK mapping has no stated
comparison set.

### 9.3 The shared-instrument problem — and why it changes how the whole corpus must be read

B02 and B03 use the **same 19/20-row hunting rubric, in the same order, with the same labels** — and
that rubric is the one in `_researcher-brief.md` §4, issued to every researcher in Phase 2. It contains
rows for hypothesis formulation, hypothesis quality, ATT&CK mapping, data sources, telemetry coverage,
schemas, query construction, syntactic and semantic correctness, execution safety, pivoting, temporal
correlation, entity investigation, **hypothesis re-evaluation**, false positives, evidence quality,
detection generation, detection testing, hunt documentation and result reuse.

It contains **no row for hypothesis falsifiability, no row for null-result semantics, and no row for
visibility-gap-as-deliverable.**

Three consequences, and they apply to all 30 reports, not just these two:

1. **Silence is not evidence of absence in the subject.** Where a report says nothing about
   falsifiability or null-result handling, the correct reading is "not asked", not "not present".
   B02's and B03's silence on my questions 2, 5 and 6 is **one instrument failure counted once**, not
   two independent observations — and it is upstream of agent 5.
2. **Conversely, every place a report *does* address these questions, it did so unprompted**, which
   raises the evidential value of exactly the findings this review leans on: A04's three-value verdict
   and `no results ≠ no visibility`; A05's trinary plus disposition; A03's three terminal artifacts;
   B05's outcome-vocabulary critique; E03's three-state verdict requirement and E05's
   `skipped_abilities`; B01's typed-provenance prescription; B03's `UNKNOWN, not benign`. None of those
   were asked for. That is the strongest reliability signal in the corpus, and it should be recorded as
   such rather than treated as routine rubric completion.
3. **"Reavaliação de hipóteses" is the only row that touches the question, and it is ambiguous enough
   to absorb three different things:** re-prompting the same agent (B02), a prompt instruction with no
   control flow (B03), a three-value verdict (A04, A05), and process-level rule versioning
   (D05: `version` + `status` + `deprecation_info`). Four reports scoring the same row are not scoring
   the same property. Any consolidation that aggregates that row across references will produce a
   meaningless average.

I also record, without resolving it, that both reports operationalize "does not do threat hunting" as
*the absence of KQL / SPL / ES|QL / VQL / Sigma strings in the tree*, verified by the same grep and
tagged `[FATO]` in both. The conclusion happens to be right for both subjects on other grounds, but the
operationalization is unjustified and shared: a reference could plausibly do hypothesis-driven hunting
with none of those five strings present, and this corpus contains the proof — A04 contains **zero
queries** and has the best hypothesis contract in the corpus.

---

*No file outside this review was modified. No recommendation is made about the project that motivated
the research.*
