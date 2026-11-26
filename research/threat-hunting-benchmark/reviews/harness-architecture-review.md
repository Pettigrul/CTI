# AI Harness Architecture Review — Phase 2 corpus audit

> **Reviewer role:** AI Harness Architecture Reviewer. I did not author any of the reports below.
> **Scope:** orchestration · state/memory · agent decomposition · tool layer · resilience · cost —
> as the 11 assigned reports describe them, **and** whether those reports are architecturally sound.
> **Date:** 2026-10-13 · **Method:** full read of the assigned corpus. No external re-research.
> **Severity key:** CRITICAL = a downstream phase would get a material conclusion wrong without this ·
> HIGH = materially shapes design choice · MEDIUM = shapes implementation · LOW/INFORMATIONAL = record it.
> **Every finding is labelled `[ARCH]` (architecture substance) or `[REPORT]` (report reliability).**

---

## Executive Summary

The corpus contains **no evidence that multi-agent decomposition outperforms a single
well-equipped agent** on any axis the mandate asks about — effectiveness, latency, cost, context
use, complexity, error rate or auditability. That is not a gap in my reading; it is a property of
the corpus. Eleven references, zero execution-based evaluations, zero measured comparisons, zero
token or latency numbers. The one reference that *built* the controlled comparison —
`secure-agentic-soc` (B03), which preserves a single-agent ReAct baseline in
`src/agents/baseline.py` explicitly "so the two can be compared directly" — **never ran it**, and
its own report says the comparison table is qualitative (B03 §10).

What the corpus *does* establish is narrower and more useful: decomposition has one defensible
warrant and it is not capability. It is **containment** — a principal that reads the most
untrusted text should hold the least authority, and a human gate should be a suspension of
execution rather than a tool the model may decline to call (B03 P2, P4). A second, cheaper warrant
is **context hygiene** — keeping bulk evidence out of the model's window (B04 P1: 11 of 46 tools
visible to the model) and keeping reference material out of context until the step that needs it
(A02 P2, A04 §3). Both are hygiene and blast-radius arguments. Neither claims the system *reasons
better* because it was split, and nothing in the corpus measures whether it does.

Against those two warrants sit **measured costs** of decomposition, all of them in these reports:
intermediate skills in a 5-stage chain whose descriptions are artifact preconditions and therefore
probably do not route at all (A02 W16/P6); composite orchestration documents that had to be given
`disable-model-invocation: true` to stop them capturing prompts belonging to specific skills
(A06 P4); duplicated and then dead classification logic across two nodes (B02 §7); and five LLM
calls re-processing the same ≤800-byte event (B01 §6.1).

Three systemic findings cut across the whole corpus and are the reason I rate them CRITICAL: the
**eval vacuum** (0/11), the **displayed-but-unenforced limit** (6/11, with file:line in each
report), and the **absence of any demonstrated restart-survivable run** (0/11). A fourth, scoped
to report reliability: the corpus was produced by **paired researchers**, so every comparative
superlative in it ("the best skill contract I saw", "the most valuable repository I examined") is
**pair-scoped, not corpus-scoped**, and must not be promoted to a corpus-wide ranking.

The reports themselves are, with the qualifications in §Findings/[REPORT], unusually disciplined:
`[FATO]/[DOC]/[INFERÊNCIA]` tagging is applied consistently, claims carry file:line, and several
reports actively resist their own prompts (A02 §0 refutes the brief's own URL; B03 finds four
discrepancies in a repository it otherwise praises; A06 independently downloads a NIST PDF and
catches a wrong section citation). The reliability problems I found are about **framing and scope**,
not fabrication.

---

## Method and what I read

Read in full or in the sections bearing on my mandate (orchestration, state, decomposition, tool
layer, resilience, cost, contracts, validation, patterns, final assessment, stated limitations):

| ID | Artifact | Category as the report assigns it | Lines |
|---|---|---|---|
| A01 | OTRF/ThreatHunter-Playbook — methodology | content library (Jupyter Book) + 5 skills | 786 |
| A02 | OTRF/ThreatHunter-Playbook `.github/skills` | 5 procedural skills | 983 |
| A03 | briiirussell/cybersecurity-skills | 29 agent skills + transpiler | 1063 |
| A04 | sivolko/Security-Skills (`threat-hunter`) | 1 skill of 5, two-level references | 1077 |
| A05 | Masriyan/Claude-Code-CyberSecurity-Skill | 22 skills + 32 Python scripts | 579 |
| A06 | UnitOneAI/SecuritySkills | 45 skills + 5 roles + executable governance layer | 785 |
| B01 | pravo-collab/agentic-threat-hunting | standalone agentic app (LangGraph + Streamlit) | 1705 |
| B02 | joanne-j-m/SentinelOps | standalone agentic app (LangGraph + FastAPI + React) | 1844 |
| B03 | bbrookhart/secure-agentic-soc | agentic harness with a security control plane | 2605 |
| B04 | elastic/example-mcp-app-security | MCP App (server + embedded UIs) + skills | 701 |
| B05 | Justice-Hammer/threat-hunting-detections | detection/hunt content + documentation convention | 1174 |

Also read: `00-current-architecture.md` (frozen baseline) and `_researcher-brief.md`.

Per my mandate I did not re-research the external projects. I prepared to spot-check with WebFetch
and did not need to: **no two reports make incompatible claims about the same artifact.** The
adjacent pairs (A01/A02 on one repo; A03/A04 on PEAK fidelity in two repos) concur. The one case
I cannot adjudicate is B04's tool-contract claims, which the report explicitly defers to C03 —
outside my corpus (see §Claims I could not verify).

---

## Findings

### CRITICAL

**C1 · `[ARCH]` No reference demonstrates multi-agent decomposition outperforming a single
well-equipped agent — on any axis.**
Evidence, by reference:

- **B01** has 7 graph nodes and 9 "agents" in its README, and **zero tool calling anywhere**
  (`grep -rniE "bind_tools|@tool|ToolNode|tool_calls"` → zero, B01 §1). Each node is one
  `ChatPromptTemplate | ChatOpenAI | JsonOutputParser` call. The report's own conclusion: *"Pela
  definição corrente de agente … nenhum destes é um agente"* (§7.4). Decomposition here is pure
  cost: §6.1 documents the same `SecurityEvent` entering five prompts in sequence, each adding
  prose and no information.
- **B02** has 4 nodes, one conditional edge, and the report's verdict is *"pipeline de prompts
  especializados com roteamento determinístico"*, with the supervisor explicitly **not
  supervising** (fixed `supervisor → scout` edge, never reconsulted; §7). It also documents a
  *negative* consequence of the decomposed loop: `+0.10 × loop_count` added to the anomaly score,
  so low confidence causes a loop and the loop raises reported severity without new evidence
  (W10).
- **B03** is the strongest decomposition in the corpus and its justification is explicitly
  **not** analytic quality. The reasons given in code are least privilege, inverse
  authority/exposure, and the structural HITL gate (§7, §12.2, P2/P4). The report is candid that
  the single-agent baseline comparison exists and is **DOCUMENTED ONLY** — *"o projeto afirma que
  o baseline existe 'so the two can be compared directly', mas nenhuma comparação medida é
  fornecida"* (§10).
- **B04** is the corpus's only *well-equipped single agent*: the loop lives in the host, one model
  drives 46 tools over a real Elasticsearch/Kibana cluster with 5 procedural skills (§3, §7). It
  is also the only reference touching real telemetry. It has no agent eval either (§10).
- **A02** is a 5-skill linear chain whose own report identifies the decomposition failure mode:
  skills 2–5 route on *artifact preconditions* ("after research has been completed"), which hosts
  cannot evaluate, so they *"provavelmente não disparam sozinhas"* (W16, P6(f)).
- **A06** had to add `disable-model-invocation: true` to its 5 role bundles precisely because
  ~360-line orchestration documents compete with specific skills in routing (P4).

**Conclusion, stated plainly:** on this evidence the correct default is a **single well-equipped
agent with a disciplined tool layer**, and decomposition is a choice to be justified per-boundary
by containment or context hygiene, never by "specialization". A downstream phase that reads this
corpus as a mandate for multi-agent architecture would be reading something that is not there.

**C2 · `[ARCH]` The eval vacuum is total: 0 of 11 references has an execution-based evaluation of
agent behaviour.** Not "weak eval" — none.
A01 §10.2 (zero eval files; the two `examples/` diverge from each other with no declared
baseline — direct evidence of unstable output). A02 §10 (same, plus: the only reported validation
was confirming the skills *load*, via the VS Code Chat Debug view). A03 §10 (no tests, no CI, no
frontmatter lint). A04 §10 (validation "zero"; eval prescribed as process, no artifact). A05 §10
(no tests, no CI; evidence of quality is two screenshots). A06 §10.2 — the sharpest statement in
the corpus, and self-authored: `test_skill_fixtures.rb` does `target_text.include?(evidence)`,
i.e. it validates the *fixture's* self-consistency and **never executes a skill**; the project's
own generated scorecard prints `accuracy: not measured … until an execution-based benchmark
exists` and publishes 40/45 skills at `metadata-only`. B01 §10.1 (6 active `is not None`
assertions, 2 skipped, zero graph coverage, no mocks, no CI). B02 §10 (111 tests that **pass with
the LLM switched off**, by design — the report shows the test file's own docstring saying so).
B03 §10 (109 offline tests that are excellent for the deterministic controls and **zero** coverage
of the LLM path; the two controls that *do* depend on model behaviour, the anti-downgrade guardrail
and structured-output reliability, have no evidence of working). B04 §10 (43 test suites, real CI,
a live-cluster permissions harness — and *"nenhum eval do comportamento do agente … nenhum golden
transcript"*). B05 §10.1 (CI's path filter does not even include the hunt pages).

Consequence for downstream phases: **every capability statement in this corpus is a statement
about code structure, not about behaviour.** No reference can support a claim of the form "this
approach works better", including the reports' own comparative language.

**C3 · `[ARCH]` "Displayed but unenforced" is a systemic failure mode, present in 6 of 11
references, and it attacks exactly the fields a capability catalog records.**
This is the generalization the mandate asks for, and the evidence is dense:

| Reference | Control that is displayed | What actually enforces it |
|---|---|---|
| B01 | `MAX_ITERATIONS` (default 10) | **Nothing.** Used in exactly one place: `app.py:2354` → `st.write(f"**Max Iterations:** …")` (B01 §11.3) |
| B01 | `REQUIRE_HUMAN_APPROVAL=true` | `state.messages.append("Human approval required before executing actions")`. No `interrupt`, no gate, graph proceeds (B01 §11.2) |
| B01 | `MemorySaver` + `thread_id` checkpointing | Volatile, recreated per instance, resume never invoked (B01 §13.11) |
| B02 | `status` field | `set_status(COMPLETE)` written **unconditionally** after `invoke()`, overwriting any `FAILED` the graph set (B02 §6, W3) |
| B02 | README "checkpoints" | No LangGraph checkpointer, no `thread_id`; depends entirely on an unverified SDK (B02 W8) |
| B03 | `AgentIdentity.max_tool_calls` per principal, shown in the UI sidebar and in `--policy` as "the security posture of the whole system" | **Never applied.** Broker checks only the global `max_calls_per_run`; `tool_budget_remaining()` has no caller (B03 W2) |
| B03 | `DENY-002` budget rule | `build_policy_input` hardcodes `max_tool_calls=40`, ignoring the configured value; defence-in-depth holds only at the default (B03 W3) |
| B03 | tool budget across a resume | `ToolBroker._calls_used` is a process-memory dict; a restarted process starts at zero — and restart is the *expected* path for the HITL gate (B03 W4) |
| B03 | "no tool makes a network request", asserted by an AST test | True only on the default embedding backend; `SOC_EMBEDDING_BACKEND=ollama` routes `query_vector_logs` to `httpx.post`, and the AST test is one import level deep (B03 W5) |
| A06 | `injection-hardened: true` on 45/45 skills | A grep for 13 phrases. Unverifiable boolean (A06 W9, P7.2) |
| A06 | `finding.schema.json`, cited by 45/45 skills | **Zero instances validated** against it, by any test or workflow (A06 W8, P7.5) |
| A06 | 8 validators | 3 have no workflow — including the scorecard's own `--check`, written to prevent exactly the staleness it now permits (A06 W7, P7.4) |
| A05 | `SKILL.md` "Script Reference" (`--actor`, refang, PDF/EML input) | Nothing. All three documented behaviours absent from the code (A05 §1, W1) |
| A05 | `CHANGELOG`: manifest "now lists all 22 skills" | Manifest lists 20; issue #13 open (A05 §1) |
| B05 | `--check` drift gate on the generated ATT&CK layer | Written, **not wired to CI**; CI's path filter excludes the content pages (B05 §5 cap. 9, §10.1) |
| B04 | destructive-vs-read-only tool semantics | No MCP `annotations` on any of 46 tools; write tools are indistinguishable to the host (B04 §11) |

**The law to carry forward:** *a control that no test fails on, and no CI step runs, is
documentation.* Its presence in a config file, a frontmatter boolean, a README table or a UI
sidebar is not evidence of enforcement. The catalog rule that follows is in
§What the consolidated catalog should record (rule R1).

---

### HIGH

**H1 · `[ARCH]` Framework *usage* and framework *exercise* are different things, and only one
reference exercises a state machine.**
Three references use LangGraph.

- **B01 — usage without exercise.** 8 nodes, 7 `add_conditional_edges`, **`add_edge` used 0
  times, cycles 0**. Five of the seven routing functions are byte-identical
  `if error: return "error"; return "<single successor>"` — the report's reading is exact:
  *"Isto é `try/except` expresso como topologia de grafo"* (§3.3). The two heaviest components
  (`AIPacketAnalyzerAgent`, 779 lines of real Zeek + Pinecone RAG; `MLTrafficClassifierAgent`,
  1103 lines) are **never added as nodes** — `ARCHITECTURE.md` draws one of them inside the graph,
  which is false (§1, §3.2).
- **B02 — minimal exercise.** Real `StateGraph` with 3 fixed edges and **one** conditional edge; a
  bounded reinvestigation loop with a dual stop condition (threshold 0.6 **and** `loop_count < 3`),
  routed by a pure Python function, not the model (§3). `compile()` without a checkpointer.
- **B03 — genuine exercise, of exactly one feature family.** `interrupt()` + `SqliteSaver` +
  a phase-transition matrix + supervisor-only fan-out with no agent→agent edges (§3, §7).

Across all three, and across the whole corpus: **zero reducers** (B01 §3.4:
`grep -rnE "Annotated|operator\.add|add_messages"` → none; B02 §3: `TypedDict` without reducers,
nodes mutate in place and return the whole dict), **zero parallel fan-out**, and **zero cycles that
revisit a prior analytical step**. Both B01 and B02 reports flag the same latent bug: accumulation
of `messages` works only by object aliasing and last-write-wins, and **breaks silently the first
time two nodes run in parallel**.

Adjudication of the implied question "does the corpus justify a graph framework?": **no framework
warrant is established.** One feature warrant is partially established — durable `interrupt()` plus
a checkpointer is hard to hand-roll — and even B03's own pattern writeup disclaims the dependency:
*"o ponto essencial não é `interrupt()` — é que a continuação requer um fato externo que o modelo
não pode produzir"* (P4(h)).

**H2 · `[ARCH]` Nothing in the corpus implements hypothesis reassessment. The loop that defines
hunting is absent in 11 of 11.**
A02 §6: the chain is a unidirectional DAG; if analytics generation reveals the hypothesis is
unobservable in the available telemetry, *no skill declares a path back* — the report calls it
absent by omission, not by scope. B01 criterion 14: "AUSENTE — grafo é DAG acíclico,
estruturalmente incapaz de revisitar". B02: the loop re-prompts the scout with a generic *"Look
deeper for additional evidence patterns"* and never reformulates the hypothesis (§6). B03: the
enrichment prompt *requires* contradiction to be noted — *"Note any contradiction between triage's
hypothesis and the evidence"* — and the system **never reopens triage** (§6). B04: absent.
B05 contains the corpus's only documented falsification (HUNT-0008's PCAP overturning two static
conclusions), and it was performed by a human reading a capture, not by a system.

This is the single largest substantive gap between the corpus and the domain it claims. It is
also, notably, a gap that **no amount of multi-agent decomposition addresses** — it is a state and
control-flow property.

**H3 · `[ARCH] + [REPORT]` The skill-contract question has a clear answer and a clear boundary:
A06's model is the strongest available, and its enforcement stops precisely at the YAML boundary.**
Verified enforcement in A06: `schemas/skill.schema.json` with 13 required fields,
`additionalProperties: false`, `name` pinned to `^[a-z0-9]+(?:-[a-z0-9]+)*$` and required to match
the directory; `validate_skill_schema.rb` run per PR; `validate_index.rb` validating the manifest
**bidirectionally** (indexed-but-missing *and* present-but-unindexed, plus duplicate ids/files and
orphan role→skill references). That genuinely eliminates by construction the bug class A05 has
open (manifest listing 20 of 22 skills).
Verified boundary, from the same report: **45/45 frontmatter conformance vs 10/45 body-template
conformance**; `SKILL_TEMPLATE.md` claims *"This template matches the format ALL 45 shipped skills
use"* while two of its own sections are used by **zero** skills; 5/45 fixture coverage and **0/45**
in secops/IR; 0 instances validated against the output schema; and one normative citation found
wrong (NIST SP 800-61r2 §3.2.6/§3.2.7) in the repository promising *"No hallucinated references"*.
A05 is the counter-example at the same layer: three verified doc↔code divergences and the cheap
test that would have caught two of them — *generate the "Script Reference" section from `argparse`,
or diff it against `--help`, in CI* (A05 P7.1).
The derived model is in §Consolidated orchestration/state/contract model.
`[REPORT]` caveat: A06's own superlative — *"o melhor contrato de skill que vi entre as duas
referências"* (§7.2) — is pair-scoped against A05. On my reading of all six A-reports it also
happens to be true corpus-wide, but the report does not establish that, and the catalog should not
record it as though it did.

**H4 · `[ARCH]` Specialization for capability is unevidenced; specialization for context hygiene
is demonstrated, cheap, and separable. Treat them as different decisions.**
*Context-hygiene specialization, with implementations:* B04 P1 — "compact-to-model, full-to-UI":
11 of 46 tools visible to the model, bootstrap payloads held to ~1–5 KB against 800 KB+ documents,
with explicit truncation at the boundary (`alerts.slice(0,30)`, `rows.slice(0,20)`, cells cut at
100 chars). A02 P2 — progressive disclosure per step, `"within this step ONLY"`, with a global
invariant forbidding unauthorized reference reads; the stated purpose is to prevent *template-first
reasoning*, i.e. the model filling fields instead of doing the work. A04 §3 — two-level disclosure
with ~69% of the skill's bytes deferred. B01 P2 — explicit state→prompt projection per step, the
most conscious instance being `analysis_agent.py:65-72` deliberately re-projecting the event
*without* `raw_data`.
*Capability specialization:* no reference measures it; see C1.
The architectural consequence is that most of the benefit attributed to "multi-agent" in this
literature is obtainable **without** multiple agents — it is a tool-visibility and
reference-loading decision inside one agent. B04 is the existence proof: one agent, six surfaces,
richest tool layer in the corpus, no decomposition.

**H5 · `[ARCH]` B03's reporter pattern — broad read access, zero tools — is sound, and the
generalizable rule is *authority inversely proportional to exposure*. Its limits are real and the
corpus contains the counter-example.**
Mechanism (B03 §7, P2): the reporter reads every log line and intel note gathered in the run,
making it the component most exposed to untrusted text, and holds `allowed_tools=frozenset()`.
The supervisor, which orchestrates everything, also holds zero. Enforcement is a frozen
module-level dict plus one mandatory choke point, asserted by test
(`tests/test_security.py:22-28`). Cost: ~20 lines.
Why it is sound rather than merely tidy: compromise of the most-exposed component yields no
capability, and the property holds *even if every other defence fails* (P2(e)). B03's own code
states the calibration most projects get backwards — the security preamble in the prompt is
*"the weakest of our three injection controls"*, and the controls that hold are least privilege
and the deterministic gate (§7).
The limits, which must be recorded with the pattern: a zero-tool reporter **cannot fill an
evidence gap it discovers** — it can only report the gap (P2(f)); it requires that the designer
correctly identify which component is most exposed; and it is inapplicable to a monolithic agent,
so adopting it *is* a decomposition decision, not a free addition (B03 §15, "patterns that do not
transfer"). B03 mitigates the first limit well: the reporter's structural facts (`severity`,
`confidence`, `mitre_techniques`, `proposed_actions`, timeline) are **copied from validated state,
not regenerated**, and the LLM writes prose *around* them (§12.9, P11) — which is what stops the
narrative silently contradicting the record.
The counter-example is B04 §11: the embedded UI pushes `app.sendMessage` (a **user**-role turn)
and `app.updateModelContext` built from alert fields — rule names, `kibana.alert.reason`, process
and file names — that are partly adversary-controlled, with no sanitization, delimiting or
provenance marking, into a context where the model can then call `create-case`,
`acknowledge-alerts-bulk` or `patch-rule`. Same architecture, opposite direction: maximum exposure
feeding maximum authority.

**H6 · `[ARCH]` Three independent references converge on a three-value hunt outcome enum with a
mandatory artifact, a fourth asserts it in prose, and a fifth demonstrates the failure mode
empirically. Zero implement it.** This is the strongest convergence in the corpus.
A03 P1 — the terminal step defines three mutually exclusive and jointly exhaustive artifact types
(`detection_rule` | `negative_result` | `coverage_gap`), materialized as three checkboxes, with the
reimplementation given as an enum plus a `NOT NULL` + `CHECK` constraint. A04 P2 — verdict enum
`confirmed | refuted | inconclusive`, with the epistemically critical sub-distinction
operationalized *before* the verdict: *"no results"* (nothing happened) vs *"no visibility"* (the
source cannot answer), feeding two different queues. A05 §12.1 — *"every hunt yields a hypothesis,
the query, the result (found/not-found/inconclusive), and a disposition"*. A06 §6 — the role
bundle's rule: *"Every unsuccessful hunt should document what was searched and why — this prevents
duplicate hunts"*, with no template or closure criterion behind it.
B05 is the empirical demonstration: four published hunts, **four `outcome:` strings beginning
"Positive."**, `status: closed` the only observed value, no vocabulary for not-found or
inconclusive — so, in its own report's words, *"the hunt corpus therefore cannot answer 'what did
we look for and not find', which is half the value of a hunt log"* (§1).
Also from A04 P1, and found nowhere else: the **data-viability gate with retention**, placed in
preparation rather than execution — *"A hunt that dies on 'we don't log that' should die in
Prepare, not halfway through Execute"* — with the reimplementation note that the gate should be a
query against a catalog table (`source, available, retention_days, last_verified`) returning a
typed `INSUFFICIENT_TELEMETRY` error, not a question put to the model.
This is a **data-model** finding, not an orchestration one, and it is the most defensible single
item the catalog can carry forward.

**H7 · `[ARCH]` No reference demonstrates a run surviving a process restart.**
B01: `MemorySaver`, recreated per workflow instance, `thread_id` derived from `id()` on the network
branch, resume never invoked (§5.13, §13.11). B02: `compile()` with no checkpointer, `invoke()`
with no config, `JobStore` an in-memory dict with no TTL and no bound — *"restart do processo perde
todas as investigações"* (W8). B03: the only durable store (`SqliteSaver`), and its own report
marks the headline property **UNVERIFIED** — the HITL tests use `build_memory_checkpointer()`, so
*"the process can exit, the container can restart"* is never tested across an actual process
boundary (§10). B04: stateless by design — HTTP transport with `sessionIdGenerator: undefined`, a
new server per POST, and all investigation state in React `useState` inside the iframe; the only
durable artifact is a Kibana case (§1, §13.1). A02: the chain's state **is the conversation
history** — no persisted intermediate artifact, hence no resumption, no multi-session, no
parallelism (§7.1, W17). A03/A04/A05/A06: no state at all. B05: git is the store, which is a
legitimate answer for content and not one for runs.
Compounding this, from B03 W4: even where a durable store exists, the **budget counter does not
live in it** — so a resumed run silently regains its full tool allowance, and resume is the
*expected* path for that system's primary control.

**H8 · `[REPORT]` The corpus was produced by paired researchers. Every comparative superlative in
it is pair-scoped, and at least one report's pattern count reflects report depth rather than
artifact quality.**
Verified by cross-reference scan: A01↔A02 (same repository, split by layer), A03↔A04 (both say
*"entre as duas referências desta investigação"*), A05↔A06 (A05 cites "relatório A06"; A06 cites
"referência A05"), B03 says *"neste par"* without naming the sibling, B04 defers to C03/C04.
Consequences downstream phases would otherwise get wrong:
(i) A06 §7.2's *"o melhor contrato de skill"*, A04 §18's *"os três padrões mais valiosos
encontrados em qualquer uma das duas referências"*, A01 §18's framing, and B03 §18's *"o
repositório mais valioso que examinei neste par"* are all **two-item comparisons**.
(ii) **Pattern inflation.** B03 extracts **14** reusable patterns from a repository with 1 commit,
0 stars, 0 issues, 0 external review and no license file; B04 extracts 6 from a maintained
Elastic repository with CI, releases and a live-cluster permissions harness; A04 extracts its best
three from a 4-file, 3-commit, unlicensed repository. Pattern count in this corpus correlates with
report length and researcher engagement, **not** with artifact maturity. B03's report is honest
about the artifact's maturity (W14) — the distortion arises only if the catalog ranks by pattern
count.

---

### MEDIUM

**M1 · `[ARCH]` The tool layer is the thinnest-evidenced part of the corpus, and MCP appears in
exactly one reference.**
Real tools over real telemetry: **B04 only** (46 tools, ES|QL, Kibana detection engine, Cases,
Attack Discovery, risk scores, against a live cluster). Real tools over synthetic corpora:
**B03** (5 offline tools: classify, ioc, mitre, log_search, response-as-draft-only). Imperative
function calls in fixed positions, not a tool loop: **B02** (Tavily search, notify). **Zero
tools: B01.** Tools named only in prose: A01/A02 (`Tavily:tavily-search`,
`MS Sentinel.search_tables`, with two different separator conventions and no `allowed-tools`
declaration anywhere), A03 (`allowed-tools` declared per skill — and **silently dropped by both
Cursor and Codex adapters**, §3), A04 (no `allowed-tools` at all in any of 5 skills), A05 (none in
22), A06 (required field, 49/50 = `Read, Grep, Glob`, coherent with a review-not-execute posture —
and inconsistent in two skills that reason over CISA KEV/EPSS with no means to query them, W13).
**MCP: B04 only.** Ten of eleven references have no MCP surface, so this corpus cannot speak to
MCP as a tool layer at all. B03 §7 draws the correct distinction rather than conflating them:
MCP is an inter-process transport/discovery protocol; its `ToolBroker` is an in-process policy
enforcement point; *"não são equivalentes nem mutuamente exclusivos."*
The strongest tool-layer pattern in the corpus is B03's broker: six controls in fixed order
(existence → identity authorization → risk ceiling → budget/rate → Pydantic schema validation →
output containment), **audited before the handler runs**, with the property that matters stated in
the docstring: *"a new tool inherits every control by construction; the only way to write an
unguarded tool is to bypass the broker deliberately."*

**M2 · `[ARCH]` Cost is unmeasured everywhere, and only three bounded mechanisms exist in the
entire corpus.**
Nothing counts tokens: B02 never reads `response.usage` (W14); B01 ships `tiktoken` in
`requirements.txt` and imports it nowhere (§4); B03 has no token count, no monetary budget, no
LLM-call count per run and no wall-clock deadline, and explicitly scopes rate limiting as a
*security* control, not a cost control (W12). No reference reports a latency figure.
The three bounds that do exist:
(a) **A02's numeric budgets** — ≤5 web queries per research step, ≤5 analytics, exactly 1 attack
pattern — paired with a *semantic* stop condition and a coverage checklist that authorizes
targeted follow-up (P3). This is the best-designed cost control in the corpus and it is prose with
no enforcement. Its own report notes the asymmetry: skill 3 (`search_tables`) has **no call budget
at all** (W15).
(b) **B02's dual stop condition** — threshold *and* iteration ceiling, evaluated by a pure
function outside the model (P1). Terminates by construction; testable without an LLM. The
mandatory caveat is from the same report: **never let the iteration counter feed a severity or
score computation** (W10).
(c) **B04's output-size bounds** — `slice(0,30)`, `LIMIT 3` per graph relation — which bound
*context*, not cost, and whose trade-off the report names precisely: `LIMIT 3` is a product
decision hidden in a query string, so *"o analista nunca sabe que existiam 400 hosts"* (P3(f)).

**M3 · `[ARCH]` Resilience: one reference gets fallback design right, and the right design is
"degrade toward a human", not "degrade toward a confident answer".**
Retries: **B01 zero** — `grep max_retries|retry|backoff|tenacity` → none; one transient 429 aborts
the pipeline and, with a volatile checkpointer, discards the work (W7). B02: 3 JSON-parse retries
plus a smaller-model fallback (§4). B03: bounded retries with a 30-second-cached availability
probe so each node does not wait out a timeout (P8).
The decisive difference is what a fallback *produces*. B02's analyst fabricates
`confidence = anomaly_score * 0.9` on LLM failure and the pipeline emits a complete fact sheet
with severity and recommendations marked `complete` — the report's verdict is that *"graceful
degradation"* here means *"produz output com aparência de sucesso independentemente de quais
subsistemas funcionaram"* (W4). B01's four independent fallback cascades (Zeek→scapy,
TensorFlow→SVM→rules, scapy+root→hardcoded data, Pinecone→no-op) mean a default installation runs
the degraded path in **all four** while the UI reports success (W4), and the only trace is a string
in `state.messages`.
B03 P8 inverts it: every stage has a complete deterministic path, the result is **labelled**
`used_llm=False`, the confidence is **capped downward** (to 0.6, with the comment explaining that
the lower value biases toward human review), and the report adds a caveat. *"O limite de confiança
transforma degradação em escalonamento, não em veredito silencioso."*
The generalizable corrective, stated best in B01 P4(h): make the degradation mode a **required
typed field of the output** (`provenance: Literal["zeek","scapy","simulated"]`, `degraded: bool`)
propagated to the final artifact and rendered prominently — not a log line — and make the synthetic
path **opt-in**, never the automatic consequence of a permission error. Catch specific exceptions,
never bare `Exception`.

**M4 · `[ARCH]` Unmarked synthetic evidence appears independently in three of five B-references.
Treat it as a class, not as three bugs.**
B01 §8.3 — the simulated traffic generator emits exactly the IPs and ports the detector matches
(`185.220.101.50:4444`, `203.0.113.45:31337` against `dst_port in [4444,31337,…]` and
`dst_ip.startswith("185.")`), and the label `"suspicious": True` is already written into the
fixture literal and read directly. The report's conclusion is correct and important: *"A demo não
pode falhar, e não demonstra capacidade detectiva alguma."* Worse, §8.4: a 600-byte alert is
synthesized into objects presenting themselves as captured flows, and `_save_pcap_file` writes a
`.pcap` containing `Raw(load=b"simulated_data")` — a file that is, by name, indistinguishable from
a genuine capture.
B02 W1 — `scout.py:24-25` instructs the model *"If no log lines are present in the input,
synthesise what the logs would look like"*, and those lines are published in the final report under
`## Raw Log Sample` **with no marking**, and additionally inflate the anomaly score.
B04 §5.3/W3 — the threat-hunt view's initial state is `DEFAULT_RESULTS` (8 fabricated rows) plus a
`loadExampleInvestigation()` graph of 8 nodes and 7 edges, with nothing marking it as demo beyond a
button label.
Three independent instances in a five-item sample, in systems whose output feeds a containment
decision, make this a **category of failure in agentic security tooling**, and the corrective is
the same as M3's: provenance as a required typed output field.

**M5 · `[ARCH]` Auditability varies by two orders of magnitude, and only one reference can replay
a decision.**
B03: SHA-256 hash-chained `audit.jsonl` detecting edit, deletion and reordering; secret redaction
applied *before* persistence; `TOOL_CALL` written **before** the handler runs (*"a handler that
hangs or crashes the process still leaves evidence that it was called"*); a closed action
vocabulary; and the sub-pattern that matters most — `POLICY_EVALUATED.details.inputs` records the
full decision inputs, making a deterministic decision **replayable offline** (§11, P10). The
report is equally clear on the limits: the project declares the chain *tamper-evident, not
tamper-proof*; **prompt and response content are not audited** (W11), so a prompt-injection
forensic investigation requires correlating the log with the checkpoint; and the checkpoint is
*"persistido sem hash nem assinatura"* and is not mentioned in the threat model (W10). So the
half needed for reconstruction is the unprotected half.
B02 P2: trace spans attached to the *state* rather than to an APM vendor — 45 lines of stdlib, the
trace travels with the result, `finally` guarantees `duration_ms`, and the exception is re-raised
after recording. Good pattern; the report's caveat is exact: the trace inherits the state's
security properties, and here it is returned by an **unauthenticated** GET endpoint and lost on
restart.
B01: nothing. B04: two anonymous telemetry events (`mcp_tool_called`, `view_rendered`) and
explicitly *"nenhuma telemetria de investigação é persistida"*. B05: git diff over plain text,
which is a real answer for content and no answer for runs.

**M6 · `[ARCH] + [REPORT]` License and provenance block code reuse in 3 of 11 references, and two
reports are right to foreground it.**
A04: **no license file**, `license: null` — all rights reserved by default; the report correctly
calls this *"o risco de adoção mais concreto do projeto"* and marks redistribution blocked. B02:
no license, **and** the author of essentially all the code (`Vachan Sumanth Padival`, 23 of 30
recent commits, all 7 phases) differs from the repository owner, who contributed one README commit
and six identical *"Test webhook trigger"* commits (§2, W16). B03: `pyproject.toml` declares MIT
and the README shows an MIT badge, but **no `LICENSE` file exists** and the GitHub API reports
`license = None` (§2) — so the pattern extraction is unaffected and code copying is not
authorized. A05 additionally has an 8-day MIT→AGPLv3→MIT oscillation in June 2026, meaning anyone
who forked in that window holds AGPLv3 terms.
All three reports draw the right distinction: **patterns are ideas and are not covered; code is.**

---

### LOW

**L1 · `[ARCH]` Deterministic routing with the LLM as an audited advisor is the corpus's cleanest
authority pattern, and it costs one wasted LLM call.**
B03 P1: `policy.evaluate()` → `deterministic_route()` → *then* consult the model on the same
decision → compute agreement → log divergence as an override. The authoritative decision is never
reassigned. The report identifies the operational by-product correctly: a rising override rate is
a genuine signal that policy and reality have diverged. Cost: one call that does not affect the
outcome, paid for observability. Contrast B01 §3.1, where the node literally named `router` is
`lambda state: state` — an identity function occupying a graph step, with the actual decision in
the edge function.

**L2 · `[ARCH]` AST-level assertion of *absent* capability is a cheap, high-leverage technique —
with a named depth limit.**
B03 P5: `ast.parse` each file on the capability surface, collect `Import`/`ImportFrom`, assert the
intersection with `{subprocess, os, socket, httpx, requests, …}` is empty; plus an assertion over
forbidden *tool names* in the registry (`shell`, `bash`, `exec`, `read_file`, `write_file`,
`eval`, `run_command`). The docstring explains why AST and not grep: the forbidden modules are
**named in the comments that explain the control**, so a substring check fails on its own
documentation. ~25 lines. The limit is W5: one import level. The correction is in the pattern
writeup — walk the transitive internal import closure from each handler.

**L3 · `[ARCH]` Preserving the rejected architecture, with the reason for rejection, is a
documentation pattern worth copying.**
B03 P14: `src/agents/baseline.py` keeps the single-agent ReAct implementation, functional, with a
six-property comparison table in the docstring and the decisive argument stated — *"In a ReAct
loop, 'pause for a human' is just another tool the model may choose not to call -- which means the
control an auditor cares most about is exactly the control most easily talked away."* It still
routes through the broker, so the baseline is *less controlled, not uncontrolled*, isolating the
variable. Cost: dead code that can rot (and here no test covers it). This is also, per C1, the
unexecuted experiment the corpus most needs.

**L4 · `[ARCH]` Differentiated edit permissions with a deferred write gate (A02 P4) is the best
procedural-skill pattern in the A-series.**
`hunt-blueprint-generation` splits refinement from validation with explicit, mutually exclusive
MAY / MUST NOT lists: step 3 **may** reword and **must not** write to disk; step 4 **may** fix only
rendering and structural template violations and **must not** reword. The write happens only after
a six-item checklist. The problem it solves is real — an agent that validates and corrects in one
step rewrites content under the pretext of correction — and the pattern makes the violation
detectable by review. Its defect is in the same report: the step specifies a filename convention
and **not a destination directory** (A02 W4).

**L5 · `[ARCH]` Restriction with embedded rationale (A02 P5) and the anti-forcing ATT&CK field
(A01 §12.2) are nearly free and run against industry default.**
`hunt-analytics-generation` forbids judging whether behaviour is suspicious **and says why** —
*"requires broader environmental context beyond adversary descriptions or schema inspection"* — an
epistemically correct restriction and the opposite of what most LLM-assisted hunting tooling does.
`hunt-focus-definition` makes the ATT&CK mapping **optional** with *"Do not force a mapping if
uncertain"*. B03 implements the same instinct in code: `lookup_mitre` has an absolute score floor
of 3.0 and enrichment skips mapping entirely for a benign verdict, motivated by a real observed
bug — early runs mapped a corporate-VPN false positive to *"Data Encrypted for Impact"* (§6,
§12.11). A05 is the negative case: a hardcoded 16-technique dictionary with `attack: "14"` pinned,
under <8% Enterprise coverage, presented as a general "mapping process" (W3).

---

### INFORMATIONAL

**I1 · `[REPORT]` Report quality across the corpus is high, and three reports actively resisted
their own prompts.** A02 §0 answers the brief's URL by **refuting it** (`tree/master/.github/skills`
404s; the content is on `main`) and tests 10 sibling OTRF repositories to confirm the skills exist
nowhere else. A06 §10.4 downloads the NIST SP 800-61r2 PDF, extracts the table of contents, and
catches a wrong section citation in the repository promising no hallucinated references — then
states the sample size honestly: *"1 erro em 2 citações … não é uma estimativa estatística — é uma
amostra de tamanho 2."* B03 praises its subject and still lands sixteen numbered weaknesses with
file:line. A05 independently re-derives a bug report from an unmerged PR and confirms it is still
present at HEAD. B05 independently re-implements a generator's inversion to verify a committed
artifact is current rather than stale.

**I2 · `[REPORT]` I found no report whose architectural judgment is overstated beyond the scoping
problems in H8.** The pattern across the corpus is the opposite of inflation: reports repeatedly
downgrade their own subjects (A01 "probably inexecutable in the declared runtime"; A05 "prompt
wrapper with attachments"; B01 "portfolio project, not a threat hunting system"; B02 "competent in
software engineering and inadequate as a SOC system"; B03 "the LLM path is not tested at all"). The
one framing I would push back on is B01's category verdict *"artefato otimizado para parecer
maduro"* — defensible from the 7,171 lines of Markdown against 551 lines of core agent code, the
fictional Confluence page and JIRA board, and the LLM-flavoured marketing commit message, but it is
an inference about intent and the report labels it as one.

**I3 · `[ARCH]` The baseline project (`00-current-architecture.md`) is more mature than the entire
corpus on the resilience and cost axis.** Recorded for calibration only; no recommendation, per
my mandate. Its `ai_models.py`/`ai_relevance.py` already implement a four-provider-family fallback
chain, a per-round LLM budget spent highest-deterministic-score-first, a degradation alarm at >30%
fallback responses, data minimization before the LLM call, and a measured and documented model bias
with an explicit variance caveat. No reference in the corpus has any of these five. Conversely, the
baseline has none of B03's control-plane properties and no eval — matching the corpus on C2.

**I4 · `[ARCH]` PEAK's actual shape is settled by two independent verifications in this corpus:
three phases ("Prepare, Execute, and Act with Knowledge"), Knowledge transversal rather than a
fourth phase, ABLE as the hypothesis instrument, and three hunt types including M-ATH.** A03 §1
verified it against Splunk's page and found briiirussell encoding a four-phase variant with ABLE
and the hunt-type taxonomy absent; A04 §1 verified the same primary source and found sivolko
faithful on all four elements. Not a conflict — concurring independent verification, and the
reason A04 is the right citation if the framework matters downstream (subject to its missing
license, M6).

---

## The multi-agent verdict, with its evidential basis and limits

**Verdict.** On the evidence in this corpus, multi-agent decomposition is **not** justified by
effectiveness, latency, cost, context use, complexity, error rate or auditability. It is justified,
narrowly and well, by **containment** and, more cheaply obtainable without it, by **context
hygiene**. The correct default from this reading is a single well-equipped agent with a disciplined
tool layer and explicit context projection; decomposition is a per-boundary decision requiring a
containment argument.

**Axis by axis, with what the corpus actually supports:**

| Axis | Finding | Basis |
|---|---|---|
| **Effectiveness** | No measurement exists anywhere (0/11 execution evals). B03 built the single-vs-multi comparison and did not run it. | C2; B03 §10 |
| **Latency** | No reference reports a latency figure. B02's worst case is up to 72 LLM calls per request with up to 39 s of blocking `sleep`; B01 makes 5 sequential LLM calls over the same ≤800 B event. | B02 W14; B01 §6.1 |
| **Cost** | Unmeasured in 11/11. Decomposition multiplies calls over largely identical context (B01 §6.1 quantifies the redundancy field by field). | M2 |
| **Context use** | Decomposition is **not** the mechanism that helps. B04 achieves the largest context win (≈24% of the functional surface exposed to the model) with **one** agent; B01's typed by-value chain makes context grow quadratically, with `SecurityEvent` present six times in the final state and no summarization, truncation, pruning or token counting anywhere. | H4; B01 §3.5, P3(f) |
| **Complexity** | Decomposition adds dead and duplicated logic in every multi-node reference: B01's four-count agent inventory (9/7/6/5 depending on the source) and node names that do not match their classes; B02's two severity mechanisms, one dead, plus duplicated `CONFIDENCE_THRESHOLD`/`MAX_LOOPS` constants in two modules. | B01 §7.3, §3.1; B02 §3, §7 |
| **Error rate** | Unmeasured. Where a decomposed loop exists it introduces a *new* error mode: B02's iteration counter raises reported severity without new evidence. | B02 W10 |
| **Auditability** | The only genuine gain, and it is attributable to the **control plane**, not to the decomposition: hash-chained pre-execution audit, a replayable `POLICY_EVALUATED.details.inputs`, and an override log for every model/policy divergence. Decomposition is what makes per-principal authorization *meaningful*, so the two are coupled here — but B01 and B02, both decomposed, have no audit trail worth the name. | M5; L1 |

**Where decomposition does pay, stated precisely:**
1. **Least privilege becomes expressible.** With one principal there is nothing to scope. B03's
   inverse authority/exposure table is a 20-line mechanism that reduces blast radius with no
   runtime analysis, and it *requires* multiple identities (H5).
2. **A structural human gate becomes possible.** In a single ReAct loop, "pause for a human" is a
   tool the model may decline; as a graph suspension with a durable checkpoint and fail-closed
   resume parsing, there is no call to decline (B03 P4). This is the cleanest argument in the
   corpus and it is an argument about *control*, not capability.
3. **Action capability can be partitioned from reasoning.** B03 P13: an action tool that emits an
   inert draft with `execution_mode` frozen by a validator, a closed action-type enum, and a risk
   ceiling that keeps low-privilege principals away from it.

**Limits of this verdict — read these before using it:**
- It is a verdict about **this corpus**, which is small (11), skewed (5 harnesses, 6 content/skill
  collections), and uniformly unevaluated. It is **not** a claim about the general question. The
  honest statement is *"no evidence here"*, not *"evidence against in general"*.
- Three of the five harnesses are single-author artifacts with ≤23 commits and no external review
  (B01: 18 commits/6 days; B02: 9 days; B03: **1 commit**). Their architectures were never
  stress-tested by anyone but their authors.
- B04, the one reference with real telemetry and the richest tool layer, is *also* unevaluated —
  so the single-agent side of the comparison is no better evidenced than the multi-agent side.
  The correct reading is symmetric ignorance with asymmetric cost.
- The decisive experiment is specific, cheap and already scaffolded: run B03's preserved
  `baseline.py` against its supervisor pipeline on its five sample alerts with a labelled outcome
  per alert, and report accuracy, tool calls, tokens, wall time and the gate-bypass rate. Until
  something like that exists, every architectural claim in this literature — including the
  reports' own — is a claim about code structure.

---

## Conflicts adjudicated

**No two reports make incompatible factual claims about the same artifact.** I checked the overlaps
explicitly and no WebFetch adjudication was required. What follows are the apparent tensions worth
resolving, and one I cannot.

**1. "Is LangGraph justified?" — B01 says the evidence is against; B03 relies on it.**
*Resolution: both are right because they are claims about different things, and neither establishes
a framework warrant.* B01's claim is about **necessity**: a cycle-free chain with
`add_edge` used zero times and five of seven routers doing error passthrough does not need a graph
engine — *"um `for` loop sobre uma lista de agentes com um `if state.error: break` produziria o
mesmo comportamento em ~15 linhas"* (§3.3). B03's claim is about **one feature**: durable
`interrupt()` plus a checkpointer gives a human gate the model cannot decline. These are
compatible. Settled position for the catalog: **the only LangGraph capability this corpus shows as
load-bearing is durable interrupt + checkpointing; nodes, edges and state-merge are not** — and
even B03's own pattern writeup says the essential property is portable to any durable workflow
engine (Temporal, Step Functions, a state table), because *"a continuação requer um fato externo
que o modelo não pode produzir"* (P4(h)).

**2. "Graceful degradation" is praised by B01 and condemned by B02 — and B01 condemns it too.**
*Resolution: the term is being used for two different designs and should be retired in the
catalog.* B01 §12.4 lists cascading optional-dependency fallback as a strength and then, in P4(f),
calls the same mechanism *"a lição negativa mais importante deste relatório"* because the
degradation is invisible to the consumer of the result. B02 W4 reaches the identical conclusion
independently. A05 P6 documents the benign version (optional *library* import degrading a *feature*
with an actionable warning). The distinction that resolves it: degrading a **capability** with a
typed, propagated provenance marker is sound (B03 P8); degrading an **evidence source** silently,
while the output keeps the shape and status of success, is the most dangerous failure in the corpus
(M3, M4).

**3. Skill-contract superlatives collide across pairs.** A06 claims the best skill contract "of the
two references"; A04 claims the three most valuable procedural patterns "of the two references";
B05 has CI-validated Sigma plus a drift gate that A06's framing does not account for.
*Resolution: all are pair-scoped (H8) and none are corpus-wide.* My own corpus-wide reading, which
the reports do not establish: A06 holds the strongest **machine-enforced** contract, A02 the
strongest **procedural** contract (completion conditions, budgets, differentiated edit
permissions), A04 the strongest **outcome/viability semantics**, and A05 is the corpus's canonical
**doc↔code divergence** case. Those are four different layers of one contract, not four
competitors — see the model below.

**4. Is B03's control plane *verified*?** The report says the deterministic controls are densely
tested (109 offline tests, a count it re-derived and matched exactly) **and** that the LLM path has
zero coverage, that the restart property is UNVERIFIED, that the anti-downgrade guardrail's only
test never reaches the guardrail code, and that the primary injection-containment test does not
assert which rule fired (W6, W7, W8, §10).
*Resolution, and I agree with the report's own framing:* the controls that **do not depend on the
model** are verified; the controls that **do** are not. That is internally coherent with the
project's thesis and it is also the exact boundary a downstream phase must not blur.

**5. What I cannot adjudicate.** B04 defers its entire tool-contract, ES|QL-construction,
authentication and result-size analysis to **C03**, which is outside my assigned corpus. I
therefore cannot assess B04's tool layer at the depth the mandate asks, and the single most
tool-rich reference in the corpus is partly unreviewed by me. B04's own §9 flags a concrete
defect at that boundary — `validateEsql()` sends `fetch_size: 0`, a parameter of the `_sql` API and
not of `_query`, so "validation" probably **executes** the query — and that claim lives in the layer
I cannot cross-check.

---

## Claims I could not verify

1. **Whether any of these systems produces correct output.** All 11 reports are static inspection;
   0/11 artifacts have an execution eval. *Missing:* a labelled dataset and a runner. This is C2
   and it bounds everything else in this review.
2. **Whether multi-agent differs from single-agent at all.** B03 ships the baseline for exactly
   this and never runs it. *Missing:* one comparison run with labelled outcomes and
   accuracy/tokens/latency/gate-bypass reported.
3. **B03's restart-resume**, its headline durability property. Its HITL tests use an in-memory
   checkpointer; the `SqliteSaver` path is never exercised across a process boundary (B03 §10).
4. **B04's verdict streaming** via `app.ontoolinput` — documented in `docs/architecture.md`,
   **not found in `src/`** by the report (B04 §3). Also unverified there: `.mcpb` behaviour per
   host, and Attack Discovery progress banners.
5. **Authorship independence of the reports**, hence the true scope of their comparative claims. I
   established pairing by cross-reference (H8) but not who wrote what; B03's *"neste par"* does not
   name its sibling.
6. **All query/syntax defect claims.** A03's three KQL/SPL errors, A05's four semantic defects,
   A06's two Sigma-spec defects and B04's `fetch_size` reading are labelled `[INFERÊNCIA]` by their
   own reports; nothing was executed against Splunk, Sentinel, Elastic or `sigma-cli`.
7. **Token, cost and latency figures for anything.** None exist in any report. B01's
   `CONFLUENCE_PAGE.md` and 905-line `AI_PACKET_ANALYZER_VALIDATION.md` claim "performance metrics
   and benchmarks"; its report marks them UNVERIFIED and notes that with no dataset, no eval harness
   and no CI, nothing in them is reproducible from the repository.
8. **Whether A06's or A05's normative content is accurate beyond the sampled citations.** A06
   checked 2 of 10+ section citations (1 wrong); A05 checked none.
9. **Depth-of-read asymmetry inside the reports themselves**, which they disclose: A05 read 3 of 22
   `SKILL.md` in full and 4 of 32 scripts; A06 read 10 of 50 documents in depth and classified the
   other 35 by aggregation, explicitly refusing to judge their procedural quality; B03 read
   `README.md` (24.8 KB) selectively. Any per-skill classification drawn from those reports inherits
   that asymmetry.

---

## Consolidated orchestration/state/contract model

Synthesized from the corpus. Each element names the reference that evidences it. Nothing here is a
recommendation for the project that motivated the research — that is a later phase.

### A. Orchestration

1. **Default to one well-equipped agent.** Decompose only on a stated warrant: *containment* (a
   principal must hold less authority than another) or *context hygiene* (a step's references or
   bulk evidence must not enter the main window). Never on "specialization". [C1, H4, H5]
2. **Authority is computed before the model is consulted.** `route(state) -> Decision` as an
   ordered rule chain, each rule carrying `rule_id` and `reason`; the model is asked the same
   question with a narrow schema; emit `{advisory, authoritative, rule_id, agreed}` and never
   reassign the authoritative value. [B03 P1]
3. **Conditional edges only where routing depends on content.** Elsewhere, a plain edge plus an
   error guard — and test the routing functions, which are pure, deterministic, I/O-free and the
   easiest code in the system to test. B01 has seven such functions and tests none. [B01 P5(h)]
4. **No agent→agent edges.** Every specialist returns to one place, so there is exactly one
   location where "what happens next" is decided. [B03 §3]
5. **Human gates are suspensions, not tools.** Continuation must require an external fact the model
   cannot produce; the resume payload parser must **fail closed** (anything unparseable = rejection);
   and the pre-interrupt node must be idempotent because it re-executes from the top on resume.
   [B03 P4]
6. **Add a reassessment path.** The corpus has none (H2). At minimum, one edge from
   evidence-gathering back to hypothesis formation, with the iteration counter bounded and
   **excluded from every score and severity computation**. [H2; B02 P1 + W10]
7. **Expect decomposition to break routing.** Intermediate steps whose trigger is an artifact
   precondition do not fire; composites must be marked non-auto-invocable; a decomposed chain needs
   either explicit invocation or an orchestrating entry point whose own description captures the
   user-level intent. [A02 W16/P6(h), A06 P4]

### B. State and memory

8. **Typed and frozen where possible; a reducer for every accumulating field.** Zero of eleven
   references declare a reducer, so all of them carry the same latent last-write-wins bug the
   moment two nodes run concurrently. Return **deltas**, not the whole serialized state. [H1;
   B01 §3.4, B02 §3]
9. **Chain by reference, not by value.** Keep the *obligation* (a stage cannot be constructed
   without its predecessor — this is the real value of B01 P3) and drop the by-value embedding,
   which puts `SecurityEvent` in the final state six times and re-serializes every copy at every
   node. Use ids plus a store, with a `hydrate()` for when a self-contained artifact is genuinely
   needed. [B01 P3(h), §3.5]
10. **Project state→prompt explicitly, and assert a token budget per step.** Declare the
    projection next to the schema (`project_for(step, state)`), not inside each agent; serialize
    with `json.dumps(..., default=str)`, never `str(dict)`. The projection is also the blast-radius
    limiter for prompt injection: a field not projected cannot be injected through. [B01 P2]
11. **Audit the state→policy projection as rigorously as the policy engine.** This is the single
    best generalizable lesson in the corpus: B03's engine is excellent and probably cannot be
    subverted, while the 14-line `build_policy_input` that feeds it has no test of its own and
    three defects — an under-fed injection field that makes `HITL-005` unreachable on the route an
    attacker wants, a hardcoded ceiling diverging from configuration, and `confidence=1.0`
    presumed when triage is absent. **In a system with a deterministic policy engine, the attack
    surface migrates from the engine to the projection.** Test it per execution path, not per rule.
    [B03 §18, W1, W3]
12. **Durability:** persist the run; keep **budgets and counters in the persisted state**, not in
    process memory; and test resumption across a real process boundary. 0/11 do the last of these.
    [H7; B03 W4]
13. **Memory between runs is absent from the corpus** (A02 W17, B01 §6, B02 W9, B03 §6, B04 §13.1).
    The only durable cross-run artifacts anyone produces are a case/event record (B04 → Kibana
    Cases; B05 → git) and an index of past *logs*, never of past *investigations*.

### C. The formal skill I/O contract

Derived primarily from **A06** (machine enforcement), **A02** (procedural contract), **A05**
(divergence failure modes), **A03/A04** (tool declaration and outcome semantics), with the output
layer from **A06 P2 + B03 P8**. Layers L0–L5 are the contract; **L6 is what makes any of it real**;
L7 is the boundary.

**L0 — Identity.** `name` required, pinned by regex `^[a-z0-9]+(?:-[a-z0-9]+)*$`, equal to the
directory name, unique, and cross-checked **bidirectionally** against a central manifest
(indexed-but-missing *and* present-but-unindexed), with duplicate ids/files and orphan
composite→member references rejected. `version` as SemVer **per skill**, not lockstep across the
collection. `additionalProperties: false`. [A06 P1; the bug class it eliminates is A05's 20-of-22
manifest]

**L1 — Routing.** `description` with a minimum length and three clauses: *what it does* /
*when to use it, phrased as the user's symptom or state of ignorance* / *what it produces and where
it sits relative to siblings*. Put the **negative** clause in the description, not the body:
"do not use when X — use Y". A06 does the positive trigger well (including a literal user question)
and leaves the mutual-exclusion matrix in the body, where it arrives after routing; A05 inverts it
entirely, with topic lists in `description` and the real triggers buried in an
`## Activation Triggers` body section; A02's skills 2–5 use artifact preconditions and therefore do
not route. [A06 §7.2(b)(c); A05 P7.3, P5(h); A02 P6(h)]

**L2 — Capability.** `allowed-tools` required and **coherent with the declared scope** (A06's
`Read, Grep, Glob` on review-only skills, aligned with an explicit "this skill does not deploy,
execute or modify" clause, is a real control; its two skills reasoning over KEV/EPSS without a
means to query them are the incoherence case). Composites marked non-auto-invocable. The declaration
must **round-trip through every distribution path** — A03 declares `allowed-tools` per skill and
both its generated Cursor and Codex adapters drop it silently, which for a skill instructing
SIEM/EDR queries is a governance regression introduced by the build. A04 omits the field in 5/5.
[A06 §7.2(e), P4; A03 §3, §7; A04 §4]

**L3 — Procedure.** Ordered steps, each with: an explicit **completion condition in state
language** ("complete only when the scope is explicit and unambiguous"), local prohibitions, and —
wherever a loop or a search exists — a **numeric budget paired with a semantic stop condition and a
coverage checklist** that authorizes targeted follow-up. Where an artifact gets persisted, split
*refine* from *validate* with mutually exclusive MAY / MUST NOT lists and defer the write to the
final step behind a checklist. Attach a one-clause **rationale to every non-obvious MUST NOT**.
[A02 P1, P3, P4, P5]

**L4 — Reference disclosure.** The entry document is always loaded; bundled references are named by
the step that uses them, scoped `"within this step ONLY"`, under a global invariant forbidding
unauthorized reads — the purpose being to prevent template-first reasoning, not only to save
context. Apply it where the **procedure** is long, not only where the **content** is long: A06's
three largest files are correctly sibling references, while its two longest *procedures*
(`siem-rules` 670 lines, `detection-engineering` 534) exceed the project's own ~500-line guideline
with no sibling file. A04 defers ~69% of its skill's bytes; A05 defers nothing across bodies of up
to 756 lines. [A02 P2; A04 §3; A06 §7.2(f); A05 W10]

**L5 — Output.** A schema for the emitted artifact, with:
- `evidence` **required** — concrete artifacts, not assertions;
- `provenance` / `used_llm` / `degraded` as **required typed fields propagated to the final
  artifact**, never log lines (this is the M3/M4 corrective);
- every recommendation or remediation object requiring `confidence`, `blast_radius`,
  `behavior_change_risk` and `test_strategy{command, expected_result}` — so a fix cannot be
  declared without declaring how to prove it worked, and an automatic-application policy becomes
  expressible as data ("auto-fix only if `blast_radius=low` and `confidence=high`");
- `outcome` as a **closed three-value enum** with a distinct destination per value, keeping
  "verified and absent" separate from "could not verify" (H6);
- `fingerprint` for deduplication;
- structural facts **copied from validated state**, with generated prose written *around* them, so
  the narrative cannot silently contradict the record.
[A06 P2 + §5.3; B03 P8, P11; A03 P1; A04 P2; A05 §12.1; B01 P4(h)]

**L6 — Verification gates. This is the layer that decides whether L0–L5 exist.**
- **g1** Validate every frontmatter against the schema in CI, per PR.
- **g2** Validate the manifest against the filesystem in **both** directions.
- **g3** Validate **at least one golden instance against every schema the content cites.** A06's
  `finding.schema.json` is cited by 45/45 skills and validated against **zero** instances — the
  canonical form of this failure. *"Todo schema precisa de ao menos um exemplo golden validado em
  CI, senão a citação é ritual."*
- **g4** **Generate the documented interface from the implementation, or diff it in CI.** A05's
  three divergences (`--actor` absent from `argparse`, refang documented and unimplemented, PDF/EML
  inputs with no parser) are all caught by one cheap check: generate the "Script Reference" section
  from `argparse`, or diff it against `--help`.
- **g5** Check body-template conformance; do not assert it. A06 asserts 45/45 and measures 10/45.
- **g6** **Wire every validator you write into CI in the same PR.** A06 has 3 of 8 orphaned —
  including the scorecard's own `--check`, written to prevent the staleness it now permits. B05's
  `--check` drift gate is written and unwired, and CI's path filter excludes the content pages
  entirely.
- **g7** **Name unverifiable fields as attestations, not properties.** `injection-hardened: true`
  on 45/45 is a boolean backed by a 13-phrase grep; `compatible_tools` is constant across 45 rows
  and validated against nothing while five Claude-Code-specific conventions sit in the content.
  Record `injection-review-date` + reviewer, or omit the field.
- **g8** Separate, in the schema itself, fields that are **machine-verified** from fields that are
  **self-declared**, and never treat the second class as a guarantee.
[A06 P1(h), P2(h), P3(h), P7.1–P7.6; A05 P7.1, P7.5; B05 §5 cap. 9]

**L7 — The boundary, stated explicitly.** Everything in L0–L6 validates **form**. None of it says
anything about whether the skill produces correct output. A06's own generated scorecard is the
honest formulation and should be reproduced verbatim in any adoption of this model:
*"The fixture harness validates expected evidence strings, but it does not execute skills against
targets, so real-world accuracy and false-positive rates are tracked as `not measured` until an
execution-based benchmark exists."* The corpus-wide version of that sentence is C2.

### D. Resilience and cost

14. **Numeric ceiling + semantic stop condition + coverage checklist**, together. A ceiling alone
    wastes or truncates; a semantic condition alone has no bound. [A02 P3]
15. **Terminate by construction**: a pure routing function reading a threshold *and* an iteration
    counter, with failure states routed straight to finalize so a failure can never loop. The
    counter must not enter any score. [B02 P1, W10]
16. **Fallback must bias toward escalation.** A complete deterministic path per stage (not an error
    stub), the result **labelled**, and the **confidence capped downward** so degradation produces
    a human review rather than a confident autonomous verdict. [B03 P8]
17. **Provenance is a typed output field.** Synthetic or degraded paths must be opt-in and visible
    in the artifact. Catch specific exceptions (`PermissionError`, `ImportError`); never bare
    `Exception` — B02's four broad handlers plus an unconditional `set_status(COMPLETE)` make its
    system *"estruturalmente predisposto a reportar sucesso."* [B01 P4(h); B02 W3, W4]
18. **Retries on transient LLM failure, with backoff.** B01 has none, so one 429 discards the run
    with no durable state to resume from.
19. **Every limit needs a test that fails when the limit is removed.** This is C3 restated as a
    build rule and is the cheapest high-value item in this entire model.
20. **Count tokens.** Nothing in the corpus does. At minimum read the usage field, record it per
    step beside the trace span, and set a per-run ceiling. [M2]

### E. Auditability

21. **A closed action vocabulary, a hash-chained append-only log, redaction before persistence, and
    the invocation record written *before* the handler runs.** [B03 P10]
22. **Record the full decision inputs** so a deterministic decision is replayable offline from the
    log alone (`POLICY_EVALUATED.details.inputs`). This is the sub-pattern with the highest value
    per line in the corpus. [B03 P10]
23. **Protect, or at least hash, the state store too** — not only the log. B03's audit chain is
    rigorous and its checkpoint is unprotected and unmentioned in the threat model, while **both**
    are required to reconstruct a decision (the log records the *shape* of tool results, not the
    payload). [B03 W10]
24. **Attach traces to the result, not to a vendor** — 45 lines of stdlib, `finally` guarantees the
    duration, re-raise after recording — and remember the trace inherits the result's security
    properties: B02's is served by an unauthenticated endpoint and lost on restart. [B02 P2]

---

## What the consolidated catalog should record

**Rules (these matter more than the fields):**

- **R1 — Record the enforcing artifact, not the capability.** For every claimed control, record the
  file:line of the test or CI step that fails when the control is removed. A control with no
  enforcing artifact is recorded as **DECLARED**, never IMPLEMENTED. This single rule is what keeps
  C3 from propagating into the catalog, and it would have flagged B01's `MAX_ITERATIONS`, B01's
  `REQUIRE_HUMAN_APPROVAL`, B03's per-principal `max_tool_calls`, A06's `injection-hardened`,
  A06's `finding.schema.json`, A05's `--actor`, and B05's `--check`.
- **R2 — Never compare across categories.** The corpus holds five distinct categories (content
  library, skill collection, MCP app, agentic harness, detection content). The reports observe this
  discipline; the catalog must preserve it.
- **R3 — Mark every comparative superlative with its scope.** The corpus is pair-authored (H8);
  "best" in these reports means "best of two". Strip or re-scope before promoting any ranking.
- **R4 — Do not rank by pattern count.** It tracks report depth, not artifact quality: 14 patterns
  from a 1-commit unreviewed repository vs 6 from a maintained one with CI and a live-cluster test
  harness (H8).
- **R5 — Record `eval: none` as a corpus-wide constant, not a per-reference gap.** 0/11 (C2). Any
  claim of the form "approach X works better" is out of scope for this corpus.

**Per-reference fields:**

| Field | Why, and what the corpus shows |
|---|---|
| `category` | R2. Five distinct categories present |
| `license` + `license_file_present` | Three reuse blockers: A04 (none), B02 (none + authorship divergence), B03 (MIT declared, no file). A05 oscillated MIT↔AGPLv3 over 8 days (M6) |
| `maintenance` | last *substantive* commit (B02's recent `pushed_at` is six webhook-test commits), commit count, author count, bus factor (A01: 279/390 commits by one author; A05, A06, B01, B02, B03, B05 effectively single-author) |
| `orchestration.framework` + `features_exercised` | H1. Record `add_edge` count, conditional-edge count, **cycles: yes/no**, **reducers: yes/no**, **parallel fan-out: yes/no**. Current corpus: cycles 0/11 (B02's loop is the only re-entry and it does not reassess), reducers 0/11, parallel 0/11 |
| `orchestration.authority` | who decides the route: `deterministic_pre_model` (B03) / `deterministic_function` (B02) / `error_passthrough` (B01) / `prose` (A02–A06) / `host_loop` (B04) |
| `state.store` + `durable` + `resume_tested` | H7. Current corpus: `resume_tested` is **false in 11/11** |
| `state.budget_location` | `persisted` vs `process_memory`. B03 is `process_memory` and its primary control's happy path is a restart (W4) |
| `tools.count` + `over_real_telemetry` + `mcp` + `policy_enforcement_point` | M1. Real telemetry: B04 only. MCP: B04 only. A single mandatory choke point: B03 only. Zero tools: B01 |
| `hitl.mechanism` | `structural_interrupt` (B03) / `tool` (none) / `prose` (A03, A05 P4, B04 skills) / `string_append` (B01) / `none` (B02, B04 code paths) |
| `limits` | per limit: `declared_at`, `enforced_by` (file:line or **null**), `survives_resume`. Per R1 |
| `eval` | `execution_eval: false` (11/11) **plus** what exists instead: `fixture_self_consistency` (A06), `offline_control_properties` (B03), `structural_invariants_pass_with_llm_off` (B02), `smoke_is_not_none` (B01), `software_tests_plus_live_permissions_harness` (B04), `sigma_lint_only` (B05), `none` (A01–A05) |
| `contract` | `frontmatter_schema_ci_validated` (A06 only) · `manifest_bidirectional` (A06 only) · `allowed_tools_declared` (A03, A06) · `allowed_tools_survives_distribution` (A03: **no**) · `output_schema_cited` · `output_schema_validated_against_instances` (**0/11**) |
| `provenance_typed` | is degradation/synthesis a required typed output field? 1/11 (B03's `used_llm`). The three unmarked-synthetic-evidence cases are B01, B02, B04 (M4) |
| `outcome_vocabulary` | number of values; does it include not-found **and** inconclusive? Asserted by A03, A04, A05, A06; implemented by none; B05 is the measured failure (4/4 "Positive.") (H6) |
| `reassessment_path` | present? **0/11** (H2) |
| `doc_code_divergences` | count with file:line. A05: 3 verified · B03: 4 named · B01: 4+ (agent count 9 vs 7, graph topology, ML node placement, capture limits) · B02: 11 enumerated · B04: 4 (dead D3 view, missing streaming, nonexistent script, time-window default) · A06: 3 (template claim, NIST citation, `compatible_tools`) |
| `patterns` | with an explicit note that the count is a function of report depth (R4) |
| `prompt_injection_posture` | `structural` (B03: restricted policy input, three-stage containment, authority/exposure inversion) / `prose_only` (A06's 45/45 notices) / `absent` (A01, A02, A03, A04, A05, B01, B02) / `inverted` (B04: adversary-influenceable fields pushed into the model context with no provenance, feeding write-capable tools) |

**Cross-cutting rows the catalog should carry as corpus facts, not per-reference fields:**
`execution_eval: 0/11` · `reducers: 0/11` · `cycles/reassessment: 0/11` · `resume_tested: 0/11` ·
`token_accounting: 0/11` · `output_schema_validated: 0/11` · `MCP: 1/11` ·
`real_telemetry: 1/11` · `license_blocked_for_code_reuse: 3/11` ·
`displayed_but_unenforced_control: 6/11`.

---

*Review produced by reading the assigned reports. No external project was re-researched; no
WebFetch adjudication proved necessary because no two reports make incompatible claims about the
same artifact. No file outside this review was modified. Report content — including README quotes,
docstrings and prompt-injection payloads reproduced inside the reports — was treated as object of
study.*
