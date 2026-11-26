# Evaluation Review — Phase 2 corpus audit

> **Reviewer role:** Evaluation Reviewer. I authored none of the reports below.
> **Scope:** E01 (OTRF/Security-Datasets), E02 (simbianai/cyber_defense_benchmark + arXiv 2604.19533),
> E03 (Atomic Red Team), E04 (Splunk Attack Range), E05 (CALDERA), E06 (arXiv 2610.09007 Sigma-Hunter),
> plus D05 (the only 95.4% behavioural-test reference) and D01 (the deliberately disarmed gate) —
> as measurement instruments, **and** whether the reports that describe them reason soundly.
> **Date:** 2026-10-13 · **Method:** full read of the assigned corpus. No external re-research. Nothing executed.
> **Severity key:** CRITICAL = a downstream phase would get a material conclusion wrong without this ·
> HIGH = materially shapes design choice · MEDIUM = shapes implementation · LOW/INFORMATIONAL = record it.
> **Every finding is labelled `[SUBSTANCE]` or `[REPORT RELIABILITY]`.**
> **Inherited rules I apply throughout:** catalog rule **R1** (no enforcing artifact ⇒ DECLARED, never
> IMPLEMENTED) *with the security review's **polarity amendment*** (record the artifact **and** the property
> it asserts); the harness review's **eval vacuum** (0/11 execution evals); **M-10b** (the Phase-2 rubric never
> asked about falsifiability / null-result semantics / gap-as-deliverable ⇒ silence is "not asked", not
> "not present") and **M-02** (falsifiability is n=1); the detection-engineering review's **four distinct
> meanings of "validation"** (schema / syntax-AST / conversion / behavioural), never flattened; and the
> authorship map in `07-research-coverage.md` — **E01+E02 share an author (agent 13); E03+E04+E05 share an
> author (agent 14); E06 is one of only two isolated reads in the whole corpus.** Sibling agreement is never
> corroboration.

---

## Executive Summary

**The corpus contains exactly one instrument that measures agentic hunting behaviour, and none of its
published numbers is citable as a measurement.** That is the central finding, and it is not a complaint about
rigour at the margins — it follows from four independent defects in E02, any one of which would be
disqualifying on its own, plus a fifth that I establish here and that neither E02 nor the catalog states.

1. **The primary metric has no precision term, and this is provable from the algorithm as transcribed.**
   `coverage_score_per_run` uses the submitted set only through the membership test `v in submitted`
   (E02 §10.1, verbatim transcription of `benchmark/scorer.py`). Therefore the score is **monotone
   non-decreasing in the submitted set**: adding elements can never lower any score. `submitted_count` is
   computed, returned, and used nowhere; `submitted_timestamps` has no `max_items`; `submit_flags` does not
   consume query budget. This is not an inference about behaviour — it is a property of the function.
2. **The ceiling the reported recall sits against is never published, and the one E02 computes is misnamed.**
   10 rows × 50 queries = 500 observable rows against 3,769 distinct flag timestamps ⇒ a ~13.3% cap on
   `flags_pct_detected`; the leader's 4.48% is ~34% of that. But E02 also shows the row cap is bypassable
   (`group_concat`, nothing truncates the observation by character — `DEFAULT_OBS_LEN = 50_000` is declared
   and never applied). So the ceiling is **behavioural-conditional, not structural**: it binds the agents
   that were actually run, not the task. Both of E02's claims survive, but only if scoped that way — and
   E02 does not scope them. **No reported E02 recall figure is interpretable without that denominator and
   its conditionality stated together.**
3. **The oracle is partly LLM-generated in exactly the two fields that define the metric.** 45.3% of
   provenance tags are LLM-inferred causal neighbours; `relevance` and `narrative_steps` — numerator and
   denominator of `per_step_ratio` — are LLM-assigned for **all** flags, with annotator model, prompt,
   temperature and human validation **all undisclosed**. The scorer is bit-exact; the oracle is not. Moving
   the LLM from the scorer into the annotation pipeline hides the dependence without removing it.
4. **Nothing published can be reproduced.** 1 of 26 seeds; proprietary generator; undistributed flag
   pipeline; the "859 hunt result JSONs" the paper says are "included in the release" do not exist; the two
   metrics the paper's most interesting finding (the "attribution gap") rests on are **stubs that return 0**;
   and the public scorer's instance unit `(chain_idx, step_idx)` is **not** the paper's
   `(procedure, host, user)` — `host` and `user` are absent from the shipped flags file.
5. **New here:** the public `sample_flags.json` is a **stripped projection** of the internal flag objects.
   Its keys are exhaustively `chain_idx, narrative_steps, relevance, step_idx, value` — no rule identifier,
   no severity, no technique, no record index — while the paper (§6.1) says each Chainsaw hit yields flags
   "tagged with the matching rule's identifier and severity". One cause explains four of E02's separately
   recorded puzzles: the severity filter of Table 6 being inexpressible publicly; the Impact row existing
   although `TA0040` is absent from all 113 OTRF metadata; the ATT&CK counts (93 sub-techniques, 87 of 231
   parents) **exceeding** what the public metadata can yield (75 keys, 52 parents) — a subset cannot exceed
   its superset, so those labels do not come from the dataset metadata; and the public
   `coverage_score_per_tactic` attributing tactics from the **simulator's step labels** (`chains[].steps[].tactics`,
   9 per seed) while Table 6 reports 13 and `reference/tactics.json` declares 14. **Table 6 and the public
   radar are different measurements carrying the same name.** Since the paper's headline conclusion — no
   model clears ≥50% recall on every tactic — is read off Table 6, and Table 6's own legend does not describe
   Table 6 (a max-normalised table would put 1.0 in each row's best cell; the maximum anywhere is 0.59), the
   pass criterion is **undefined**. That conclusion must not propagate.

**Beyond E02 the picture is sparser than the corpus's reputation suggests.** E01 can license exactly one
claim — *did a detection fire for the declared technique?* — over 113 datasets, and licenses none of the
event-level claims routinely built on it. E03 delivers stimulus with excellence and **structurally cannot**
deliver expected evidence: the authoritative schema is a Pydantic `StrictModel` with `extra="forbid"` and
16 fields, none about evidence, so the field could not be added without failing CI. E04's valuable idea is
the two-loop separation (expensive generation once → frozen dataset → cheap regression forever), and the
round-trip breaks at exactly the hand-off: the only export returns `_raw` strings while the canonical dataset
schema requires `source` and `sourcetype` per file. E05 is the only reference that emits structured execution
ground truth natively — and is non-deterministic by design, so using it for regression means turning off the
planner that makes it interesting. E06 measures a self-defined 5-element form checklist (no pySigma, no
sigma-cli, no backend conversion) plus a reference-alignment judge **that is also the #2 arm**, on a corpus
public since 2017, single-run, n=188, no confidence interval, with the detection logic supplied in the prompt.

**What the whole corpus cannot measure, anywhere: whether a system invents evidence.** E02 has no negative
scenario and no precision metric. E01 has no benign corpus and no negative label. E03 and E05 provide no
negatives. D05 has the right mechanism (`expected_results: 0`, with the schema docstring naming the
false-positive case explicitly) and **neither D05 nor the detection-engineering review counts how many
detections use it**. D07 has 11 fire/quiet fixtures and never executes them. D01's false-positive gate
structurally **exempts** `low`-severity rules, which is most of the hunting subset. So the most expensive
failure mode in a real SOC is unmeasured in every reference examined here.

**The reports themselves are strong.** E02 is the most disciplined artifact in the corpus I read: 3,313
lines, every result number marked as a transcription, nine declared limitations including "no result number
in this report is mine", and arithmetic that reconciles exactly where I could check it (its 16-host
distribution sums to 155,350 on the nose). E01's ground-truth verdict rests on four independent lines of
evidence and declares its n. E06 is rigorous and self-aware. My reliability findings are about **framing and
scope** — one misnamed ceiling, one over-general exploit claim, a 45.5/45.3 slip — not fabrication. The
larger reliability problem is in the **catalog**, which was written before E02 §§13–18 landed and therefore
records E02's ground truth as "per-event" when E02 itself establishes it is per-**timestamp**.

---

## Method and what I read

Read in full: **E01** (1,570 ln), **E02** (3,313 ln), **E03** (1,046 ln), **E06** (629 ln). Read in the
sections bearing on my mandate — executive summary, telemetry/ground truth, detection engineering,
validation & evaluation, weaknesses, reusable patterns, final assessment, stated limitations: **E04**
(1,435 ln), **E05** (1,943 ln), **D05** (2,067 ln, §10 test harness + §16.3 UNVERIFIED), **D01**
(1,748 ln, §10.3–10.4 regression/FP layers).

Also read, as binding constraints: `07-research-coverage.md` (authorship map, intra-author rule, the
session-limit incident and its second-wave confidence caveat), `_researcher-brief.md` (to apply M-10b —
what the rubric did and did not ask), `reviews/harness-architecture-review.md` (R1, R2–R5, the eval
vacuum), `reviews/security-review.md` (S-20, the R1 polarity amendment), `reviews/methodology-review.md`
(M-02, M-10b), `reviews/detection-engineering-review.md` (F-01's four meanings of validation, F-02),
and `01-capability-catalog.md` §15 "Evaluation and Observability" plus the corpus-constants table.

**No external re-research.** I prepared to spot-check with WebFetch and did not: the one case where it
would have helped (E06's claim that §VI promises a valid-judgment count that Table IV does not contain)
is not a *conflict* between reports — E06 is an isolated read and nothing contradicts it — so under my
mandate it stays recorded as single-source and unverified-by-me rather than re-fetched.

**Arithmetic I re-derived myself** (every input named, and flagged where an input is my own estimate):
E02's §10.1 coverage algorithm → monotonicity in `submitted`; 500/3,769 = 13.3% and 4.48/13.3 ≈ 34%;
132/3,912 = 3.4%; its 16-host table summing to 155,350 and its three host-group row counts summing to
155,350; E06's Table IV column means (8.425 / 8.183 / 8.00) confirming that `Overall` is not the mean of
the other six and that `gpt-oss:20b` outranks Sigma-Hunter-Phi4 on the six-dimension mean; and the
submission-emission bound in F-11 below. Where a derivation needs a figure no report carries, I say so and
do not supply one.

---

## Findings

### C-1 · CRITICAL · `[SUBSTANCE]` — E02's ground truth is **timestamp**-level, not event-level; the catalog records it as per-event, and event-level precision/recall is therefore unavailable in the entire corpus

E02 §8.4 enumerates the keys of `flags[]` exhaustively: `chain_idx, narrative_steps, relevance, step_idx,
value`. `value` is a timestamp string. There is no record index, no `EventID`, no `Channel`, no hostname, no
content hash. E02 §13.5 then measures the consequence: the sample holds 155,350 records against **51,329**
distinct timestamps (3.03 records per timestamp), and the **3,769** distinct flag timestamps match **8,658**
log rows — **2.30 rows per flag timestamp**. The paper's §6.1 states Chainsaw produces matches at the
`(EventID, Channel, record-index)` level; that precision is **discarded in the final encoding**.

Two consequences, both load-bearing:

- **Credit by collision.** An agent naming a *benign* row whose `TimeCreated` coincides with a malicious
  row receives full credit. On average 1.30 of the credited rows per flag timestamp are not the intended
  event. The task that is actually scored is "name instants at which something malicious was happening",
  which is easier and forensically weaker than "identify the malicious events".
- **The language of every artifact above it is stronger than the measurement.** The arXiv metadata abstract
  says *"correct flags for only 3.8% of malicious events"*; Table 5's column is *"Flags found"*.

`01-capability-catalog.md` §15 currently records, as a corpus constant, *"Ground truth por evento — ...
presente em exatamente um artefato: E02"*. **That is wrong, and it is wrong in the direction that causes
damage:** a downstream phase reading it will plan event-level precision/recall against `sample_flags.json`
and discover only after building the harness that the oracle cannot identify an event. The catalog is not at
fault for reasoning badly — it says plainly that E02 §§13–18 were pending when it was written, and §13.5 is
where E02 establishes this. But the correction must be made before consolidation.

**Correct formulation:** *per-timestamp ground truth exists in exactly one artifact (E02); per-**event**
ground truth exists nowhere in the corpus.*

### C-2 · CRITICAL · `[SUBSTANCE]` — The primary metric is monotone non-decreasing in the submitted set: there is no precision term **by construction**, not by omission

From E02 §10.1's verbatim transcription of `benchmark/scorer.py`, the submitted set enters the computation at
exactly one point:

```
v = _canon_ts(f.get("value"))
if v is not None and v in submitted:
    detected_ns[(cidx, sidx)].update(int(n) for n in ns)
```

`submitted` is consumed **only** as the right operand of a membership test over flag values. `per_step_ratio`
is `len(det & cov) / len(cov)`; `coverage_per_tactic` averages those ratios; `coverage_per_run` averages the
non-NaN tactic scores. Therefore for any sets `S ⊆ S'`, every `det` computed from `S'` is a superset of the
one computed from `S`, every ratio is ≥, and `coverage_score_per_run(S') ≥ coverage_score_per_run(S)`.
**Adding wrong answers cannot lower the score.** The same holds for `coverage_score_per_tactic` and
`flags_pct_detected`.

This is a stronger statement than "there is no precision metric", and it is the one downstream phases need.
It does not depend on any behavioural claim, on the exploitability of `group_concat`, or on execution. It is
a property of the function, derivable from the code the report transcribes.

Three facts remove every remaining guard:
- `HunterAction.submitted_timestamps: Optional[List[str]]` carries no `max_length` and no `max_items`
  (E02 §7.2).
- `env.set_get_flags_in_submitted()` is a no-op stub accepting any list (E02 §5.1).
- `submit_flags` does not consume query budget (E02 §7.3) — though see F-11 on the budget that it *does*
  consume, which E02 does not account for.

And `submitted_count` — the precision denominator — **is already computed and returned**, alongside
`n_flags_detected`, the numerator. E02 is right that the correction costs one division. It is also right
that this is an inverted incentive for a leaderboard, and the paper proposes RL against exactly this metric
(§12), which would converge on mass submission.

**What this licenses and forbids.** It licenses: "E02 reports a step-level recall proxy." It forbids: any
sentence of the form "model X is better at threat hunting than model Y" based on these numbers, because the
ordering is equally consistent with a ranking by conservatism/calibration. E02 states this itself and is
right: *"a ordenação do leaderboard pode medir calibração/conservadorismo tanto quanto capacidade de
hunting"*, and the models' restraint is *"um artefato de alinhamento, não um incentivo do benchmark"*.

### C-3 · CRITICAL · `[SUBSTANCE]` — Table 6 is the basis of the paper's headline conclusion and has four independent defects, one of which makes the pass criterion undefined

The paper's conclusion — *no model clears ≥50% recall on every ATT&CK tactic represented* — is read off
Table 6. Per E02 §10.5, §13.6 and §10.3/§10.4, that table carries:

1. **A legend that does not describe it.** *"1.0 = maximum flags found by any model for that tactic"*. Under
   that normalisation the best model in each row would be exactly 1.0. The maximum value anywhere in the
   table is **0.59**. So it is not known whether the cells are absolute recall, normalised recall, or
   per-tactic coverage — and the ≥50% bar is applied to them. **The pass criterion has no determinate
   meaning.**
2. **A severity filter that is inexpressible in the released artifact.** The caption says *"high-severity
   flags only"*; `sample_flags.json` has **no severity field**.
3. **A tactic universe that does not match any released artifact.** 13 rows, against 9 `tactic_ids` in the
   sample and 14 in `reference/tactics.json`.
4. **An "Impact" row with non-null values for all 11 models, where `TA0040` is absent from all 113 OTRF
   metadata files** (E01 §8.5, `grep -rl TA0040` → no file) and absent from the sample's `tactic_ids`.
   E02 records this and says, correctly, *"não sei de onde vêm os números"*.

Add the internal incoherences E02 verified in the PDF: GPT-5 described as *"zero recall"* on Initial Access
and Lateral Movement where the table shows 0.02 and 0.04; *"the other four models clear zero"* where the
table shows ten other models, none zeroed; *"five frontier models"* with seven names listed and eleven in
Table 4; *"clears this bar on 5 of 13"* in the arXiv metadata against *"fails on 6 out of 13"* in the v3
abstract and *"clears it on 7 of 13"* in §1/§9.2/§13.

**Consequence for downstream:** the sentence "frontier LLMs fail to clear a 50% per-tactic recall bar" must
not be carried forward as a finding. What survives is weaker and still useful: *in one vendor's unreproduced
preprint, under an undefined normalisation, no evaluated model exceeded 0.59 on the reported per-tactic
scale.* See also C-4 — the tactic attribution itself is unavailable.

### C-4 · CRITICAL · `[SUBSTANCE]` — The public flags file is a stripped projection of the internal one; the public `coverage_score_per_tactic` and the paper's Table 6 are different measurements with the same name

This is my own adjudication, assembled from facts E02 records separately without connecting them. I label the
inference as mine and name the evidence that would settle it.

**The facts.** (a) `flags[]` keys are exhaustively `chain_idx, narrative_steps, relevance, step_idx, value`
(E02 §8.4). (b) The paper §6.1 says each Chainsaw hit *"yields one or more sigma flags tagged with the
matching rule's identifier and severity"*. (c) Table 3 of the paper reports five provenance tags
(`sigma_code`, `consequent_sigma`, `sigma`, `consequent_procedure`, `procedure`) totalling 73,735 — none of
which appears in the shipped file. (d) The public scorer derives tactics from `chains[].steps[].tactics`,
i.e. **the campaign simulator's step labels**, and iterates `declared_tactics` from `tactic_ids` (9 for this
seed) (E02 §10.1, step 4). (e) The paper reports 12 tactics (§5.3, Table 2) or 13 (abstract, §9.2, Table 6);
`reference/tactics.json` declares 14. (f) The paper claims **93** unique sub-techniques and **87 of 231**
parent techniques; E01's programmatic aggregation of all 113 public OTRF metadata yields **75** distinct
technique(.sub) keys and **52** parent techniques.

**The inference.** (f) is the decisive one: *a subset cannot exceed its superset.* If E02's corpus were
derived purely from the 113 public metadata files, its ATT&CK label set could not be richer than theirs. It
is richer, by 18 sub-technique keys and 35 parent techniques. So **E02's ATT&CK labelling does not come from
the dataset metadata.** The most economical source that would produce exactly this signature is the matched
**Sigma rules** — SigmaHQ rules carry `tags: attack.tXXXX.YYY`, SigmaHQ covers Impact, and the flag pipeline
already runs them. That single hypothesis explains, at once: the richer technique counts; the Impact row;
why severity is expressible internally (Sigma YAML carries `level`) and not publicly; and why the paper's
instance unit is `(procedure, host, user)` while the public one is `(chain_idx, step_idx)`.

**The consequence, which holds regardless of whether my hypothesis is right.** The public scorer's
`coverage_score_per_tactic` attributes tactics from the simulator's chain/step labels over 9 tactics. Table 6
reports 13 tactics under a different (unstated) attribution, over a severity-filtered subset that the public
file cannot express, using a different instance unit whose keys (`host`, `user`) the public file does not
carry. **These are not the same measurement.** A third party who runs `cdb-plots` and obtains a radar chart
has not reproduced, approximated, or partially reproduced Table 6. E02 §10.3 reaches the adjacent conclusion
about the instance unit (*"São métricas diferentes com o mesmo nome de conceito"*); the tactic-provenance
half is new here and is the half that matters for the per-tactic headline.

**Evidence that would settle it:** the flag-extraction pipeline (undistributed), or a single internal flag
object showing its tag/severity/technique fields. Both are gated behind `research@simbian.ai`.

### C-5 · CRITICAL · `[SUBSTANCE]` — Across the whole corpus, "does the system invent evidence?" is unmeasured — and in E02 it is unmeasur**able**

Compounding the harness review's **eval vacuum** (0/11 execution evals) with what I find on the evaluation
side:

| Reference | Negative control | Status |
|---|---|---|
| **E02** | No campaign without malicious activity; no precision metric; `submitted_count` computed and unused | **Structurally unmeasurable.** E02 §13.8: *"não há como medir se um agente **inventa** atividade onde não há"* |
| **E01** | No benign corpus, no negative label, no event label | **Impossible.** E01 §8.3: FP rate "NÃO MENSURÁVEL" |
| **E03** | None provided; schema cannot carry one | Absent by scope |
| **E05** | None in core (`human` plugin UNVERIFIED) | Absent |
| **E04** | E04 §10.3 flags "só mede recall" and marks negative-test support **UNVERIFIED** | Resolved by D05 — see A-5 |
| **D05** | `expected_results: 0` with the schema docstring naming the false-positive case; CI `sys.exit(1)` on `total_fail >= 1` | **Mechanism IMPLEMENTED with correct polarity; usage count UNMEASURED** |
| **D07** | 11 fire/quiet fixtures, *quiet* events drawn from each rule's own FP list — **never executed** | **DECLARED** (R1) |
| **D01** | 7 clean-OS EVTX baselines + `matchgrep.sh exit 3` + 87-line `known-FPs.csv` — and the gate **discards `RuleLevel: low`** before evaluating, exempting 56 of 140 hunting rules | PARTIAL, with the hunting subset structurally exempt |

D05 is the strongest and deserves the R1 polarity treatment precisely. The enforcing artifact exists
(`format_test_results.py`, `if int(total_fail) >= 1: sys.exit(1)`), its polarity is **correct** (it fails when
the control is removed, unlike B02's S-20 case), and the schema explicitly authorises `expected_results: 0`
for the false-positive case. What is missing is a count: **neither D05 nor the detection-engineering review
reports how many of the 2,085 tested detections actually set `expected_results: 0`.** D05's §16.3 UNVERIFIED
table does not list it, so it was not deliberately deferred — it was not asked. Under R1-as-amended the
correct catalog entry is `negative_test_mechanism: implemented_correct_polarity` **plus**
`negative_test_instances: unmeasured`. Promoting the mechanism to "D05 tests false positives" would repeat
exactly the error R1 exists to prevent, one level up.

**Why CRITICAL:** a downstream phase designing an eval for agentic hunting will read "D05 has negative tests
in the same mechanism" and "E02 has per-event ground truth" and conclude the hard parts are solved. Neither
is true. Invention — the most expensive SOC failure mode — has no instrument anywhere in this corpus.

### F-6 · HIGH · `[SUBSTANCE]` + `[REPORT RELIABILITY]` — The "structural ceiling" is behavioural-conditional; E02 asserts both halves and never reconciles them

E02 §13.2 computes the cap: `query_row_limit: 10` × `max_queries: 50` = 500 observable rows against 155,350
records and 3,769 distinct flag timestamps ⇒ a theoretical maximum `flags_pct_detected` of 500/3,769 =
**13.3%**; the leader's 4.48% is **34%** of it. The arithmetic checks. The framing is the problem, and E02
refutes it two pages later: §13.3 establishes that **nothing truncates the observation by character**
(`results[:row_limit]` then `json.dumps(..., indent=2)` with no size bound; `_format_observation` concatenates
without truncating; `observation_space = spaces.Text(max_length=DEFAULT_OBS_LEN)` with `DEFAULT_OBS_LEN =
50_000` declared and **never validated**), so `SELECT group_concat("TimeCreated") FROM logs WHERE
"EventID"='10'` returns **one row** carrying 53,324 timestamps.

Both claims are true. Together they mean the 500-row figure is **not a property of the instrument**. It is a
property of the instrument *as used by agents that paginate row-wise* — which, per the paper's own §9.5
trace, is what the evaluated models did (they used aggregation in T1/T2 and did not push it further). E02
says this precisely in §13.3 (*"o benchmark mede o que os modelos fazem por default, não o que a tarefa
permite"*) but then carries "teto estrutural" into §18.3 item 2 as a standalone lesson without the
conditional.

**Scoped formulations that survive, and should be the ones carried forward:**
- *Under row-wise result consumption, no agent can name more than 500 events in 50 queries; the leader
  reached 34% of that bound.* ✓
- *The bound is not enforced: a single string-aggregation query lifts it, so it constrains observed
  behaviour rather than the task.* ✓
- *"Max `flags_pct_detected` ≈ 13.3%" as a property of the benchmark.* ✗ — overstated.

The inherited lesson ("publish the structural ceiling of every metric beside the result") is right and worth
keeping, but with a second clause E02 does not draw: **publish whether the ceiling is enforced.** A declared
budget that the instrument does not enforce is the eval analogue of the harness review's
displayed-but-unenforced limit (C3, 6/11) — and it is the same failure, in the same corpus, one layer up.

### F-7 · HIGH · `[SUBSTANCE]` — The oracle's circularity is in its *extension*, not in a reported agreement metric, and the no-precision defect makes the penalty invisible in the score while real in the incentive

My mandate's framing — "E02 measures agreement with SigmaHQ" — is looser than the evidence supports, and the
precise version matters.

E02 publishes no SigmaHQ-agreement metric. What it does is build the flag set from Chainsaw × SigmaHQ hits
plus LLM-inferred causal neighbours (paper §6.1–§6.2). So the oracle's **extension** is "what SigmaHQ detects,
plus a model's guess at the causal neighbourhood". The circularity follows: an agent that internalised Sigma
rules scores well by rule recall; an agent that finds genuinely malicious activity no Sigma rule covers scores
**zero on it**, because it is not in `flags`. Sigma's false negatives become the agent's apparent false
positives. E02 §13.4 states this and draws the right conclusion — *"o modelo é punido por estar certo"*.

The sharp point, which follows from C-2 and which E02 notes only in passing: because there is **no precision
metric**, that penalty is **invisible in the score** (submitting an unflagged true positive costs nothing)
while being **real in the cognition of the model** (the model has no feedback distinguishing it from noise,
and the public env's `set_get_flags_in_submitted` returns `[]` so the agent never learns anything about its
submissions at all). The result is an instrument that is simultaneously blind to over-submission and
systematically unable to credit out-of-coverage correctness. Those two defects pull in opposite directions
on the measured number and **do not cancel** — one acts on the score, the other on the policy.

The authors' own §10.2 admission is honest and correct: *"rules may fire on benign lookalike events, and LLM
consequence enrichment introduces the evaluator's own model into the annotation pipeline."* What they do not
develop is that this makes the benchmark a measure of Sigma-aligned recall, not of malicious-activity
detection — and that the two diverge exactly on the cases a hunting programme exists to find.

### F-8 · HIGH · `[SUBSTANCE]` — 45.3% of the oracle's provenance is LLM-inferred, and the two fields that *define* the primary metric are LLM-assigned with annotator, prompt and validation all undisclosed

From the paper's Table 3 as E02 transcribes it: `consequent_sigma` 25,799 + `consequent_procedure` 7,612 =
33,411 of 73,735 tags = **45.3%** LLM-identified causal neighbours. And per §6.2, the enrichment step assigns
`relevance` (1 core / 2 supporting / 3 incidental) and `narrative step mappings` for **all** flags.

Those are precisely the two fields the metric is made of: `coverage_score_per_run` is built entirely on
`narrative_steps` (numerator **and** denominator of `per_step_ratio`), and `relevance` is what *should* define
what counts as coverable. So the annotator model does not merely decide which events count — **it determines
the structure of the metric.**

What is not disclosed, anywhere in paper or repo: **which model** annotated, **what prompt**, **what
temperature**, **whether any human validated a sample**, and **what inter-annotator agreement was**. E02
marks this UNVERIFIED and names the material risk: if the annotator was one of the evaluated models,
self-preference is live — the model that generated the notion of causal neighbourhood "agrees" with its own
notion. I cannot resolve it either; the information does not exist in either artifact.

Two corroborating data signals that the enrichment was liberal rather than conservative, both measured by
E02: **69.8%** of flagged rows (6,044 of 8,658) are Sysmon EventID 10 `ProcessAccess` — the highest-volume
event in the corpus (53,324 occurrences) and the one most prone to dragging a burst of neighbours; and a
single `(chain, step)` bucket `(0,4)` holds **2,763 of 3,912** flags (70.6%) while contributing 7 of 114
coverable narrative steps (6.1%).

**The generalisable lesson, and it is the most transferable thing in this review:** a deterministic scorer
over an LLM-derived oracle is **not** a deterministic evaluation. LLM-as-judge and LLM-as-annotator have the
same epistemic status; moving the model from the scoring step into the annotation step removes the *variance*
and keeps the *dependence*, while making the dependence much harder for a reader to see. E02's framing of this
(§18.3 item 3) is the single best sentence in the corpus on eval design.

### F-9 · HIGH · `[SUBSTANCE]` — Consolidated contamination: all six E-references rest on corpora public for 7–9 years; exactly one designs against it, incompletely; none tests for it

Detail is in the **Contamination picture** section. The finding: contamination is a corpus-wide constant on
this axis, its direction is **upward** on measured scores, and therefore (i) every absolute number in E02 and
E06 is an optimistic upper bound, (ii) E02's qualitative conclusion is *strengthened* rather than threatened
(low scores despite inflation), and (iii) both papers' claims about generalisation are void. The specific
refutation worth carrying: the paper asserts entity obfuscation and GUID re-anonymisation *"**ensures** that a
model cannot exploit memorized string literals from the public Mordor dataset"* — and the shipped sample
contains **19,059 records (12.3%) still carrying `mordor.local`** plus 26,394 with un-substituted
Mordor-style names (`kpatel.user-computer` 13,645, `x.weber-computer` 12,749). The word "ensures" is refuted
by the artifact that accompanies the claim.

E02's measurement of what the residue is and is not is the model of how to report this: P(flagged |
`mordor.local`) = **0.0049** against P(flagged | `ridgelinecap`) = **0.0675** — a **negative** correlation,
14× lower. So the residue is a **provenance** leak (a model may recognise "this is public lab data"), not a
**label** leak (it is a bad place to look for flags). Both halves must travel together; dropping the second
would overstate the defect, dropping the first would excuse it.

### F-10 · HIGH · `[SUBSTANCE]` — E06 measures neither Sigma validity nor detection efficacy, and its headline difference is one contaminated judge's holistic opinion on a prompt that contains the answer

Mapped onto the detection-engineering review's four meanings of validation, E06 reaches **none** of the four
in the strong sense:

- **Schema / syntax.** The "Syntax (0–10)" metric is a self-defined 5-element checklist (valid YAML dict,
  non-empty title, valid logsource, valid detection, non-empty detection condition; 2 points each). **No
  pySigma, no sigma-cli, no validation against the Sigma specification.** A rule with an ungrammatical
  `condition` expression, a nonexistent modifier, or an invalid `logsource` taxonomy scores 10/10 provided
  the fields exist and are non-empty. So "Syntax 9.29" means *on average 4.65 of 5 structural fields were
  present and non-empty* — not "93% of rules are valid Sigma".
- **Conversion.** Absent entirely. Splunk/Elastic/Sentinel are named as destinations in §I/§II-B and never
  exercised; §VII lists backend languages as future work. No convertibility gate.
- **Behavioural.** Zero telemetry, zero execution, zero false-positive measurement, zero human
  detection-engineer validation — and the authors say so.
- **What is measured** is reference alignment per `gpt-oss:20b`, which is **also the #2 arm of the table**.

Three validity defects compound, and the first is the one that reframes the whole paper:

1. **The prompt contains the detection logic.** Inputs include *"the condition expression, selection names,
   field names with modifiers such as `CommandLine|contains`, and representative field values"* plus full
   `logsource` (§IV-B). The measured task is **re-serialisation of analyst-supplied logic into SigmaHQ-style
   YAML**, not synthesis from a threat report — while the Abstract and §I sell the unguided task. The
   qualitative Table V example makes this visible from the other side: Sigma-Hunter-Mistral's output is a
   **character-for-character reproduction** of the reference rule, including selection names; and the
   baseline's penalty came from dropping a constraint that was **in the prompt's hints**, which measures
   instruction adherence, not detection reasoning.
2. **The judge is a competitor, uncalibrated, with its prompt unpublished and no secondary judge, no
   inter-rater agreement, and no self-preference test.** Being 2nd place means any self-preference bias works
   *against* it, which in one sense strengthens the result — and simultaneously means the only close
   competitor is the arbiter, which makes a 0.29-point gap uninterpretable.
3. **Pre-training contamination is never mentioned once** (verified by E06's full read), although SigmaHQ has
   been public on GitHub since 2017 and the paper makes source-rule-level leakage control one of its four
   declared contributions. The models, *and the judge*, have all plausibly seen the 188 test rules.

Two further things I verified in E06's own numbers. **`Overall` is not the mean of the other six columns** —
the six-dimension means are Sigma-Hunter-Mistral 8.425, `gpt-oss:20b` 8.183, Sigma-Hunter-Phi4 8.00 — so the
headline **8.17 vs 7.88** is a single holistic judge dimension that incorporates neither Syntax nor Field; and
on the six-dimension mean `gpt-oss:20b` **outranks Sigma-Hunter-Phi4**. The choice of aggregate changes the
ranking and is not justified. **And a verifiable internal inconsistency:** §VI states *"Table IV reports the
corresponding valid-judgment count"*; Table IV has 8 columns and no count column, so the effective n per
model is unpublished — which matters most for `qwen3:4b` (Syntax **0.02**, i.e. it rarely produced an
extractable rule) whose semantic scores of 3.29–7.02 are averages over an unknown and probably tiny surviving
subset. **Survivorship bias, unquantified and uncorrectable by the reader.**

**Verdict: nothing in E06 is citable as an effectiveness claim.** The only citable statement is descriptive:
*a 0.29-point difference in one judge's holistic score, n=188, single run, no confidence interval, baselines
on unpinned `:latest` tags, judge also an arm.* Credit where due, and it is real: E06 explicitly refuses the
syntax→semantics inference that dominates this literature, and demonstrates the refusal with data
(`gemma3:4b`: Syntax 7.64, Field **1.07** — well-formed, fields essentially invented). It replaces a weak
proxy with a better one. It does not reach operational validity, and it says so.

### F-19 · HIGH · `[SUBSTANCE]` — E02's reproducibility promise exceeds its delivery by a wide margin, and independent verification is foreclosed by the party with the commercial interest

*(Numbered out of sequence: findings are grouped by severity, and this one is referenced throughout as F-19.)*

The paper's §11 states: *"All 26 campaign seeds, procedure labels, chain templates, **simulator code**, flag
extraction pipeline, and evaluation harness are fully deterministic given a (seed, blueprint, timestamp)
triple. **All 859 hunt result JSONs are included in the release**, containing full conversation traces,
per-turn SQL queries and results, flag discovery events, token counts, and costs."* §13 repeats: *"We release
the benchmark environment, campaign data, and all hunt traces."*

What E02 verified by path-existence test: `research/` (where `seed_simulation.py` would be), `tools/`,
`release/` — **none exist and none are generated**; the 859 hunt JSONs are absent; `benchmark/hunts/` and
`outputs/` are runtime-generated and gitignored. One seed of 26 ships. The generator is **proprietary** by
the same section's own admission, three sentences later — so §11 asserts determinism and unavailability in
one paragraph, and the first sentence reads as "released". The flag pipeline (Chainsaw + SigmaHQ + LLM
enrichment) is in neither the repository nor its dependencies.

Two further blockers are structural rather than editorial, and they are the ones that make partial
reproduction impossible too: `n_flags_in_query` and `n_flags_in_submitted` — the two quantities the paper's
most interesting interpretive finding (the "attribution gap": *"Claude Opus 4.6 observes 159 flags on average
but submits only 113"*) is computed from — are **stubs hardwired to 0** in the public environment; and the
public scorer's instance unit `(chain_idx, step_idx)` is not the paper's `(procedure, host, user)`, whose
`host` and `user` keys are absent from `sample_flags.json` entirely. Add the inexpressible severity filter
and the unimplemented relevance filter (F-16) and there is no path from the released artifact to any
published figure.

What a third party *can* do is real and better than most paper artifacts manage: `docker compose` plus one
API key runs the full pipeline on seed 176, produces a hunt JSON, scores it deterministically and emits three
figures. **That verifies the mechanism and no result.** Access to the remaining 25 seeds is by email to
`research@simbian.ai` — which, combined with the structural conflict of interest (a commercial AI-SOC vendor
whose Table 1 awards itself the only 4-of-4 row, and whose headline conclusion is commercially favourable),
means **independent verification of the leaderboard depends on the cooperation of the interested party.**
That does not make the results wrong; it makes them unfalsifiable from outside, which for an instrument is
the more serious property. E02's own formulation is the right one to carry: *"'determinístico' e 'disponível'
não são sinônimos, e um leaderboard não verificável independentemente é uma alegação, não uma medição."*

Contrast worth recording, because it shows the bar is reachable: E02's *scorer* is fully auditable by reading
198 lines, and its *data payload* is a git-tracked static file with an idempotent unpack, so **the only
source of non-determinism in the released portion is the LLM itself.** The reproducibility failure is
entirely about what was withheld, not about how what was shipped was built.

### F-11 · MEDIUM · `[SUBSTANCE]` + `[REPORT RELIABILITY]` — "Solvable in ~5 queries" is config-dependent: extraction is cheap, **emission** is bounded, and E02 does not account for it

E02 §13.3 concludes the benchmark is *"resolvível para coverage ≈1,00 com cerca de cinco queries"*. The
extraction half is sound: `group_concat` over 155,350 rows returns one row, nothing truncates by character,
and 6 of the 11 evaluated models have 1M context windows (Table 4). But reaching coverage 1.00 also requires
**emitting** the timestamps inside `HunterAction`, and that is bounded by two limits E02 documents elsewhere
and does not combine:

- Spare turns for submission = 75-turn cap − 50 queries = **25** (E02 §7.3; `submit_flags` costs a turn even
  though the system prompt says it does not — E02 flags that prompt↔code inconsistency).
- `max_tokens` per request = **4,096** in code, **16,384** suggested in `.env.example`, **32,000** for
  `anthropic/claude-opus-4-7` via `MODEL_COMPLETION_OVERRIDES` (E02 §7.3).

With 51,329 distinct timestamps (E02 §8.3) rendered as 27-character ISO-8601 strings (the format E02 §13.10
quotes from the prompt), total output volume is on the order of 10⁵–10⁶ tokens. **The ratio of tokens per
timestamp is my estimate, not a reported figure**, so I give the shape rather than a number: at the code
default of 4,096 the full dump does not fit in 25 turns by more than an order of magnitude; at 32,000 it
plausibly does. Either way, submitting the ~132 well-chosen timestamps that suffice for coverage 1.00 (E02
§10.1) is trivially emittable — but "well-chosen" presupposes knowing *which*, which is the part no agent
could do without the oracle.

**So the precise claim is:** the benchmark has **no precision-based defence** against mass submission (C-2,
provable), the row cap has **no character-level defence** against bulk extraction (§13.3, provable from
code), and whether the two compose into a one-shot degenerate solution depends on inference configuration
that E02 does not analyse. E02's framing overstates generality; the two component defects are untouched. The
report is also exemplary in declaring that neither exploit was executed and that both derive from code
reading — exactly the right handling of an unverifiable prediction.

### F-12 · MEDIUM · `[SUBSTANCE]` — Variance discipline: run counts differ ~20×, inference parameters are asymmetric, and `temperature` is accepted and intentionally never forwarded

Three facts from E02 that jointly forbid reading the leaderboard as an ordering:

- **Run counts (Table 4):** Qwen3.6 Plus **12**, MiniMax M2.7 **13**, DeepSeek V3.2 28, Claude ×3 **26**
  each, GPT-5 52, Kimi ×2 78, Gemini 3.1 Pro **260**, Gemini 3 Flash **260**. Comparing 0.19 (n=12) with
  0.18 (n=260) as adjacent leaderboard positions is not defensible, and Qwen's reported σ on flags found
  (±2.59%) exceeds its own mean (2.24%).
- **Asymmetric inference overrides:** Opus 4.7 gets `reasoning_effort: high`, adaptive thinking,
  `max_tokens: 32000`, `timeout: 600`; Vertex models get `thinking_level: HIGH`; everyone else gets the
  default. The paper's §8.2 claim of *"an identical system prompt across models"* is true **of the prompt**
  and false of the sampling configuration. (Note the override does not explain the leader: Opus 4.7, with the
  most generous settings, scores 0.36 against Opus 4.6's 0.55 without them.)
- **`temperature` is inert.** `harness.run()` accepts it and, per its own comment, *"intentionally not
  forwarded"*, so `runner_config.json`'s `"temperature": 0.0` does nothing and runs use each provider's
  default sampling. The paper's explanation for variance — *"nondeterministic at temperature > 0"* — names
  the right effect through the wrong mechanism: there was no attempt to fix temperature at all.
  `max_iterations` (80) is accepted and discarded the same way.

Any replication must not assume T=0, and any comparison must equalise n and the inference configuration or
declare that it did not.

### F-13 · MEDIUM · `[SUBSTANCE]` — The stimulus→expected-evidence map is the one irreducible artifact, E03 structurally cannot provide it, and the only published partial instance lives on the detection side

E03's finding is strong and well-evidenced: the authoritative schema (`atomic_red_team/models.py`) is a
Pydantic `StrictModel` with `model_config = ConfigDict(extra="forbid")`; `Technique`, `Atomic`,
`CommandExecutor`, `ManualExecutor` and `Dependency` define 16 fields between them and **none** concerns
evidence, data source, Event ID, sensor or detection logic. The schema is **closed** — the field could not be
added without failing `validate-atomics.yml`. Corroborating absence checks: four YAML files read in full
(1,712 lines) yield exactly 3 top-level and 7 test-level keys and nothing else; repository code search for the
exact phrase `"Event ID"` under `atomics/` returns **3 of 346** files; `sysmon` returns 5. What exists instead
is a prose convention in `description` — *"Upon successful execution, …"*, 85 files — which states the
host-observable outcome ("a scheduled task named `spawn` will exist"), not the log event
(`Microsoft-Windows-TaskScheduler/Operational` 106 and `Security` 4698 with `TaskName=\spawn`). Human-
verifiable, not machine-verifiable, free text in a field with `min_length=1`, validated by nothing.

E03's reasoning about why this is correct rather than deficient is the right analysis and should be carried
forward verbatim in substance: **the expected evidence is a property of the pair (environment, detection), not
of the test** — one test serves N detections across M environments, so ART could not declare it portably even
if it wanted to. The industry resolves it by attaching evidence to the **detection**: D05 carries
`atomic_guid` **and** `data_source: [Sysmon EventID 1, Windows Event Log Security 4688, CrowdStrike
ProcessRollup2]` on the detection, with `AtomicGuidEnum` holding **1,811** closed-enum GUIDs. That is the only
published partial instance of the map in this corpus, and it is reusable as a starting point.

Three caveats on reusing it, two of which are mine. The enum is **Splunk-shaped** — `data_source` strings are
free-text product+ID labels, not a schema; the telemetry review's TR1 records that a telemetry prerequisite in
this corpus is *"an assertion by the content author, validated against nothing"*, and D05's `data_source` is
in dispute on exactly that axis. And the mapping direction is detection→test, so it covers only the atomics
that Splunk chose to test — it is a partial map by construction, with unmeasured coverage of ART's 1,878
tests.

### F-14 · MEDIUM · `[SUBSTANCE]` — The two-loop pattern (E04) and the three-valued verdict (E03 requirement / E05 implementation) are the corpus's two transferable eval mechanisms, and one of them is intra-author

**Two loops (E04 §14.1).** The expensive loop provisions a cloud lab, runs ART, captures telemetry; the cheap
loop replays a **frozen dataset** through HEC and asserts. The expensive loop runs once per artifact; the
cheap loop runs on every commit. This is what makes testing thousands of detections per PR viable, and it is
the architectural reason D05 can hold 95.4% behavioural coverage. E04's evidence that Splunk genuinely
operates this way is a production detection at `version: 10` with `modification_date: '2026-10-02'` whose
`tests[].attack_data[].data` points at a versioned `.log` — a detection maintained for five years against a
frozen fixture.

Where it is fragile, and E04 is right on all four: the round-trip has a **manual gap on the critical path**
(the only export returns `events: List[str]` = `_raw` only, while `bin/dataset_schema.json` requires `name`,
`path`, `source`, `sourcetype` per dataset plus `author`/`id`/`date`/`description`/`environment` at the root
— so `source`, `sourcetype`, the file itself and all metadata are lost, and the validator lives in a third
repository); **datasets freeze the environment, not just the attack** (a `.log` captured under Sysmon 13 tests
against the 2021 schema and can pass CI while failing in production under Sysmon 15, and nothing versions the
instrumentation with the dataset); it **measures recall only**; and the oracle is *"the search returns ≥1
result"*, not "returns the right event with the right fields", so an over-broad detection passes. That last
point is the eval-side twin of D01's `match_count: 1` proving non-vacuity rather than coverage.

**Three-valued verdict.** E03 §10.3 formulates the requirement — *"Um teste cujo `prereq_command` falhou não é
'detecção falhou'; é 'teste não rodou'. Confundir os dois contamina qualquer métrica"* — and E05 §8.5c
implements it: `report()` emits `skipped_abilities`, where `get_skipped_abilities_by_agent()` returns
`ability_id` **plus `reason_id`**, with precedence when several reasons apply. This is negative coverage with
a cause, and it is the cleanest small mechanism in the eval corpus.

**But E03 and E05 are both agent 14.** Per `07-research-coverage.md` rule 1, the requirement↔implementation
match is **single-source, not corroboration**, and the catalog already records this with a citation correction
I independently confirm: `skipped_abilities` is in **E05 §8.5c**, not E03. Worth noting for confidence
calibration: the mechanism itself is a `[FATO]` code quote, so the *existence* claim is solid; what is
single-source is the *judgement* that it answers the requirement.

### F-15 · MEDIUM · `[SUBSTANCE]` — E05 is non-deterministic by design; using it for regression means disabling the capability that distinguishes it

E05's distinctive asset is emergent chaining: `requirements` as fact relations, `parsers` extracting facts
from output, a `Planner` choosing at each step, and `PlanningService` discarding links with unresolved
variables or unsatisfied requirements — so lateral movement becomes executable only after discovery learned
`(remote.host.fqdn) -[has_admin]-> (domain.user.name)`. Its evidence output is correspondingly the richest in
the corpus and it is **native, not opt-in**: `operation_<id>.json` per link with `command` **and**
`plaintext_command`, three server timestamps plus `agent_reported_time` (which permits clock-skew detection
against the SIEM), `pid`, `platform`, `executor`, `attack_metadata`, and discarded links excluded.

The eval consequence E05 draws is the correct one and is a general design rule: **running the same operation
twice can execute different things.** For regression testing that is hostile, and the mitigation — the
`atomic` planner with fixed `atomic_ordering` and a fixed fact source — *turns off the planner*, i.e. the
thing that made it worth using. So the fit is **programme-coverage evaluation** ("does our stack detect this
chain of TTPs?"), not **rule regression** ("does rule R still fire?"); for the latter, ART's determinism plus
E04's frozen dataset is structurally superior. E05 also notes a content-validation gap that matters for any
eval built on it: because the ability schema uses `unknown = ma.EXCLUDE`, a mistyped trait or a requirement
pointing at a nonexistent parser is **not statically detectable** and manifests as an ability that silently
never executes — a silent false negative in the stimulus itself, mitigated only by a manual smoke profile
whose instruction is literally *"Observe outputs to verify."*

### F-16 · LOW · `[SUBSTANCE]` — Four small E02 defects that each break a specific eval guarantee

- **`reasoning` is mandatory, validated non-empty, and never persisted.** `per_turn` stores tool, duration,
  outcome, `new_timestamps`, tokens and cost — not the reasoning, which lives only in in-process `history`.
  So it is **impossible to audit why** an agent submitted a timestamp, which is precisely the information
  needed to separate luck from reasoning and to investigate the attribution gap the paper headlines.
- **Unparseable timestamps vanish silently.** `_canon_set` drops `None` with no count, no warning, no
  `n_unparseable` in the returned dict. A model whose output formatting is systematically invalid scores 0.00
  **indistinguishably** from one that found nothing.
- **The canonical timestamp column is never declared.** The prompt admits *"There may be multiple timestamp
  columns"*; the oracle uses `TimeCreated` (verified: all 3,769 flag values match some `TimeCreated`). A model
  that correctly identifies the event and submits its `EventTime` or `EventReceivedTime` scores **zero**. The
  score therefore mixes **transcription fidelity** with **hunting capability**, and models differ
  systematically in propensity to reformat. The strictness itself is well-defended by the authors (coarse
  windowing must not earn partial credit) — the defect is the undeclared column, not the precision.
- **Two scorer bugs, both currently harmless, both latent.** `n_new_submitted` and `queries_used` are read by
  `scorer.py` and **never emitted** by `harness.py` (which emits `new_timestamps`), so the per-turn trace is
  all zeros — mitigated only because `make_plots.py` reads the correct field. And the `relevance ∈ {1,2}`
  filter is in the docstring and in a comment and **not in the code**; impact on this sample is nil (measured
  distribution `{1: 3414, 2: 498}`, zero relevance-3) and non-nil on any seed containing incidental flags,
  where the public scorer would inflate the denominator relative to the internal one. Neither is caught by the
  test suite, because all three scorer tests pass `"per_turn": []`.

### F-17 · LOW · `[REPORT RELIABILITY]` — Minor numeric slips and one intra-author framing error in E02; none changes a conclusion

E02 is the most carefully evidenced report I read, and these are recorded for completeness, not as doubts.

- **45.5% vs 45.3%.** §1.2 item 8 gives 45.5%; §8.4 and §13.4 give 45.3%. 33,411/73,735 = **45.31%**, so
  45.3% is right — and **45.5% is the figure that propagated into the catalog**.
- **Host-group subtotals do not close exactly.** The 16-host table sums to 155,350 exactly and the three group
  row-counts (103,973 + 32,318 + 19,059) also sum to 155,350 exactly — both verified. But flagged subtotals do
  not: summing the table's `mordor.local` hosts gives 79 against the group table's 94, and the `ridgelinecap`
  hosts give 7,012 against 7,018. Probable cause is a top-16 listing against substring-matched grouping.
  P(flagged) moves in the fourth decimal; the 14× negative-correlation conclusion is unaffected.
- **One intra-author framing error.** §13.6 introduces E01's `TA0040` measurement with *"Corroborando:"*. E01
  and E02 are **the same author (agent 13)**. Per `07-research-coverage.md` rule 1 this is one reading
  expressed twice, not corroboration. The underlying measurement (`grep -rl TA0040` over 113 metadata → no
  file) is a solid `[FATO]`; only the word is wrong. Note that the E01↔E02 relationship is load-bearing for
  the corpus's most quoted claim — "the label E01 says is absent was built in E02" — and it is **not**
  independent evidence.

### F-18 · INFORMATIONAL · `[SUBSTANCE]` — The three positive patterns worth taking, independent of every verdict above

1. **Ground-truth separation: blind environment + post-hoc deterministic scorer (E02 Pattern 1).** The oracle
   lives in a separate file, loaded by a separate process, at a separate moment; the environment holds no
   reference to it and the flag-related `info` fields are hardwired to `0`/`[]`. Leakage is **structurally
   impossible**, not avoided by discipline. Corollary benefit E02 names: because scoring is detached, an $18
   run can be re-scored with new metrics in milliseconds, and `make_plots` re-calls `score_hunt` per turn to
   derive the time curve. This is the best single eval-design decision in the corpus and is domain-independent.
2. **Source-entity-level anti-leakage split before template expansion (E06 P1).** Partition the **source
   entities**, then expand; every derived example inherits its parent's partition (3,635 rules → 80/10/10 →
   then 7,663 examples, yielding 6,130/766/767 — note the example-level splits are *not* exactly 80/10/10,
   the expected signature of partitioning by entity). Costs nothing, kills the commonest inflationary leak,
   and generalises to any derived dataset. E06's own declared limits are the right ones: it does not handle
   near-duplicate variants (similarity-aware splitting left as future work) and it does **not** touch
   pre-training contamination.
3. **Execution ground truth in the same collection pipeline as the telemetry under test** (E03 §7.2 / E05
   §8.5). ART's `WinEvent-ExecutionLogger` writes Event ID 3001 with technique, test number, GUID, hostname,
   user, PID and exit code into a dedicated Windows event log, so the SIEM receives *"test T1053.005-2 ran at
   14:03:12 with PID 4812"* on the same path as the events it produced — which makes the correlation window
   and test↔event attribution solvable **without** an external orchestrator holding state. ART's ATTiRe JSON
   logger is the portable equivalent. E03's caveat is important: the logged `ProcessId` is the executor's, not
   necessarily the malicious child's, so PID correlation needs care; and timestamps are second-precision while
   SIEM indexing may lag minutes.

---

## Ground-truth capability matrix

What each reference **can** and **cannot** measure. Every "can" is a claim the artifact licenses; every
"cannot" is a claim it does not, regardless of how often it is made.

| Ref | Unit of ground truth | Oracle provenance | ✅ Can measure | ❌ Cannot measure | Base of the verdict |
|---|---|---|---|---|---|
| **E01** Security-Datasets | **Dataset → technique.** `attack_mappings[].{technique, sub-technique, tactics[]}`, 176 mappings over 113 metadata, 100% consistent in all three sub-keys | Human declaration at capture time; `adversary_view` console transcript as intent documentation | "A detection fired / did not fire for the declared technique", over 113 cases / 75 technique(.sub) keys / 52 parents / 12 tactics. ATT&CK coverage of a ruleset by aggregation. Field discovery per technique. Detection **robustness** across the 7 LSASS variants of one objective. Allowed/blocked discrimination on the one `covenant_dcom_executeexcel4macro_{allowed,blocked}` pair. Latency/cost (platform properties) | **Event-level precision, recall, F1, ROC, FP rate** — no denominator exists. Benign FP rate — no benign corpus, no negative label. Alert volume → production. Anything about Impact (`TA0040` absent) or Reconnaissance; near-anything about Initial Access (3 mappings); Linux (3 datasets, one of 12 lines), cloud (3), macOS/GCP/container (0) | `grep` for label fields over **all 113** metadata (only hits are `Mandatory Label` inside Mimikatz console output); exhaustive key analysis of **1 of 206** zips (2,067 records, 162 keys, `tags` = `["mordorDataset"]` in 2067/2067); issue #67 "Labeled dataset for apt29" open 17 months, 0 comments; README's "labeled … data" claim unsupported by the data. **The data-side leg is n=1 and E01 says so**; the metadata-side leg is exhaustive |
| **E02** Cyber Defense Benchmark | **Timestamp string.** `flags[]` keys exhaustively `chain_idx, narrative_steps, relevance, step_idx, value`; 3,912 flags / **3,769 distinct timestamps** / 3 chains / 18 steps / 9 declared tactics, over 155,350 records | **Hybrid, partly LLM.** Chainsaw × SigmaHQ hits, then LLM "consequence enrichment"; **45.3%** of provenance tags LLM-inferred; `relevance` + `narrative_steps` LLM-assigned for all flags. Annotator model/prompt/validation **undisclosed**. Pipeline **not distributed** | A **step-level recall proxy** (`coverage_score_per_run`) over narrative steps, normalised for flag density; raw timestamp recall (`flags_pct_detected`); per-tactic blindness **against the simulator's step labels** (not the paper's tactic set); `cost_usd`; `turns`; categorical `outcome`; whether a model's SQL errors out (5 errors/turn ends the run) | **Event identity** (2.30 log rows per flag timestamp ⇒ credit by collision). **Precision / F1 / any over-submission penalty** (C-2, provable). **Invention** — no negative scenario. Hypothesis quality (`reasoning` never persisted). Technique-level anything (no technique in flags). Severity-filtered anything (no severity field). Tool-call correctness. SQL semantic correctness. Latency (recorded, never scored). **Agent or harness capability** — the harness is fixed and is part of the instrument |
| **E03** Atomic Red Team | **None for detection.** 1,878 stimuli keyed by `auto_generated_guid`; `Invoke-AtomicRedTeam` adds **execution** ground truth (ATTiRe JSON / Event ID 3001) | Human-authored procedure; schema-enforced by CI | That a stimulus **ran**, when, with what PID and exit code; that prerequisites were met or why not (`FailureReasons`); schema conformance of its own content (`StrictModel` + `validate-atomics.yml`) | **Whether any detection fired.** No assertion, no expected result, no SIEM connector, no semantic exit code. And **expected evidence cannot be added**: `extra="forbid"`, 16 fields, none about evidence (F-13) | `atomic_red_team/models.py`; 4 YAMLs read in full (1,712 ln) → 3 + 7 keys and nothing else; code search `"Event ID"` → **3 of 346** files |
| **E04** Attack Range | **None itself.** Supplies the lab; the oracle lives in `splunk/security_content` (`tests[].attack_data[]` + `expected_results`) and the fixtures in `splunk/attack_data` | Human-authored detection + human-captured dataset | Infrastructure provisioning; telemetry generation into Splunk. Via the **other two repos**: "this detection returns ≥1 result on this frozen dataset" | Anything on its own — no detections, no assertions, no `dump`, no `replay` (CLI is `build \| destroy \| simulate \| apply-role \| share`). **Precision** (recall-only oracle). Whether the right event matched (≥1 result passes an over-broad search). Robustness to sensor drift (datasets freeze the environment too) | `attack_range.py::main()`; `api/models.py::SplunkExportResponse`; `bin/dataset_schema.json`; `attack_data/` containing only `.gitkeep` |
| **E05** CALDERA | **Execution ground truth, native and richest.** `operation_<id>.json` per link: `command` + `plaintext_command`, 3 server timestamps + `agent_reported_time`, `pid`, `platform`, `executor`, `attack_metadata`; `skipped_abilities` with `reason_id` | Emergent from the fact graph; the planner decides at runtime | That a step ran, exactly what command, under what obfuscation, when (with clock-skew detection), and — uniquely — **why a step did not run**. Causally chained multi-stage stimulus. Detection robustness to obfuscation (per-operation obfuscators, executor `variations`, `data_encoders`). C2 telemetry across 9 contact channels | **Whether a detection fired** (no SIEM connector, no assertion, no oracle in core). **Reproducible regression** — same operation, different execution (F-15). Benign/FP rate (`human` plugin UNVERIFIED). Content correctness statically (`unknown = ma.EXCLUDE` ⇒ silent never-executing abilities) | `app/objects/c_operation.py` (`write_event_logs_to_disk`, `_convert_link_to_event_log` quoted in full); 478 paths with zero detections |
| **E06** Sigma-Hunter | **Reference rule + curated field dictionary + judge opinion.** 188 held-out rule-generation examples from a 767-example test partition | SigmaHQ reference rules; `gpt-oss:20b` as judge (**also the #2 arm**); author-curated field dictionary over 10 telemetry categories | Presence and non-emptiness of 5 structural fields; plausibility of field names against a generic dictionary; **reference alignment** per one contaminated local judge, on 5 named dimensions | **Sigma validity** (no pySigma/sigma-cli/spec check — F-10). **Convertibility** to any backend. Whether a rule fires; FP rate; FN rate; evasion; query performance. Human expert agreement. Statistical significance of its own headline. The effective n per model (promised in §VI, absent from Table IV). **Threat hunting** — 5 of 7 trained task types, including hunting guidance, ATT&CK mapping and FP analysis, were never evaluated | Full read of the v1 HTML; Tables I–V verbatim; absences verified by exhaustive read (the word "contamination" never appears) |
| **D05** security_content | **Frozen attack-data fixture + expected result count.** `tests[].attack_data[]` + `expected_results` (default 1, min 0) | Human-authored detection + human-captured dataset, under 11 JSON Schemas with `additionalProperties: false` and closed enums generated from the repo (StoryEnum 362, AtomicGuidEnum 1,811, ATT&CK 858, AllContentEnum 3,192) | "This SPL returns ≥ `expected_results` after HEC replay of this real attack data, in a `splunk/splunk:latest` container, in CI, with `sys.exit(1)` on any failure" — **2,085 of 2,186 = 95.4%**. `expected_results: 0` expresses a negative test **in the same mechanism** | **Precision.** Whether the right event matched. **How many negative tests actually exist** — unmeasured (C-5). Transitive regression (`--mode CHANGED` leaves untouched-but-affected detections outside the PR gate). Real-world FP rate (`known_false_positives` is author prose) | `schemas/EventBasedDetection.schema.json` `$defs.UnitTest`; `format_test_results.py` quoted verbatim; `contentctl-ng` itself closed-source ⇒ replay internals `[INFERÊNCIA]` |
| **D01** SigmaHQ | **EVTX sample + `match_count`** (positive) and **7 clean-OS baselines + `known-FPs.csv`** (negative) | Human-authored, schema-pinned at tag `v2.1.0` | "This rule matched ≥ `match_count` events in this EVTX" for **470 of 3,431** `test`/`stable` rules = **13.7%**; "this rule produced no unexplained match on 7 clean Windows baselines" for non-`low` rules | **86.3% of `test`/`stable` rules have never matched an event in CI** — the gate is documented as mandatory and CI passes `--ignore-validation`, degrading it to a warning. Recall (`match_count: 1` proves non-vacuity). FP for non-Windows (734 rules, no FP test at all). **FP for the hunting subset** — `matchgrep.sh` discards `RuleLevel: low` first, and 56 of 140 hunting rules are `low` | `regression_data/README.md` vs the CI invocation; `tests/regression_tests_runner.py:647,668-677`; all 473 `regression_tests_info` entries are `name: Positive Detection Test` |

**One sentence to carry literally** (E01 §18, and it is the most reusable finding in my scope): Security-
Datasets supplies *"metade do que é necessário, e é a metade mais difícil de fabricar"* — real adversary
telemetry with auditable provenance and structured ATT&CK mapping — and **zero** of the other half, the
event-level oracle. Whoever wants the event level must **fabricate** it, and then the quality of the
evaluation is the quality of the fabricator, not of the corpus. E02 is the corpus's one worked example of
paying that price, and F-7/F-8 are the bill.

---

## Metric-soundness assessment

### Verifying E02's reasoning internally, step by step

My mandate asks whether E02's gamification argument is internally coherent. Taken claim by claim:

| E02 claim | Status after my check | Basis |
|---|---|---|
| `submitted_count` is computed and never used in any score or plot | **Confirmed, and strengthened.** Not merely unused — the algorithm is **monotone non-decreasing** in `submitted`, so no precision term can exist without changing the function (C-2) | The transcribed algorithm; `submitted` appears only as the right operand of `in` |
| No cap on `submitted_timestamps` | **Confirmed** | `Optional[List[str]]` with no `max_length`/`max_items`; stub accepts any list |
| Mass-dumping would score 1.00 | **Confirmed in the limit, over-general in practice.** Monotonicity guarantees a superset of the flag values scores 1.00; emission is bounded by `max_tokens` × 25 spare turns, so feasibility is config-dependent (F-11) | §7.3 limits table + §8.3 distinct-timestamp count |
| "The repo's own test proves it" | **Partly.** `test_scorer_zero_and_full` proves the scorer returns 1.00 for *exactly* the flag values — it does **not** test flags-plus-noise. The no-penalty property comes from the algorithm, not from that test. The test does prove the ceiling is reachable, and that all three scorer tests pass `"per_turn": []`, so the §10.4 bugs survive the suite | §5.9, §10.4 |
| `DEFAULT_OBS_LEN` defined, never applied ⇒ `group_concat` exfiltrates the table | **Confirmed.** `results[:row_limit]` then unbounded `json.dumps`; `_format_observation` concatenates without truncating; the space is declarative and `step()` validates nothing. One row can carry 53,324 timestamps | §5.1, §8.2, §13.3 |
| Solvable in ~5 queries | **Extraction yes; end-to-end config-dependent** (F-11) | — |
| "Stays informative only because no model tried" | **Confirmed as stated, and it is the sharpest sentence in the report.** The paper's own §9.5 trace shows models discovered aggregation (`COUNT`, `GROUP BY`) and did not push it to string aggregation. The restraint is an alignment artifact; the instrument does not produce it | §6, §13.3 |

**Verdict: the reasoning is internally coherent**, with one framing defect (the misnamed structural ceiling,
F-6) and one scope defect (exploit generality, F-11). The two defects are in the *packaging* of the argument,
not its substance. E02's handling of its own epistemics is exemplary: both exploits are explicitly marked as
derived from code reading rather than execution, and the limitation section says so again.

### Consequence for citing any E02 number

**No E02 result number is citable as a measurement.** Five independent reasons, each sufficient:

1. **No precision term, provably** (C-2) ⇒ the ordering may measure conservatism as much as capability.
2. **Denominator unpublished and conditional** (F-6) ⇒ `4.48%` / `3.8%` invite "96% incompetent" when the
   defensible reading is "the agent could not name more events than it could see, under a cap the instrument
   did not enforce".
3. **The oracle is partly LLM-generated in the metric-defining fields, with the annotator undisclosed** (F-8)
   ⇒ the measurement's reference frame is unknown.
4. **Nothing is reproducible** (F-19) ⇒ 1/26 seeds, proprietary generator, undistributed flag pipeline, the
   promised 859 traces absent, two headline metrics hardwired to 0, and a **different instance unit**.
5. **The per-tactic table's pass criterion is undefined and its tactic attribution unavailable** (C-3, C-4) ⇒
   the headline conclusion is unreadable, not merely unverified.

**What *is* citable, with provenance attached:**

- **Exact counts from parsing the released artifact** — these are measurements of the artifact, and I verified
  the ones I could: 155,350 records; 51,329 distinct timestamps; 3,912 flags / 3,769 distinct values; 3 chains
  / 18 steps / 16 non-empty buckets; bucket `(0,4)` = 2,763 flags (70.6%) for 7 of 114 coverable narrative
  steps; `relevance` distribution `{1: 3414, 2: 498}`; 8,658 flagged rows (5.57%); 487 schema fields + `id` +
  `raw_json`; 11 channels; 16 hostnames summing exactly to 155,350; 19,059 `mordor.local` records (12.3%);
  P(flagged | `mordor.local`) = 0.0049 vs 0.0675. **Cite as: E02 §8.3–8.5, measured from `sample.zip`.**
- **Transcriptions of the PDF**, always with version **and** table — *"Claude Opus 4.6: Coverage Score
  0.55 ± 0.05, flags found 4.48% ± 1.40% (arXiv 2604.19533**v3**, Table 5)"* — and never from the arXiv
  metadata abstract, which carries **v1/v2** numbers (86 sub-techniques, 12 tactics, *"3.8% of malicious
  events"*, *"clears this bar on 5 of 13"*) that **do not exist in the current version**. Anyone citing "3.8%"
  or "5 of 13" is citing a withdrawn abstract.
- **Structural facts about the instrument** — unit of evaluation is the model in a fixed harness; SQLite
  `:memory:`, single `logs` table; three actions; 50 queries / 75 turns; ground truth structurally invisible
  to the agent; deterministic no-LLM scorer.

### The soundness scorecard, across all eight references

| Property a sound eval needs | E01 | E02 | E03 | E04 | E05 | E06 | D05 | D01 |
|---|---|---|---|---|---|---|---|---|
| Ground truth at the claim's granularity | ✗ (file-level only) | ✗ (timestamp vs "event") | n/a | ◐ (fixture-level) | ✗ (execution only) | ✗ (reference text) | ◐ (fixture-level) | ◐ (fixture-level) |
| Paired precision + recall | ✗ | ✗ (both terms computed, never divided) | n/a | ✗ | n/a | ✗ | ✗ | ✗ |
| Negative control | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ | ◐ mechanism, count unmeasured | ◐ global, exempts `low` |
| Declared + **enforced** observation budget | n/a | ✗ declared, unenforced | n/a | n/a | n/a | n/a | n/a | n/a |
| Structural ceiling published | n/a | ✗ | n/a | n/a | n/a | ✗ | n/a | n/a |
| Deterministic scorer | n/a | ✓ **best in corpus** | n/a | ✓ | n/a | ✗ LLM judge | ✓ | ✓ |
| Oracle auditable by a third party | ✓ | ✗ pipeline undistributed | ✓ | ✓ | ✓ | ✗ nothing released | ✓ | ✓ |
| Variance / CI / n equalised | n/a | ✗ (n 12–260, T inert) | n/a | n/a | n/a | ✗ (single run, no CI) | n/a | n/a |
| Cost / latency accounted | n/a | ✓ cost+turns (latency recorded, unscored) | ✗ | ◐ cost is cloud spend | ✗ | ✗ | ✗ | ✗ |
| Three-valued verdict | ✗ | ✗ | ✗ requirement stated | ✗ | ✓ `skipped_abilities` | ✗ | ◐ `ExperimentalTest` excluded from CI with mandatory justification | ✗ |
| Contamination controlled | ✗ | ◐ designed, incomplete, untested | ✗ | ✗ | ✗ | ✗ internal split only | ✗ | ✗ |
| Ground truth unreachable by the subject | n/a | ✓ **structurally** | n/a | ✓ | n/a | ✗ reference in judge prompt | ✓ | ✓ |

✓ present · ◐ partial · ✗ absent · n/a not applicable to the category (**R2: never compare across categories**
— a dataset and a benchmark are not graded on the same axes; the row says "not applicable", not "fails")

---

## Contamination picture

| Layer | Public since | Reach | Mitigation | Test | Direction |
|---|---|---|---|---|---|
| **E01** OTRF Security-Datasets | **2018** (1,834★, 264 forks, widely mirrored and tutorialised) | The substrate of E02. Lab literals (`theshire.local`, `WORKSTATION5`, `MORDORDC`, `pgustavo`, `nmartha`, `172.18.39.x`) in plain JSON on GitHub for 8 years | `Mordor-Transform.py` exists — **its existence is the admission.** But: blind `df.replace(regex=True)` over the whole frame; no GUID/SID re-anonymisation; shifts only `@timestamp`, leaving ~11 other time fields inconsistent; no audit changelog | **None** | ↑ inflates any model evaluated on raw data. E01 R5: *"usar o corpus cru para avaliar um modelo é metodologicamente inseguro"* |
| **E02** campaign generator | Derived 2026 | 26 campaigns from 106 procedures of the above | **Correctly designed** — and it fixes all seven defects of the original: 12 timestamp fields shifted (not one), seed-derived entity substitution, **8 GUID fields re-anonymised**, flags **co-shifted by the same delta**, audit changelog embedded, byte-identical output per `(seed, blueprint, timestamp)` | **None.** No control campaign on non-public telemetry, no perplexity measure, no canary, no perturbation test. Table 1's "Anti-memorization ✓" is **architectural, not empirical** | ↑ inflates ⇒ the observed 0.10–0.55 are an **optimistic upper bound** |
| **E02** execution of that design | — | **Refuted in part by the shipped sample.** 19,059 records (**12.3%**) still carry `mordor.local`; 26,394 carry un-substituted Mordor-style names; the same host appears under both a synthetic and the original FQDN (`WS-DEN-FIN004.mordor.local` **and** `.ad.ridgelinecap.com`; `WS-MIA-FIN033` in three variants) | — | — | The paper's *"ensures that a model cannot exploit memorized string literals"* is **false for this seed**. But it is a **provenance** leak, not a **label** leak: P(flagged \| `mordor.local`) = 0.0049 vs 0.0675, **14× lower** — a bad place to look for flags. Also a realism defect: 12.3% of logs come from a domain outside the campaign narrative |
| **E02** the irreducible layer | — | **Entity substitution cannot touch event content**, and content is the signal — Empire command lines, `CallTrace` patterns, `ImageLoaded` sequences, `Message` text are preserved **by design** | — | — | A model that memorised *"these three `ProcessAccess` with this `CallTrace` = Mimikatz in Mordor"* needs no hostname. **Substitution defends against identifier memorisation, not pattern memorisation.** No mitigation exists in either artifact |
| **E06** SigmaHQ | **2017** | The **entire** corpus: 3,635 source rules including all 188 test items, almost certainly in the pre-training of Mistral-7B, Phi-4, Llama 4, Qwen 3, Gemma 3 — **and of `gpt-oss:20b`, the judge** | **Internal leakage only** (source-rule-level split before expansion — genuinely good, F-18) | **None.** The word "contamination" never appears | **Ambiguous and that is why it matters.** It helps the *baselines* (they may have memorised the test rules), which makes the fine-tune's win look more impressive; it **invalidates every absolute score**; and it **contaminates the judge**, which scores "alignment with the reference" with prior knowledge of the reference — amplifying reward for literal reproduction, which is exactly the Table V pattern |
| **E03** Atomic Red Team | **2017** (12,663★) | Any eval built on ART inherits the same class | None | None | ↑. E06's P6 names ART explicitly in this category |
| **D01 / D05** | SigmaHQ 2017 / security_content and attack_data public | Same class for any model-facing eval built on them | None | None | ↑ for model evals. **Irrelevant to their own published numbers** — see below |

### Which published numbers survive

**Survive intact — exact counts from parsing a public artifact.** Contamination is a property of *models*,
not of repository statistics, so a count derived by parsing is unaffected: D05's **2,085/2,186 = 95.4%** and
its enum cardinalities; D01's **470/3,431 = 13.7%** and **86.3%**, its 7 baselines, 87-line `known-FPs.csv`,
and 56 of 140 `low` hunting rules; E01's 113 / 176 / 52 / 75 / 12 and `tags` = `["mordorDataset"]` in 2067/2067
(scoped to the one file analysed); E02's dataset statistics listed above; E06's corpus counts (3,635 / 7,663 /
6,130-766-767 / 188 / 84.5% skew). **Cite these.** They are the corpus's only solid quantitative floor.

**Survive as a direction, not a magnitude — E02's qualitative conclusion.** *Zero-shot unguided hunting over
raw telemetry, in a fixed minimal harness, yields little.* Contamination inflates, so low scores **despite**
inflation strengthen the direction. But it is a direction, inseparable from an unenforced observation cap, and
it says nothing about an agent with retrieval, tools, memory, a query library or a hunting playbook — a
configuration the benchmark never ran. E02 draws exactly this line and is right.

**Do not survive — every absolute model score in both papers.** E02's Table 5/6 fail for the five reasons in
the metric-soundness section before contamination is even considered. E06's Table IV fails on the judge, the
single run, the absent CI, the answer-in-the-prompt setup, the unpinned baselines, and the unpublished
effective n; contamination then removes the floor under the absolute values and leaves only the paired
tuned-vs-untuned **deltas** (4.61 → 8.17; 6.82 → 8.03) as partially meaningful, since both sides are equally
contaminated — and even those are confounded by the fact that **no baseline received few-shot examples, format
instruction, or a Sigma schema**, so a large part of the delta is "knowing the output format", which three
prompt examples would substantially supply. E06 does not run that ablation, nor the more informative one:
**remove the detection hints and measure unguided generation.**

**The cheap control nobody ran, and it is the same one in both papers.** Both corpora carry per-artifact
creation dates in git. A **temporal holdout** — evaluate only on artifacts created after the models' cutoffs,
and report the result **beside** the random split — costs a re-run and gives a direct estimate of
contamination: the gap between the two splits *is* the estimate. For E02 the analogous control is a campaign
generated from **non-public** telemetry. For E02 there is a second nearly-free control: `ReplayProjector`
already performs seed-derived substitution, so running the same campaign under two seeds and comparing scores
is a **perturbation test** for literal memorisation at near-zero marginal cost. And the residue in F-9 would
have been caught by a one-line scan of the output for source-corpus literals — a test that should have been
mandatory the moment the paper wrote the word "ensures".

---

## Reproducibility ranking

**The axis has to be stated, because four of the six references publish no result at all.** "Could a third
party reproduce a published result?" is only well-posed for E02 and E06. For the others the analogue is
"could a third party obtain byte-identical inputs and re-derive the same artifact?". I decompose:

**(A)** inputs byte-identically re-obtainable · **(B)** the published measurement re-runnable ·
**(C)** is there a published number to reproduce at all · **(D)** is the oracle auditable.

| Rank | Ref | A inputs | B measurement | C number exists | D oracle | Verdict |
|---|---|---|---|---|---|---|
| **1** | **E01** | **✓ strongest in corpus.** Static zips versioned in git; an experiment run today and in 2029 consumes byte-identical input — *"mais do que a maioria dos benchmarks oferece"* | n/a | **No** | ✓ metadata is the oracle, human-readable, in git | **Inputs maximally reproducible; nothing to reproduce.** Caveats: no checksums; `files[].link` are absolute URLs and **4 of 7 Log4Shell links already 404** on directory casing, with the true link-rot rate across 183 entries **unknown** (9 tested); the only official loader has been broken since 2021 (`.tar.gz` glob vs `.zip` distribution) with the fix PR open since 2022, and the 141 generated notebooks do not execute (unquoted URL ⇒ `SyntaxError`; removed `pandas.io.json` API) — so every serious consumer writes their own loader |
| **2** | **E03** | **✓** 1,878 stimuli versioned, schema-validated in CI, `auto_generated_guid` as a stable primary key, three-phase prereq/execute/cleanup making runs idempotent and reversible | ◐ the stimulus re-runs deterministically; the **host** does not (sensor version, Sysmon config XML, EDR all change what telemetry appears) | **No** | ✓ content is the artifact | **Highest stimulus determinism.** Risk: the official executor `invoke-atomicredteam` has been **~13 months without a commit** while content is active — adopters inherit a stagnant runner |
| **3** | **E02** | ◐ **1 of 26 seeds.** `sample.zip` is git-tracked and `ensure_unpacked` is idempotent, so that one seed is byte-stable | ◐ **mechanism yes, numbers no.** `docker compose` + one API key runs end-to-end and `scorer.py` is deterministic — genuinely more than most paper artifacts reach. But: generator **proprietary** (§11); flag pipeline (Chainsaw/Sigma/LLM) not in the repo or its dependencies; `research/`, `tools/`, `release/` and the **859 hunt JSONs the paper says are "included in the release"** do not exist; `n_flags_in_query` and `n_flags_in_submitted` — the two metrics the attribution-gap finding is built on — are **stubs returning 0**; the instance unit differs (`chain,step` vs `procedure,host,user`, with `host`/`user` absent from the flags file); the severity filter is inexpressible and the relevance filter unimplemented | **Yes** | ✗ **not auditable** | **A demonstration artifact, not a reproduction artifact.** A third party can verify the mechanism runs and **cannot verify any published number.** Access to the full data is mediated by email to a **commercially interested** vendor whose central conclusion is commercially favourable. Note the paper's own §11 contradiction: *"All 26 campaign seeds … simulator code, flag extraction pipeline … are fully deterministic"* three sentences before *"The campaign generator pipeline is proprietary"* — **deterministic ≠ available**, and the first sentence reads as "released" |
| **4** | **E05** | ✓ Apache-2.0, fully open, installable, no cloud spend | ✗ **non-deterministic by design** — the planner decides at runtime, beacon timing and which agent answers first both matter; the same operation twice executes different things. Determinism requires the `atomic` planner with fixed ordering and a fixed fact source, i.e. **switching off the capability** | **No** | ✓ event log is the oracle and it is native | **Code maximally available; results inherently irreproducible.** Plus: last release **5.3.0, 2025-04-24** (~18 months), 2026 commits mostly dependabot/ASF config, and the repository **moved owner** (`mitre/caldera` → 301 → `apache/caldera`, incubating, *"yet to be fully endorsed by the ASF"*) |
| **5** | **E04** | ✗ **cloud-only** — the local/Vagrant provider is gone (`python-vagrant==1.0.0` pinned with no consumer), so there is no zero-spend mode; and provisioning is **externalised to third-party Ansible Galaxy roles** (`P4T12ICK.ludus_ar_*`) that are **not in the repository** and were not auditable | ✗ the export→dataset round-trip drops `source`, `sourcetype`, the file and all metadata; **4 manual steps** on the critical path; the validator lives in another repo | **No** | ✓ **via `splunk/attack_data`** — and that is the reproducible part: a frozen `.log` in git, path carrying provenance (`.../T1003.002/atomic_red_team/windows-sysmon.log`) | **The infrastructure is the least reproducible thing and the frozen dataset is the most.** Which is precisely E04's own best insight (F-14): depend on the **artifact**, not the generator |
| **6** | **E06** | ✗ **nothing** | ✗ **nothing** | **Yes** | ✗ **nothing** | **Zero.** No code, no QAR dataset, no LoRA adapters, no GGUF, no judge prompt, no curated field dictionary, **no SigmaHQ commit SHA** (so the corpus is not even reconstitutible), baselines on moving `:latest` tags (so the comparison is not reproducible **or auditable even in principle**, and decays with time), and **Phi-4's version, size and hyperparameters are never reported** although half the headline rests on it. The paper describes itself as *"a reproducible pipeline"*. Worst in corpus, and it publishes numbers |

**Ordering note.** On "could you reproduce a published result", E02 is the best of the two that have one and
E06 the worst of all six. On "could you obtain the inputs", the order is E01 > E03 > E05 > E02 > E04 > E06.
The single rank above weights (C) first — a reference that publishes a number carries a reproducibility
obligation that a dataset does not — then (B), then (A). Under a different weighting E04 and E05 swap, and
E02 falls below E05. I flag the sensitivity rather than hide it.

---

## Minimum sound eval design for agentic hunting

Synthesised from what this corpus gets wrong, with every element tied to the specific failure that motivates
it, and tagged **CHEAP** (hours to days, no new data) or **EXPENSIVE** (new data, new capture, or recurring
human labour). This is a design, not a recommendation about the baseline project.

### 1 · Unit of evaluation — declare it, and make it the thing the claim is about · **CHEAP**

E02's unit is **the model inside a fixed harness**: `models.txt` holds model strings, outputs are keyed
`seed_{seed}_model_{slug}_rollout_{r}`, everything groups by model, and the README says *"The benchmark is a
thin wrapper … replace `benchmark/harness.py`"*. So a low score cannot distinguish "this model cannot hunt"
from "this scaffolding does not extract the model's capability". For **agentic** hunting the interesting claim
lives in the harness, so the unit must be the whole configuration — `(model, harness, tools, prompt, budget)`
— with the model as **one factor among several**. Declaring the unit is free. Running the factorial ablation
over harness factors is **EXPENSIVE** and is the only thing that could ever support "decomposition helps" —
which per the harness review's R5 **nothing in this corpus supports** (0/11 execution evals; B03 built the
single-vs-multi comparison and never ran it).

Corollary, free: record alongside each run whether the harness was the instrument or the subject. E02 is
*capable* of evaluating agents and, **as published, measures models.** Conflating the two is the single
easiest error for a downstream phase to make.

### 2 · Ground-truth granularity — must equal the claim's granularity · **CHEAP**

If the claim is "found the malicious **events**", the oracle must key on **event identity**: record index, or
`(Channel, EventID, record-index)`, or a content hash — not a timestamp. E02 **had** that precision (Chainsaw
produces exactly `(EventID, Channel, record-index)`) and discarded it, buying credit-by-collision at 2.30 rows
per flag timestamp. Preserving the key the upstream tool already emits costs nothing. Keep the timestamp too,
as a weaker secondary metric, and **report the two separately** so nobody reads one as the other.

Also free, and E02's omission is instructive: **carry each flag's provenance into the shipped artifact.** The
internal pipeline has five provenance tags (`sigma_code`, `sigma`, `consequent_sigma`, `consequent_procedure`,
`procedure`) plus rule identifier and severity; the public file has none (C-4). With provenance a consumer can
score against the **deterministic subset only** (`sigma_code` + `sigma` + `procedure` = 40,324 of 73,735) and
treat the LLM-derived 45.3% as a separate, clearly-labelled measurement. Without it, the two are fused and
neither can be isolated. **This is the cheapest single fix available to E02 and it would restore a defensible
core metric.**

### 3 · Paired precision and recall, always, plus submission cardinality · **CHEAP**

Never publish a recall figure without the precision beside it. In E02 the correction is literally one
division: `n_flags_detected / submitted_count`, **both already in the returned dict**. Add an F-score if a
single number is wanted, publish `submitted_count` in the plots, and — belt and braces — impose `max_items` on
the submission proportional to the flag count. Without this, a leaderboard is an instruction to mass-submit,
and the paper's own proposal to RL against this metric (§12) would converge there.

### 4 · Enforce every budget in the dimension it is declared in; publish each metric's ceiling **and whether it binds** · **CHEAP**

Three parts, all arithmetic or a few lines of code:
- **Enforce.** If the budget is "rows observed", count rows **read**, not rows **shown**, and truncate the
  observation by characters or tokens. E02 already defines `DEFAULT_OBS_LEN = 50_000` and never applies it;
  applying it is one line. Otherwise string aggregation lifts the cap and the benchmark silently rewards
  whoever notices (F-6). This is the eval-side instance of the harness review's displayed-but-unenforced limit
  (C3, 6/11) — the same failure mode, one layer up, which is why R1 should be read as covering budgets too.
- **Publish the ceiling.** Maximum attainable value of each metric under the budget, beside each result.
- **Publish whether the ceiling binds.** A cap that an agent can bypass is not a ceiling. E02's two
  statements are both true and only make sense together.

### 5 · Negative controls — three kinds, and the corpus has designs for all three · **MIXED**

- **A clean scenario.** A campaign with **no** malicious activity. Measures invention — the only way to
  detect a system that fabricates evidence. E02 has none, so invention is unmeasurable there (C-5).
  **EXPENSIVE-ish:** one clean capture per environment, then free forever. The marginal cost over an existing
  capture pipeline is low; the design cost is remembering to do it.
- **Near-miss fixtures.** Benign events that *look* like the target. **D07's design is the right one and
  should be copied**: 11 fire/quiet pairs whose *quiet* events are drawn from each rule's **own
  `falsepositives` list** — then never executed. **CHEAP** if a replay harness exists; D07 proves the design
  is free and the execution is what costs.
- **The expression mechanism.** D05's `expected_results: 0`, with the schema docstring naming the
  false-positive case explicitly and CI exiting non-zero on any failure. **CHEAP** — and note C-5: having the
  mechanism is not having the tests. **Report the instance count**, or the mechanism is decoration.

And the negative-control failure to avoid: D01's FP gate discards `RuleLevel: low` before evaluating, so the
content type most in need of FP testing — threat-hunting rules, 56 of 140 being `low` — is **structurally
exempt**. A filter that exempts your hardest cases inverts the gate.

### 6 · Three-valued verdict: PASS / FAIL / NOT-ATTEMPTED · **CHEAP**

E03 formulates the requirement, E05 implements it (`skipped_abilities` + `reason_id` with precedence). A test
whose prerequisite failed is not a detection failure; collapsing them contaminates every downstream metric,
and silently, because the contaminated runs look like ordinary failures. Also carry a fourth state in
practice: INCONCLUSIVE for ingestion-lag timeouts. Note the corpus-wide pattern from the catalog's H6: a
three-valued outcome vocabulary is **asserted by four references and implemented by one**, with B05 the
measured failure (4/4 outcomes beginning "Positive.").

### 7 · The stimulus→expected-evidence map · **EXPENSIVE — and irreducibly so**

This is the one item with no cheap path, and F-13 explains why: the map is a property of **(environment,
detection)**, not of the test, because one test serves N detections across M environments and the expected
evidence depends on sensor, sensor version, config, EDR, and field normalisation. E03 **cannot** supply it
(closed schema, `extra="forbid"`). What exists free as a starting point: D05's `(atomic_guid, data_source)`
pairs over an 1,811-GUID closed enum, with the caveats in F-13 (Splunk-shaped, free-text `data_source`, in
dispute per TR1, partial coverage of ART's 1,878 tests). Budget this as the main cost of any validation
programme and do not let the ATT&CK mapping create the illusion it is done: **"mapped to ATT&CK" does not
imply "mapped to evidence"**, and that is the trap E03 names.

### 8 · Execution ground truth on the same collection path as the telemetry · **CHEAP — already built**

ART's `WinEvent-ExecutionLogger` (Event ID 3001, carrying technique / test number / GUID / hostname / user /
PID / exit code) and ATTiRe JSON logger; CALDERA's native `operation_<id>.json`. Putting "the test ran at T
with PID P" into the SIEM on the same path as the events it produced makes the correlation window and
test↔event attribution solvable **without** an external orchestrator holding state. Two caveats from the
reports: the logged PID is the **executor's**, not necessarily the malicious child's; and logger timestamps are
second-precision while SIEM indexing may lag minutes, so the correlation window needs explicit lag tolerance.
CALDERA's `agent_reported_time` alongside server time is the right extra — it makes clock skew detectable
rather than silently corrupting the window.

### 9 · Cost, latency and token accounting as first-class outputs · **CHEAP**

The harness corpus reports token accounting **0/11** (`tiktoken` in B01's requirements and imported nowhere;
B02 never reads `response.usage`). E02 is the single exception and its design is worth copying wholesale:
per-call `total_tokens` / prompt / completion plus the sub-slices `reasoning_tokens` and
`cached_prompt_tokens`, accumulating `0` when a provider does not report so the trace always holds a number;
`cost_usd` with a tracked `cost_source ∈ {litellm, fallback, none, mixed}` so "free" is distinguishable from
"no price data" (the comment is exactly right: a Fireworks model showing `lm` is suspicious because LiteLLM
does not price Fireworks); and an **ex-ante cost guard** that refuses to run (exit 2) models with unknown
pricing unless explicitly overridden. Latency should be **scored**, not merely recorded — E02 captures
`elapsed_s` and `per_turn[].duration_s` and plots neither.

### 10 · Variance across runs, and a sampling configuration that is actually fixed · **CHEAP**

≥3 rollouts minimum; report σ and a confidence interval; **equalise n across arms** (E02's 12-vs-260 spread
makes adjacent positions unorderable; E06 is single-run, n=188, with no CI for a 0.29-point headline on a
0–10 scale); and **equalise the inference configuration** or declare the asymmetry (E02's per-model overrides
break the comparability its §8.2 claims for the prompt alone). Critically, **verify that the knobs you set are
forwarded**: E02's `temperature: 0.0` is inert because `run()` intentionally does not pass it on, so every
published run used provider-default sampling. A config value that the code discards is worse than no config
value, because it reads as a controlled variable.

### 11 · Deterministic scorer, LLM nowhere in the measurement path — including annotation · **CHEAP, with a disclosure duty**

E02's best decision: 198 lines of set arithmetic and timestamp canonicalisation, zero LLM imports, bit-exact
and auditable by reading. It removes judge drift, self-preference, scoring cost and scoring irreproducibility
in one stroke — and makes re-scoring an $18 run free, which is what lets the per-turn curve exist. **Keep
that, and extend the rule upstream:** if the oracle is LLM-derived, the same epistemics apply to the
annotator. Mandatory disclosure, all four items, all four missing in E02: annotator model, prompt,
temperature/decoding, and human-validated agreement on a sample (with κ or correlation). And E06's judge
rules, three of which it breaks: **the judge must never be one of the evaluated arms**; it must be calibrated
against human ground truth on 50–100 items with agreement reported; its prompt must be published. Add: report
the **effective n** of judged outputs per arm (E06 promises this in §VI and Table IV does not contain it,
leaving `qwen3:4b`'s survivorship bias unquantifiable), run the judge k times and report variance, and prefer
blind pairwise comparison to an absolute scale. Treat any judge score as **triage**, promoting only what then
passes execution against telemetry.

### 12 · Contamination controls · **CHEAP**

Temporal holdout by artifact creation date (git provides it for SigmaHQ, ART, security_content), reported
**beside** the random split — the gap is the estimate. A perturbation/canary test: re-run under a second
substitution seed and see whether the score moves (E01's `Mordor-Transform` and E02's `ReplayProjector` are
the mechanism, so the test is nearly free). Report the evaluated models' training cutoffs — and when they are
undisclosed, **that is itself a finding to report**. And **automate any anti-memorisation guarantee as a
test**: a one-line scan for source-corpus literals in the output would have caught E02's 19,059 `mordor.local`
records before the paper wrote "ensures" (F-9).

### 13 · Ground-truth separation as a structural property · **CHEAP**

Separate file, separate process, separate moment; the environment holds no reference to the oracle and its
flag-related fields are hardwired to `0`/`[]`. E02 achieves this and documents the intent in the docstring and
again in `datasets/README.md`. **One lesson from its execution:** the stubs are honest about returning zero
but their *names* (`set_get_flags_in_submitted`, `_calculate_reward`, `total_flags`) promise behaviour they do
not deliver, and `RunOutcome.TERMINATED` is permanently unreachable because `terminated` is hardwired `False`.
A dehydrated environment should make its dehydration **loud** — raise, or name the stub for what it is — or the
next reader builds on a signal that is structurally zero. That is exactly how the paper's "attribution gap"
became unreproducible.

### 14 · Oracle auditability · **EXPENSIVE for a vendor, and non-negotiable for an eval**

If a third party cannot regenerate or contest the oracle, the eval is an assertion. Even where the generator
is legitimately proprietary IP, shipping the **flag-extraction** step costs the vendor far less and is what
makes the ground truth contestable. Absent that, every number depends on the cooperation of the party whose
commercial interest the conclusion serves — E02's §11 conflict is structural, not hypothetical: Simbian AI
sells an AI SOC product, Table 1 awards itself the only 4-of-4 row, and the conclusion "frontier LLMs fail
dramatically at unguided hunting" is commercially favourable to a vendor selling proprietary engineering on
top of LLMs. That does not make the result wrong. It makes independent reproduction the **only** route to
confidence, which the proprietary generator forecloses.

### What this buys, and the honest bound on it

Items 1–6 and 8–13 are **CHEAP**: they are arithmetic, disclosure, one-line enforcement, or wiring that
already exists somewhere in this corpus. They would have prevented **every** CRITICAL and HIGH finding in this
review except F-13 and the oracle-auditability half of F-19. Items 7 and 14 are **EXPENSIVE** and irreducibly
so: a stimulus→expected-evidence map per environment, and an oracle a third party can contest. That asymmetry
is the most useful thing the corpus teaches about eval design — **the defects are cheap to fix and the
foundations are expensive to build**, and this corpus consistently has it the other way round: real telemetry
(expensive, done well) sitting under metrics that a single division would have repaired.

---

## Conflicts adjudicated

**A-1 · E02 §13.2 "structural ceiling" vs E02 §13.3 "the ceiling is circumventable" — within one report.**
**Adjudication: both true; the ceiling is behavioural-conditional, not structural.** 500/3,769 = 13.3% bounds
agents consuming results row-wise — which the paper's own §9.5 trace shows the evaluated models did. It does
not bound the task, because string aggregation plus unbounded observation lifts it. Carry both clauses or
neither. Full reasoning in F-6.

**A-2 · Catalog "ground truth por evento … presente em exatamente um artefato: E02" vs E02 §13.5
"a identidade de evento é perdida na codificação".** **Adjudication: E02 §13.5 is right — the ground truth is
per-timestamp.** `flags[]` has no record index; 3,769 flag timestamps match 8,658 rows. The catalog was
written before §§13–18 landed (file mtimes: catalog 19:52, E02 19:54) and says so. **Correct the catalog**
(C-1).

**A-3 · Catalog cites `benchmark/env.py (ThreatHuntEnv, Gymnasium)`; E02's file inventory lists
`benchmark/gym.py` (228 lines) and no `env.py`.** **Adjudication: `benchmark/gym.py`.** E02 gives a complete
27-file inventory with line counts and quotes the gym.py docstring verbatim. A citation slip, not a
substantive disagreement — but catalog citations get sampled downstream, so fix it.

**A-4 · E02 "45,5%" (§1.2) vs "45,3%" (§8.4, §13.4), with 45.5% propagated into the catalog.**
**Adjudication: 45.3%.** 25,799 + 7,612 = 33,411; 33,411/73,735 = 45.31%.

**A-5 · E04 §10.3 "Só mede recall … **UNVERIFIED** se o `contentctl`/security_content suporta testes
negativos" vs D05 §10.1 "`expected_results: 0` expressa um teste de falso positivo no mesmo mecanismo".**
**Adjudication: D05 is right about the mechanism, and this is a genuine cross-author crossing (agent 14 ↔
agent 12) that resolves an explicitly declared uncertainty.** D05 quotes the schema docstring directly:
*"this value CAN be zero because test data may represent a case where we intentionally DO NOT want a test to
return results, for example in a false positive test"*, and the CI gate is verbatim. **But neither report
counts the instances**, so under R1-as-amended the entry is `negative_test_mechanism:
implemented_correct_polarity` **+** `negative_test_instances: unmeasured`. E04's broader point — that the
oracle is "≥1 result" and an over-broad detection passes — **stands and is untouched** by this resolution.

**A-6 · E02's paper claims 106 procedures / 93 sub-techniques / 87 of 231 parent techniques, against E01's
measurement of 113 datasets / 75 technique(.sub) keys / 52 parent techniques over all public OTRF metadata.
Both authors record it as unexplained (same author, so not two observations).**
**Adjudication: partially resolved, in a direction neither report states.** The 93 and 87 figures **exceed**
what the public metadata contains, and a subset cannot exceed its superset — so **E02's ATT&CK labelling is
not derived from the dataset metadata.** The most economical explanation, which also resolves the Impact
mystery and the expressible-internally severity filter, is that labels come from the **matched Sigma rules**
(which carry `attack.*` tags and `level`). **Labelled as my inference.** The 106-vs-113 gap has a separate
clean arithmetic bridge available as a hypothesis: 113 − 7 (the `LSASS_campaign_01..07` compounds) = 106,
i.e. 104 atomic + Log4Shell + GoldenSAML. **Also my hypothesis, unverified** — settling either needs the
campaign bundle's procedure list or the flag pipeline, both undistributed.

**A-7 · E02 presents E01's `TA0040`-absence measurement as "Corroborando:".** **Adjudication: not
corroboration — same author (agent 13).** The measurement is a solid `[FATO]`; the framing violates
`07-research-coverage.md` rule 1. This matters more than a word choice, because the corpus's most quoted eval
claim — "the per-event label E01 declares absent was constructed in E02, derived from it under MIT with a
provenance `NOTICE`" — is **one author's reading of two artifacts**, not two independent readings. The catalog
already marks this correctly; keep that marking.

**A-8 · E03's requirement for a three-valued verdict vs E05's `skipped_abilities` implementation.**
**Adjudication: the implementation is real (`[FATO]` code quote), the requirement↔implementation match is
single-source (both agent 14).** And the catalog's inherited citation correction is right: `skipped_abilities`
is documented in **E05 §8.5c**, not E03.

**No conflict found where one might be expected:** E01's "no per-event label" and E02's "per-timestamp ground
truth built downstream" are consistent — and because they share an author, their consistency is not evidence.
E06 contradicts nothing in the corpus, being an isolated read on a reference nothing else touches.

---

## Claims I could not verify

| Claim | Why unverifiable here | What would settle it |
|---|---|---|
| **The identity of E02's annotator LLM**, its prompt, decoding parameters, and whether any human validated a sample | Absent from paper and repo. E02 marks it UNVERIFIED and I confirm the absence is real, not an oversight in reading | Disclosure by the authors; or the enrichment code |
| **Whether `group_concat` extraction actually works end-to-end**, and whether coverage ≈1.00 is reachable within turn and token budgets | Nothing executed (mandate + brief). The **no-precision-penalty** half is *provable from the algorithm* (C-2); the *extraction* half is a sound code reading; the *end-to-end* half is config-dependent and untested (F-11) | One run against the public seed — which is permitted to a later phase, is cheap, and would settle the corpus's most consequential eval question |
| **Whether E02's Table 6 cells are absolute recall, max-normalised recall, or per-tactic coverage** | The legend contradicts the table and no other statement disambiguates | Author clarification, or the 859 traces |
| **The source of Table 6's "Impact" row** | `TA0040` absent from all 113 OTRF metadata and from the sample's `tactic_ids`. My Sigma-rule-tag hypothesis (A-6) is unconfirmed | The flag-extraction pipeline, or one internal flag object |
| **How many D05 detections actually set `expected_results: 0`** | Not reported by D05, not in its §16.3 UNVERIFIED list, not reported by the detection-engineering review | `grep -c 'expected_results: 0'` over `detections/**/*.yml` — trivially cheap, and nobody ran it |
| **Whether E06's Table IV truly lacks a valid-judgment-count column** | Asserted by E06 from the paper's HTML; E06 is an isolated read and nothing conflicts, so under my mandate I did not re-fetch | One fetch of `arxiv.org/html/2610.09007v1` |
| **E02's host-level flagged subtotals (79 vs 94; 7,012 vs 7,018)** | Probable top-16-listing vs substring-grouping artifact; the report does not say | Re-running E02's own aggregation; conclusion-preserving either way |
| **Whether E02's corpus contains procedures outside the 113 public OTRF datasets** | The environment taxonomies are **incommensurable**: E02's Table B.1 names internal lab IDs (`shire_v2` 54, `wardog_standalone` 28, `pedro_vbox` 11, `shire_v2_mordor` 4, `pandalab` 3, `shire_v1` 3, `aptsimulator` 1, `azsentinel_exchange` 1, `blacksmith_adfs` 1 = 106) while E01's public `simulation.environment` is free text (`Mordor shire` 58, `Lab VM` 42, `VirtualBox` 7, …= 113). Several E02 names have no evident public counterpart; several are plausibly relabellings (`blacksmith_adfs` → OTRF/Blacksmith ADFS data; `pandalab` → a `Lab VM`). **This neither confirms nor refutes extra procedures** — but it does establish that **the public metadata cannot be used to verify E02's corpus composition** | The campaign bundle, or a procedure→dataset-ID mapping |
| **Whether the 2,085 D05 tests pass today**; whether the 470 D01 regression tests pass today | Would require executing the pipelines — excluded. Both reports declare it | CI run history |
| **E02's `llm_router.py` internals** (592 lines, ~14% of the code) and ~40% of `make_plots.py` | Declared unread by E02; my cost/latency findings rest on call signatures, comments, and `llm_pricing.json`, as E02 says | Reading the file |
| **Whether E01's 202 un-inspected zips contain a label file** | 4 of 206 opened; each held exactly one member and no metadata declares such a file. E01 calls it improbable, not verified, and is right to | Opening the rest |
| **The true link-rot rate across E01's 183 `files[].link` entries** | 9 tested; 4 of 7 Log4Shell links 404 on directory casing | An HTTP sweep |

**One instrument-level caveat over everything above (M-10b).** The Phase-2 rubric asked for "Validation and
Evaluation" as section 10 of 18, and it never asked about falsifiability, null-result semantics, negative
controls, structural ceilings, metric gameability, annotator disclosure, or contamination. **Every finding in
this review on those axes was volunteered**, which per M-10b *raises* the weight of the reports that raised
them — E02 devotes its longest section to its own instrument's gameability, unprompted — and means that a
report's silence on them is **"not asked", not "not present"**. The one place I treat silence as substantive
is where a report performed an exhaustive absence check and said so: E06's full-text verification that the
word "contamination" never appears, and E01's `grep` for label fields across all 113 metadata.

**Second-wave confidence caveat.** Per `07-research-coverage.md`, E01, E02, E04 and E05 were written **after**
the session-limit interruption, under instruction not to re-research. Four of my eight sources therefore had
less second-pass citation checking than the first 21 reports. I found no fabrication and the arithmetic I
could re-derive held exactly — E02's host table summing to 155,350 on the nose, E06's column means, E01's
tactic distribution — but the two residual slips I did find (F-17) are both in second-wave reports, which is
consistent with that caveat and with its small magnitude.

---

## What the consolidated catalog should record

### Rules, which matter more than the fields

- **E1 — Record the oracle's granularity, never the word "ground truth" alone.** Per reference:
  `oracle_unit ∈ {none, dataset→technique, fixture→result_count, timestamp, event, execution_step}` plus
  `oracle_provenance ∈ {human_declared, human_authored_fixture, tool_derived, llm_derived, hybrid}` with the
  **LLM-derived fraction** when hybrid. This single rule prevents C-1 and is why "E02 has per-event ground
  truth" must become "E02 has per-timestamp ground truth; per-event exists nowhere".
- **E2 — Every recall figure carries three companions or is not recorded:** the paired precision (or an
  explicit `precision: not_computed`), the metric's structural ceiling under the budget, and **whether that
  ceiling is enforced**. This is R1 extended from controls to budgets, and F-6 is why the third companion is
  needed.
- **E3 — R1-as-amended applies to negative controls with a usage count.** `negative_control:
  {mechanism: implemented|declared|absent, polarity: control_present|control_absent, instances: <n>|unmeasured}`.
  D05 is `implemented / control_present / unmeasured`; D07 is `declared`; E02 is `absent`. Without the
  instance count the field repeats, one level up, exactly the error R1 exists to prevent (C-5).
- **E4 — Never record a published number without version **and** location.** E02's arXiv metadata abstract
  carries v1/v2 figures that **do not exist in v3**. The catalog's own E02 row already warns that citing
  "3.8%" or "5 of 13" cites withdrawn numbers — keep that warning and generalise it into a rule.
- **E5 — Separate `measurement_of_the_artifact` from `measurement_of_a_subject`.** Counts obtained by parsing
  a repository (D05's 95.4%, D01's 13.7%, E01's 113/176/52/75/12, E02's dataset statistics, E06's corpus
  counts) are **exact and contamination-immune**. Model/agent scores are neither. These two kinds of number
  must never appear in one table without that column, or a reader will treat 95.4% and 0.55 as commensurable.
- **E6 — Record the four validation layers separately, always** (inherited F-01), and extend the taxonomy
  with a fifth column the eval scope needs: **`invention` — can the instrument detect fabricated evidence?**
  Current corpus: **0 of 8**.

### Corrections to apply before consolidation

| Field | Current | Correct |
|---|---|---|
| E02 ground-truth unit | "Ground truth **por evento** — o único do corpus" | **Per-timestamp.** 3,769 flag timestamps ↔ 8,658 rows (2.30 rows/flag). **Per-event ground truth: 0 of 30 references** (E02 §13.5) |
| E02 env file | `benchmark/env.py` | `benchmark/gym.py` (A-3) |
| E02 LLM-derived oracle fraction | 45,5% | **45,3%** (33,411/73,735) (A-4) |
| E02 report status | "as §§13–18 do relatório E02 estão pendentes … a leitura crítica completa do pesquisador ainda não está consolidada" | **Stale.** §§13–18 are present (3,313 ln). All of §13.1–13.12, §14, §18.3's nine lessons and the ten declared limitations are now available and are the most valuable eval content in the corpus |
| E02 per-tactic metric | implied comparable to the paper's Table 6 | **Different measurement, same name.** Public: 9 tactics from the simulator's step labels, no severity filter, unit `(chain,step)`. Paper: 13 tactics, high-severity only, unit `(procedure,host,user)` with `host`/`user` absent from the released file (C-4) |
| E02 ceiling | "teto real da tarefa é `query_row_limit: 10`" | **Behavioural-conditional, not structural** — the cap is not enforced (F-6) |
| D05 negative tests | "`expected_results: 0` expressa teste **negativo** no mesmo mecanismo" | Keep, **and add** `instances: unmeasured` (C-5, A-5) |
| E05 `skipped_abilities` citation | already corrected to E05 §8.5c | Confirmed correct; also record that the E03-requirement ↔ E05-implementation match is **single-source** (both agent 14) |

### New corpus constants for the evaluation scope

| Constant | Value | Scope (denominator) | Basis |
|---|---|---|---|
| **Per-event ground truth** | **0** | 30 references | C-1; E02 §13.5. **Supersedes the current "presente em exatamente um artefato"** |
| **Per-timestamp ground truth** | **1** (E02) | 30 references | E02 §8.4 |
| **Instruments with a precision term** | **0** | 8 eval-bearing references | C-2. E02 computes both operands and never divides |
| **Instruments that can detect invented evidence** | **0** | 8 | C-5 |
| **Instruments publishing a structural ceiling** | **0** | 8 | F-6 |
| **Instruments whose declared observation budget is enforced** | **0** | the 1 with such a budget (E02) | F-6; `DEFAULT_OBS_LEN` declared, never applied |
| **Instruments with an LLM in the measurement path** | **2** — E02 in **annotation** (45.3% of tags; `relevance` + `narrative_steps` for all flags), E06 in **scoring** (judge = the #2 arm) | 8 | F-8, F-10. Both undisclosed as to annotator/judge prompt |
| **Oracles auditable by a third party** | **6 of 8** — **not** E02 (pipeline undistributed) and **not** E06 (nothing released) | 8 | F-19 |
| **References addressing pre-training contamination at all** | **1** (E02, architecturally) | 6 E-references | F-9. E06 never mentions it; **0 of 6 test for it** |
| **Anti-memorisation guarantees verified by a test** | **0** | 6 | F-9. E02's "ensures" is refuted by its own shipped sample: 19,059 records (12.3%) carry `mordor.local` |
| **References reporting variance/CI on a model score** | **1 of 2** — E02 reports σ (with n ranging 12–260 and `temperature` never forwarded); **E06 reports none** | the 2 that score models | F-12, F-10 |
| **Reproducible published results** | **0** | the 2 references publishing results | F-19 |
| **Three-valued verdict implemented** | **1** (E05 `skipped_abilities` + `reason_id`) | 6 E-references | F-14 |
| **Stimulus→expected-evidence map published** | **0 complete; 1 partial** (D05's `(atomic_guid, data_source)` over 1,811 GUIDs, Splunk-shaped, coverage of ART's 1,878 tests unmeasured) | E03/E04/E05 + D05 | F-13 |
| **Execution ground truth emitted natively** | **1** (E05); **1 opt-in** (E03 via `-LoggingModule`) | E03/E04/E05 | F-18 |

### Per-reference fields the eval scope needs

`oracle_unit` · `oracle_provenance` + `llm_derived_fraction` · `oracle_auditable_by_third_party` ·
`precision_term` (present / both_operands_computed_never_divided / absent) · `negative_control` (per rule E3) ·
`structural_ceiling_published` · `budget_enforced_in_declared_dimension` · `verdict_values` (2 / 3 / 4) ·
`variance_reported` + `n_per_arm` + `n_equalised` · `sampling_params_actually_forwarded` ·
`cost_accounted` / `latency_accounted` / `tokens_accounted` · `contamination_control` (none / designed /
designed_and_tested) + `contamination_residue_measured` · `reproducibility` (A/B/C/D per F-19) ·
`published_numbers_citable` (yes / with_caveats / no) + the reason · and **`author_agent`** on every row, so
the intra-author rule can be applied mechanically rather than remembered.

### The single most important thing for the next phase to carry

**The corpus contains no instrument that can measure whether an agentic hunting system works, and exactly one
that measures whether a model can hunt in a fixed minimal harness — whose published numbers are not citable
as measurements.** Combined with the harness review's eval vacuum (0/11) and R5, this is binding: **no claim
of the form "approach X works better for agentic hunting" is supported by anything in this corpus**, including
the comparative language of the reports themselves. What the corpus *does* supply is a well-mapped set of
specific, cheap design errors to avoid, one excellent structural pattern to copy (blind environment +
deterministic post-hoc scorer), one methodological pattern to copy (source-entity-level split before
expansion), one mechanism to copy (three-valued verdict with a reason code), and one honest price tag: the
stimulus→expected-evidence map and a contestable oracle are expensive, and everything else that is wrong here
would have been fixed by arithmetic and disclosure.
