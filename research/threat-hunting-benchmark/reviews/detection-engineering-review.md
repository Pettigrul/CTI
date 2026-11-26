# Detection Engineering Review — Phase 3

> **Reviewer role:** Detection Engineering Reviewer. I did not author any report under review.
> **Scope:** D01 (SigmaHQ/sigma), D02 (pySigma), D03 (sigma-cli), D04 (Elastic `hunting/`),
> D05 (splunk/security_content), D06 (Azure-Sentinel `Hunting Queries/`), D07 (Justice-Hammer
> hunt→detection), D08 (yuval14 detection engineering), read against `00-current-architecture.md`
> and `_researcher-brief.md`.
> **Date:** 2026-10-13.
> **Rule applied:** every finding is labelled **[SUBSTANCE]** (about detection engineering itself)
> or **[RELIABILITY]** (about a report's trustworthiness). Where two readings are possible and the
> evidence does not settle it, both are recorded with the missing evidence named. No consensus is
> forced.
> **Out of scope by instruction:** no recommendation about the project that motivated the research.

---

## 1. Executive Summary

1. **The corpus is strong on detection *construction* and weak on detection *efficacy*, and the
   reports mostly know this.** Across eight references, only **two** execute rules against
   telemetry and assert an outcome: D01 (SigmaHQ, 13.7% positive coverage + a Windows-only
   false-positive gate) and D05 (Splunk, 95.4% of 2,186 detections replayed against real attack
   data with an `exit 1` gate). The other six validate *form*. Any downstream statement of the
   shape "these references validate their detections" is false without that split.

2. **The single most important distinction the corpus establishes is "converts cleanly" ≠ "will
   match data".** D02 states it as an architectural property (`logsource` carries no index
   binding; `StrictFieldMappingFailure` is opt-in, not default). D04 demonstrates it accidentally
   (ES|QL parsed against `esql.Schema({}, allow_missing=True)` — field names that do not exist are
   not detected). D07 demonstrates it empirically and fatally: an ES|QL translation of the repo's
   flagship detection **would not fire on the repo's own canonical true-positive fixture**. That
   triad is the most valuable single result in the corpus.

3. **The D05 schema "conflict" does not exist.** D05 and D08 agree, verbatim and in the same
   direction: `tags:`/`rba:`/`confidence`/`impact`/`risk_score`/`datamodel:` have **zero**
   occurrences across 2,186 detections, replaced by a flat schema with `finding:` /
   `intermediate_findings:`. D05 states this as a correction of premise in its own §1 and §9.1.
   The adjudication therefore shifts to a different question — whether the agreement is
   *corroboration* — and the answer is **no**: both reports were written by the same researcher
   (agent 12, per `07-research-coverage.md`). See §5.1.

4. **No single reference demonstrates an end-to-end hunt → detection → test → deploy → tune →
   retire lifecycle.** D07 is the only one that demonstrates hunt→detection at query-text level
   (three diffed cases) and has no test, deploy or retire stage. D05 is the only one that
   demonstrates test→deploy→tune→retire and has no hunt stage. The defensible model is assembled
   across references, not found in one (§7).

5. **The parameterization gap D04/D06 identified is real, is correctly rated as the most serious
   common gap for those two corpora, and is *not* solved by any reference here** — but the
   mechanisms exist elsewhere in the corpus and were not credited: Sigma placeholders + `|expand`
   (D01, 25 files, with a normative "the tool MUST reject the rule if it cannot handle them") and
   Splunk's universal `_filter` macro (D05, 100% of detections, generated at build, no-op by
   default). Neither is a named-and-typed parameter list; both are closer than anything in D04/D06.

6. **The deterministic-vs-LLM split is the best-grounded conclusion in the corpus (D02 §15.3) and
   is incomplete in three specific, repairable ways** that D07 supplies by counterexample:
   duplicate-YAML-key collapse (invisible to every validator in the corpus because it happens
   before parse), filter *effectiveness* (as distinct from filter *reference*, which `sigma check`
   does validate), and declared-vs-implemented telemetry. See §8.

7. **Report quality is high and uneven in a way that correlates with the session incident, not with
   subject size.** D01, D02, D05 and D07 are evidence-dense and internally consistent. D07 is the
   only report that ran its own independent tooling over the subject and found three defects the
   subject's CI missed. D06 and D08 were written in the post-429 resumed wave with declared
   reduced second-pass verification, and the D04/D06 researcher was interrupted *during line-number
   validation*. That is a confidence grading, not an accusation.

---

## 2. Method and what you read

- **Read in full:** `_researcher-brief.md`, `00-current-architecture.md`,
  `07-research-coverage.md` (including the execution-incident section, which turned out to be
  load-bearing for the adjudication).
- **Read in full or near-full, by section:** for each of D01–D08 — §1 Executive Summary, §8
  Telemetry/Data, §9 Detection Engineering, §10 Validation, §13 Weaknesses, §14 Reusable Patterns,
  and §18 Final Assessment where it contained a cross-reference or consolidation. For D01 I also
  read §5 (capability inventory) and §6; for D02 §3, §5 and §15.3; for D04/D06 §5–§6 and the §18.3
  consolidated schema tables; for D05 §9.1–§9.8 and §17 (measurement commands); for D07 §6 and §9
  end to end; for D08 §9–§10 and the "Limitações" section.
- **Cross-checks performed by me:** grep-level consistency checks across the eight files for
  `rba`/`risk_score`/`datamodel`/`_filter`/`parameter`/`placeholder`; arithmetic verification of
  three claims (pySigma modifier count, Sigma `finding:` = TTP + Correlation, D05 required-field
  count); authorship mapping of the eight reports onto the 15 dispatched researchers via
  `07-research-coverage.md`.
- **Deliberately not done:** no re-research of the external projects. I did not load `WebFetch`,
  because the one conflict I was asked to adjudicate dissolved on reading (both reports agree), and
  no remaining conflict turns on a fact that an external fetch would settle more cheaply than
  recording it as unverified.

---

## 3. Findings

### F-01 · CRITICAL · [SUBSTANCE] — "Validation" in this corpus means four different things, and only two references reach the fourth

The reports routinely use one word for four mechanisms with different guarantees. Precise
reconstruction, with the evidence each rests on:

| Reference | Schema validation | Syntax / AST validation | Conversion validation | **Behavioral validation vs telemetry** |
|---|---|---|---|---|
| **D01** SigmaHQ | JSON Schema pinned at tag `v2.1.0` via `SigmaHQ/sigma-rules-validator@66a5abe3`; field whitelist per logsource (`tests/logsource.json`, 32 products) | `yamllint --strict` + `sigma check --fail-on-error --fail-on-issues` | **Only `golang_expr`** (3 JSON tests) + THOR engine. Zero Splunk/KQL/ES\|QL/Sentinel conversion tested | **Yes, both directions.** TP: 470 EVTX + `match_count` (13.7% of `test`/`stable`). FP: 7 clean OS baselines, `matchgrep.sh` `exit 3`, 87-line `known-FPs.csv` |
| **D02** pySigma | typed metadata at parse; unknown keys **accepted** into `custom_attributes` | `pyparsing` condition grammar; modifier existence fails **at load** | `TextQueryTestBackend` string comparison — validates *translation stability*, nothing else | **No, and says so:** "Nada neste repositório testa uma regra contra eventos reais" |
| **D03** sigma-cli | delegates to D02 | delegates to D02 | CI exercises **no real backend** | **No** — no concept of test event |
| **D04** Elastic | `@dataclass` with **no coercion** (while the same repo uses `MarshmallowDataclassMixin` for its detection rules) | **Real ES\|QL AST parse, offline, in CI** — but under `esql.Schema({}, allow_missing=True)`; EQL + OSQuery (30% of queries) parsed by nothing | n/a | **No.** `run-query` executes ad hoc with an injected `LIMIT 10` and asserts nothing |
| **D05** Splunk | 11 JSON Schemas, `additionalProperties: false` everywhere, **plus closed enums generated from the repo** (StoryEnum 362, AtomicGuidEnum 1,811, ATT&CK 858, AllContentEnum 3,192) = referential integrity without a database | `SplString` extracts and validates referenced macros/lookups; `EsTokenString` validates `$token$` balance | n/a (single target) | **Yes, strongest in corpus.** Attack data → HEC replay into `splunk/splunk:latest` container → run SPL → assert `>= expected_results`; `expected_results: 0` expresses a **negative** test in the same mechanism; `sys.exit(1)` if `total_fail >= 1`; 2,085/2,186 = 95.4% |
| **D06** Sentinel | **none in the directory** | **none** — no KQL parser anywhere | n/a | **No** |
| **D07** Justice-Hammer | `tools/validate-sigma.py` + `sigma check sigma/` (2 CI gates, 8/8 green) | via `sigma check` | **None** — 19 platform translations hand-written, self-declared as not `sigma convert` output | **No — and 11 fire/quiet fixtures exist and are never executed.** This is the corpus's sharpest demonstration of the gap |
| **D08** yuval14 | **none** — zero `.github/`, zero config, zero tooling | **none** | n/a | **No** |

Two consequences downstream phases would get materially wrong if this table is collapsed:

- **D01's behavioral gate is deliberately disarmed.** `regression_data/README.md` makes
  `regression_tests_path` mandatory for `test`/`stable`, and CI passes `--ignore-validation`,
  degrading it to a warning (`tests/regression_tests_runner.py:647,668-677`). 86.3% of
  `test`/`stable` rules have never matched an event in CI. The policy exists, is implemented, and
  is suspended — presumably because arming it would break 2,961 rules. D01 states this plainly and
  draws the right lesson ("retrofitting the requirement after 3,000 rules is politically
  impossible").
- **D01's FP gate structurally exempts the hunting subset.** `matchgrep.sh` discards
  `"RuleLevel":"low"` findings before evaluating, and 56 of the 140 `rules-threat-hunting/` rules
  are `low`. Threat-hunting content is the least FP-tested content in the reference that tests FPs
  best.

### F-02 · CRITICAL · [SUBSTANCE] — A clean conversion is not evidence a detection will match; three references prove it independently of each other

This is the load-bearing negative result of the whole corpus, and it arrives from three different
directions:

1. **Architecturally (D02 §8.1).** `SigmaLogSource` has no field, method or convention binding it
   to an index, table, stream or dataset. Resolution lives entirely in a pipeline:
   `LogsourceCondition` decides applicability, `SetStateTransformation` writes the index into
   `ProcessingPipeline.state` (comment in source: *"variables that can be used in conversion (e.g.
   indices, data model names etc.)"*), the backend reads it via `ConversionState.processing_state`.
   `requires_pipeline: bool` is the **only** mechanism forcing a user to supply one. Turning
   "field not mapped" into an error requires `StrictFieldMappingFailure`, which is **opt-in by the
   pipeline author and not the default**.
2. **In content validation (D04 §8).** ES|QL is parsed against an *empty* schema with
   `allow_missing=True`. Per the repo's own comment, only syntax errors and references to columns
   not produced by the query's own pipeline fail. A nonexistent index field passes. The invariant
   that actually governs runnability — "`integration` aligns with the `index`" — is enforced by a
   **human PR checklist**, not a test. Nothing compares `integration` against the query's `FROM`.
3. **Empirically (D07 §9.3).** DET-0002's ES|QL is
   `process.command_line LIKE "*irm *iex*"` — order-dependent, requiring `irm` before `iex`. The
   Sigma rule it translates uses `CommandLine|contains|all`, which is order-independent. The
   canonical payload, and the repo's own `"_expect": "fire"` fixture, is `iex(irm '…')`. The Sigma,
   KQL, SPL and LogScale forms all handle it; only the ES|QL is wrong. **One of four hand-written
   translations is broken, in the one place where a test existed to catch it and nothing ran it.**

The right summary for the consolidated catalog is D05's own formulation, generalized: *everything
outside the query field is largely portable; the query field is not* — and nothing short of
execution establishes that a query finds data.

### F-03 · HIGH · [SUBSTANCE] — The deterministic/LLM boundary is well drawn but has three holes the corpus itself fills

D02 §15.3 is the strongest analytical contribution in the corpus: a 20-row table mapping
"hunt intent → executable query" against what pySigma already decides deterministically. Seventeen
rows are "Sim / zero LLM". Its five conclusions are defensible and I would sign them:
the LLM should write the *rule*, not the query; validation should not be a prompt; errors should
return as structured data (`collect_errors=True` + `SigmaValidationIssue` + `SigmaRuleLocation`) so
a correction loop converges in one pass instead of n; "rule is wrong" must stay distinguishable
from "target cannot express this" (`SigmaFeatureNotSupportedByBackendError` vs the rest); and
finite enumerable choices must be enumerated, not generated.

Three classes the table omits, each with an observed defect behind it:

- **Pre-parse defects are invisible to every validator in the corpus.** D07 defect 1:
  `sigma/componenttask33-msiexec-large-msi.yml` declares `CommandLine|contains` **three times in
  one mapping**. YAML keeps the last; the rule any parser sees is `msiexec.exe` + CommandLine
  contains `.msi`, i.e. roughly every MSI install in the estate, on a rule whose description
  claims to detect `/i` from `\Downloads\`. Neither `tools/validate-sigma.py` nor `sigma check`
  can catch it — both call a loader that has already collapsed the key. Cost of the fix: one
  `yamllint` rule (`key-duplicates`) or a duplicate-key-rejecting loader.
- **Reference ≠ effect.** `dangling_detection` (D02, severity HIGH) proves every detection is
  *referenced* by the condition. It does not prove a detection can *change the outcome*. D07
  defect 2: `selection_initiator` is a 10-binary `Image` allowlist and `filter_system_installer`
  excludes three binaries **on the same field**, disjoint from the allowlist — the filter is dead
  code, and the ES|QL translation reproduces it verbatim, which is direct evidence the rule was
  transcribed rather than exercised. D01 §9.5(f) is the same class from the other side:
  `CommandLine: 'RunWizard'` (whole-value equality) AND `CommandLine|re: '\{GUID\}'` in one map is
  **unsatisfiable**, and the rule is `status: test`, passes yamllint + JSON Schema + `sigma check`
  + `test_logsource.py`, and has no regression test. **Satisfiability and filter effectiveness are
  decidable by code and are checked by nothing in this corpus.**
- **Declared telemetry vs implemented telemetry.** D07 §8: three of six detection pages declare
  `data_sources:` no Sigma rule consumes. D04: `integration` vs `FROM` is a human checklist. D06:
  53 files declare an empty `requiredDataConnectors`. All three are mechanical cross-checks.

Where an LLM is genuinely needed, grounded in observation rather than assertion:
hypothesis formulation (nobody in the corpus automates it); the **promote / don't-promote decision
at the hunt→detection boundary** — D07 §6.4 shows 5 of HUNT-0006's 7 queries produced no rule with
*no recorded reason*, including two the author's own notes rated highly; the precision↔recall
re-balance at that boundary (D07 Cases A and B are reasoned trades, not rule applications); and
classifying untyped prose into typed fields (D04's `notes`, D01's `definition:`, D05's
`how_to_implement`).

### F-04 · HIGH · [SUBSTANCE] — Sigma is a portable intermediate representation for *expression*, not for *execution*, and the breakage points are enumerable

The portability claim is better supported than usual, by architecture rather than marketing
(D02 P-02): the AST traversal is written once; everything dialect-specific is ~120 declarative
class attributes on `TextQueryBackend` (`or_token`, `contains_expression = "{field} contains
{value}"`, `re_expression`, quoting/escaping policy); a new target is a subclass that fills a
table; a `None` template means "unsupported" and raises a **typed** error. 33 backends exist.
Capability negotiation is possible before spending a conversion.

Where portability actually breaks, ranked by how often it would bite:

1. **logsource → index indirection (D01 §8.2, D02 §8.1).** The same `category: process_creation`
   resolves to Sysmon EID 1 and Security EID 4688 with *different field names*
   (`Image`→`NewProcessName`). Without a pipeline per source, the backend emits raw Sigma field
   names that probably do not exist in the target index.
2. **Field *availability* per source is not representable.** `OriginalFileName` exists in Sysmon
   and not in native 4688. `tests/logsource.json` lists it as legal for `process_creation` without
   qualifying the source, and D01 states the mechanism to express the qualification does not exist.
   A rule can be schema-valid, field-whitelist-valid, and semantically inapplicable to half the
   sources in its own category.
3. **Partial logsource.** `category: dns` with no product, using field `query` — Zeek? Sysmon EID
   22 (which uses `QueryName`)? Resolved only by pipeline. `tests/logsource.json` papers over it
   with a synthetic `"empty"` pseudo-product.
4. **EDR granularity is not representable at all.** `product: windows` does not distinguish
   CrowdStrike, Defender for Endpoint and SentinelOne. The spec offers `taxonomy:` for exactly
   this, and **zero rules use it**.
5. **Unsupported modifiers and features.** `near` does not exist in spec v2.1.0 nor in
   `modifier_mapping` (8 `unsupported/` rules still use it). Pipe aggregation is rejected outright
   with an explicit error — the 87 `unsupported/` rules are **not convertible at all** and must be
   rewritten as correlations. `utf16le` is in the spec and absent from the implementation. RE2 is
   the default regex engine and **rejects** backreference/lookaround patterns that work under
   Python. Correlation conversion is capability-gated to 4 members of a closed enum, against 8–10
   correlation types.
6. **Placeholders** require tool support, and the spec is normative: *"If the tool isn't able to
   handle placeholders, it must reject the rule."*
7. **Nothing in the ecosystem tests portability.** D01's CI exercises `golang_expr` and THOR only.
   D02's CI uses `TextQueryTestBackend`. D03's CI exercises no real backend. 4 of 33 backends
   install from `git+https`. And D03 records a live version break: sigma-cli 3.1.0 pins
   `pysigma >=1.3.0,<2.0.0` while pySigma is at 2.0.1 — "latest of each" does not produce a working
   pair.

**Counterweight that strengthens rather than weakens the claim:** D07 is the negative control. It
hand-wrote 19 translations across 4 dialects, correctly used ECS/Defender/LogScale field names
throughout — someone who knows all four products wrote them — and still shipped an order-dependent
`LIKE`, an invented `http.request.method == "GET"` narrowing absent from the Sigma, and
inconsistent `TO_LOWER()` across its own five ES|QL queries. The failures are not ignorance of the
platforms; they are the absence of a mechanical converter. That is the best available argument for
Sigma-as-IR, and it comes from a report whose subject does not use the converter.

### F-05 · HIGH · [SUBSTANCE] — The parameterization gap is correctly identified, correctly rated, and under-credited

D04/D06's finding stands: neither corpus has a `parameters[]` field, neither has a placeholder
convention, ~4% of Sentinel queries use a named `let timeframe|lookback|starttime`, and 6.5%
contain something that *looks* like a placeholder (`<…>`, `TODO`, `YOUR_`) — i.e. **text the
analyst must edit by hand with nothing declaring that it must be edited**. D06 rates it "the most
serious common gap" and the rating is defensible: a hunt that cannot be parameterized cannot be
scheduled, cannot be reused across tenants, and cannot be driven by an agent without free-text
editing of the query — which reintroduces exactly the error class deterministic conversion exists
to remove.

What the two reports miss is that the corpus contains two partial answers neither credits:

- **Sigma placeholders + `|expand` (D01 C5, §13).** 23 `rules-placeholder/` rules, 34 occurrences
  across 25 files, canonical names `%Administrators%`, `%JumpServers%`, `%Workstations%`,
  `%Servers%`, `%DomainControllers%`, with a normative obligation on the consuming tool to reject
  the rule if it cannot resolve them. This is a *named* parameter with a *declared contract* —
  closer to the requirement than anything in D04/D06 — and it is adopted in 0.6% of the corpus and
  carries no type.
- **Splunk's `_filter` macro (D05).** 2,186 of 2,186 detections (100%) end in
  `` | `<detection_name>_filter` ``; the macros **do not exist in the repository**
  (`ls macros/ | grep -c '_filter'` → 0) and are generated by the build as no-ops for the customer
  to redefine. This is not a parameter — it is a *single typed-nowhere tuning seam* — but it is the
  only mechanism in the corpus that survives content upgrade, and it is at 100% adoption.

So the honest consolidated statement is: **no reference in this corpus solves parameterization;
two contain primitives that a solution would be built from; the D04/D06 verdict should be recorded
as "unsolved in the two hunt corpora", not "unsolved in general".**

### F-06 · HIGH · [RELIABILITY] — Cross-report agreement inside the D-series is largely intra-author and must not be counted as corroboration

`07-research-coverage.md` maps the 33 reports onto 15 dispatched researchers. For this corpus:

| Agent | Reports |
|---|---|
| 10 | **D01, D02, D03** |
| 11 | **D04, D06** |
| 12 | **D05, D08** |
| 7 | **D07** (+ B05) |

Every cross-reference I verified inside these groups is therefore one researcher citing their own
earlier work: D01 → "ver D02.md §5" for the validator inventory; D03 → "o caminho é a biblioteca
(D02.md)"; D06 §18.3's entire D04-vs-D06 consolidated schema table; D08 §10.4 and §18.3's
D08-vs-D05 comparison. These are internally consistent and often excellent, but they are **single-
source**. The only genuinely independent agreement in the whole set is D07 ↔ D01/D02 on Sigma
mechanics (D07's independent parser confirms field/UUID/condition structure, and its two semantic
defects land exactly in the gaps D01/D02 describe analytically) — and that is the most valuable
corroboration available, precisely because it crosses an author boundary.

Downstream consequence, and the reason this is rated HIGH: a consolidated catalog that records
"confirmed by two reports" for anything inside a group is overstating confidence on the corpus's
most-cited facts.

### F-07 · MEDIUM · [SUBSTANCE] — "Threat hunting" is not a capability of Sigma, and the corpus establishes this clearly enough that it must not be re-blurred

D01 C3 is precise: `rules-threat-hunting/` differs from `rules/` by directory, tag
(`detection.threat-hunting`, 140/140), and level policy (81 `medium` + 56 `low` + 2
`informational` + 1 `high` + **0 `critical`**, against 1,424 `high` + 71 `critical` in `rules/`).
**No schema field marks a rule as hunting.** The rules are not packaged in any release
(`release.yml:48-52` invokes only `generic` and `generic et`, although
`tests/sigma-package-release.py:20-29` supports `th`). And the hunting content that needs
correlation puts it in prose: the Okta rule instructs the analyst to *"Correlate this event with
'admin console' login and alert on requests without any corresponding admin console login"*
because Sigma cannot express it.

Reinforcing facts from the same report: **zero** `correlation:` rules in the active corpus;
`timeframe:` only in `unsupported/` (47) and `deprecated/` (1); `fields:` (the field that would
tell an analyst what to pivot on) at **0% in `rules/`**; four modifiers (`contains`, `endswith`,
`all`, `startswith`) account for ~97% of all modifier use while half the spec catalogue has zero
adoption.

Read correctly, the 140 hunting rules are **peer-reviewed, pre-formulated hunting hypotheses** —
which is genuinely valuable — and contain no investigation plan, no pivot, and no correlation.

### F-08 · MEDIUM · [SUBSTANCE] — ATT&CK coverage artifacts in this corpus measure content density or documentation, never detection coverage

Three independent instances:

- **D01 §9.4.** 10,816 `attack.*` tags, 399 distinct technique IDs; the monthly heatmap is produced
  by `sigma analyze attack count --min-score 0 --max-score 20`, i.e. raw counting. A tag asserts
  "related to T1059.001", not detection, recall or procedure coverage. The only robustness proxy
  (`stp.*`) is used by 6 of 3,790 rules (0.16%). The technique→telemetry bridge does not exist in
  the data: `attack.ds*` has **1** use, `definition:` is prose nothing reads. Tactic/technique
  pairing is lost when a rule carries 4 tactics and 2 techniques. And MITRE existence checking in
  the repo's own tests is **commented out** (`attackcti` import, `setUpClass`), having migrated to
  pySigma's frozen snapshot.
- **D07 §9.5.** The Navigator layer is generated from **page frontmatter, not rule tags**
  (`scripts/build-navigator-layer.py` `PAGE_DIRS`). `t1059.003` is tagged on a shipped Sigma rule
  and absent from DET-0007's page, so it never appears in the coverage map — verified: its entry
  reads `Covered by: HUNT-0006`, with no DET. **The coverage artifact measures documentation.**
- **D06 §10.** 41 distinct `tactics` values including `Ransomware` (36), `Vulnerability` (17),
  `Malware, component` (15), `Creates Poetry` (1); three spellings for most real tactics; `t1574`
  lowercase and `Exploitation for Client Execution` (a name, not an ID) as values; and 163 files
  where `tactics`/`relevantTechniques` are **scalar strings instead of lists**, which makes a naive
  parser iterate characters.

Contrast worth recording: D05 validates `mitre_attack_id` against a **closed generated enum of 858
techniques** with a pattern that accepts `T1234.023` and rejects `T0123`/`T1234.1`, and reports
100% coverage. The difference between D05/D06 here is not care; it is whether a validator exists.

### F-09 · MEDIUM · [SUBSTANCE] — Lifecycle *retirement* is the best-solved stage in the corpus, and *tuning* the worst

Retirement has three independent, well-evidenced implementations: D01's `deprecated/` (172 rules,
machine-generated `deprecated.csv/json` on a monthly cron, with inline reasons like
`status: deprecated # Needs to be a correlation rule`) plus `unsupported/` as a separate graveyard
for obsolete *syntax*; D05's `status` + `deprecation_info{reason, removed_in_version,
replacement_content}` + 380 versioned tombstones in `removed/`, with `appinspect` comparing against
the previous release so that content removed outside the process fails the build; and D01's P3
identity model (UUID uniqueness enforced **including retired directories**, which prevents ID
recycling).

Tuning is the opposite. The only two instances of a detection changed in response to measured
behaviour in the entire corpus are:

- D01's `known-FPs.csv` — 87 empirically observed false positives against clean baselines, whose
  own hygiene is validated (`matchgrep.sh` checks the ID exists, the title matches, and the ID does
  not point at `deprecated/`, else `exit 4`). This is tuning as *exception data*, not as rule change.
- D07's Suricata revision cycle — the single genuine lifecycle event in that repo, reconstructed
  from git: rules shipped 2026-08-28 pinning an observed C2 port; the operator rotated domain and
  port twice in sixteen minutes on 2026-08-31; on 2026-09-02 `sid:9100001` lost its port pin
  entirely with the justification written down, `sid:9100002` kept a *list* of three observed ports
  with the reason stated, `rev:` bumped, and the FP-surface reclassification **dated** in the
  README. D07's own reading is the right one: the only format with a lifecycle is the only format
  with a forcing function. Sigma rules in that repo have **1 commit each** — none has ever been
  modified — and the documented `experimental → test → stable` ladder has never been traversed.

### F-10 · MEDIUM · [RELIABILITY] — D06 and D08 carry a declared verification deficit that the catalog must inherit

Per `07-research-coverage.md`: 14 of 15 researchers were terminated by HTTP 429 at ~14:35; 21 of 33
reports had been persisted; **D06 and D08 were among the 12 missing** and were written after
resumption under instruction to "not re-research, write immediately from evidence already in
context, and mark `UNVERIFIED` rather than go fetch". The document states explicitly that resumed
reports "may have less second-pass verification" and that **"o pesquisador de D04/D06 estava
validando números de linha"** when interrupted.

Practical grading I would apply:

- D06's **aggregate counts** (1,452 files, 207 stubs, 23 top-level keys, 163 scalar-type
  violations, 3 duplicate GUIDs with the file paths named, `description-detailed` 343 vs
  `description_detailed` 23) are low-risk: they are the output of parsing passes, not line
  citations, and several are of a kind nobody would invent — in particular the two-separator field
  name and `Creates Poetry` as a tactic.
- D06's **file:line citations** are the ones to sample first in Phase 3 evidence review.
- D08 additionally declares a **chain of custody**: §Limitações item 2 states that the detailed
  reading of §1/§5/§6/§9/§10 was performed by a sub-agent of the same session, and that the author
  independently verified only repo identification, file inventory and line/file counts — "não reli
  pessoalmente cada um dos 46 YAML". The verbatim quotes and field counts come from that sub-report
  and are nonetheless marked `[FATO]`. Declaring this is good practice; the catalog should carry
  the grade, not drop it.

### F-11 · MEDIUM · [RELIABILITY] — Two numeric/schema inconsistencies inside agent 10's three reports, both resolvable, one with a real consequence

- **Modifier count.** D01 §9.3 states pySigma 2.0.1 `modifiers.py:666-700` registers **"32
  identificadores"** and then enumerates them. I counted the enumerated list: **33**. D02 §5.3
  states **33** for the same dict and enumerates the identical set. The list is right in both; the
  numeral in D01 is wrong. Record **33**.
- **Correlation types — a real drift neither report flags.** D01 enumerates **7** correlation types
  from the normative JSON Schema (`event_count`, `temporal`, `temporal_ordered`, `value_count`,
  `value_sum`, `value_avg`, `value_percentile`). D02 enumerates **8** enum members in pySigma —
  adding `VALUE_MEDIAN` — plus a `SigmaCorrelationTypeLiteral` of **10** strings including
  `temporal_extended` and `temporal_ordered_extended`, which are not enum members. Both are
  presented as `[FATO]` with sources, and both are probably right about their own source. The
  consequence is concrete and unstated: a correlation rule using `value_median` or the extended
  temporal literals may be accepted by pySigma and **rejected by the JSON-Schema gate** that
  SigmaHQ's own CI pins at tag `v2.1.0`. This belongs in the catalog as an **open spec↔
  implementation drift**, alongside the three D01 §13 already names (`attack.stealth` vs the tag
  appendix; schema self-declaring V2.0.0 while pinned at `v2.1.0`; `utf16le`).

### F-12 · LOW · [RELIABILITY] — A template artifact survived into D03, which raises the prior for copied figures across the D-series

D03 §2, row "Stars / forks", reads literally: `11229 / 2851 → **não**; são 217 / 54`. 11,229/2,851
are **D01's** figures. The researcher pre-filled a shared table template with the previous report's
values, caught it, and corrected it *in place* instead of cleaning it. The self-correction is
creditable and is evidence of real checking. It is also direct evidence that a shared table
template was in use across agent 10's three reports — so other small table figures in that group
deserve a sampling pass.

### F-13 · LOW · [SUBSTANCE] — Content-level lifecycle hygiene defects are reported with enough specificity to be actionable, and three of them generalize

Worth carrying forward because each is a cheap validator in any detection pipeline: 5 rules sitting
in `deprecated/` without `status: deprecated`; 1 rule in `rules/` carrying
`detection.threat-hunting`; 237 files with non-ISO `date:` (all outside active directories); 6
files with inline comments after the `level:` value, which parse correctly but poison naive greps
(D01 §13). D05's equivalent class is different in kind and more interesting: `TODO`s **inside the
schema** — `RiskObjectType`: *"TODO: Where is this enumeration documented in product?"*,
`SecurityDomain`: *"TODO: Where are these defined in product?"* — i.e. the schema authors cannot
locate the authoritative definition of their own central enums in the product.

### F-14 · INFORMATIONAL · [RELIABILITY] — D07 is the highest-evidence report in the corpus and its subject is the smallest

D07 is the only report that built its own tooling and ran it over the subject: an independent Sigma
parser across all 11 rules (UUID version/variant, required+recommended field presence, selection
reference), a duplicate-key-detecting YAML loader (two duplicates flagged at line 21 of one file),
extraction of all embedded ```yaml blocks from six pages matched by rule `id` and diffed against
the canonical files (**11/11 byte-identical** — the drift the repo warns about has not occurred),
per-fixture checking of each of four platform translations, and `git log` per rule file (**1 commit
each**). It found three defects the subject's green CI could not. The subject is a 23-commit,
1-star, single-author repository.

The lesson for the consolidation is about method, not about the subject: **report quality in this
corpus tracks whether the researcher ran something, not how large or famous the project was.**
D08 — same category of subject, opposite method (nothing run, by briefing rule) — reaches
defensible conclusions that are necessarily inferential, and says so.

### F-15 · INFORMATIONAL · [SUBSTANCE] — Four patterns in the corpus are directly transplantable to any detection pipeline, independent of product

Recording these because they are the parts of the corpus that survive the removal of every vendor:

- **Exceptions as versioned, self-validated data** (D01 P7): `tests/sigma_cli_conf.yml` with
  `validators: [all, -x, -y]` + `exclusions: {rule-id: validator}` (~57 entries grouped by
  category comment, one with an expiry: `# remove after pySigma 1.0.0 release`), and
  `known-FPs.csv` whose hygiene is itself checked. Validation debt becomes countable.
- **Referential integrity in YAML without a database** (D05 §10.3): closed enums generated from the
  repository at load time, so a detection pointing at a nonexistent story, baseline, Atomic GUID or
  replacement content is a **build error**.
- **Layered declarative validation with typed severity and ID-scoped exclusion** (D02 P-01), where
  `HIGH` has a specific documented meaning — *will* cause a problem, or **the rule matches
  nothing** — which is what makes severity usable as a CI policy rather than a style opinion.
- **Bidirectional testing against real telemetry** (D01 P5): per-rule positive samples with an
  expected count, plus shared clean-OS baselines asserting zero matches with registered exceptions.
  Plus D01's own hard-won lesson: **arm the gate from the first rule**, because retrofitting is
  politically impossible later.

One caution on `all` as a validator set (D02 §10.2): the three TLP validators are **mutually
contradictory by construction** — running `all` reports every TLPv2 tag as invalid under
`tlpv1_tag` and vice versa, which is why SigmaHQ disables two of them. `all` is the set of
available checks, not a coherent policy.

---

## 4. Conflicts adjudicated

### 4.1 The D05 schema conflict — **dissolved, not resolved; and the agreement is not corroboration**

**The premise I was given is false.** D05 does not claim otherwise; D05 claims the same thing D08
claims, in stronger terms and first.

D05 §1 finding 1, verbatim: *"Os campos `tags:` (dict aninhado), `rba:`, `confidence`, `impact`,
`risk_score` e `datamodel:` **não existem mais** — zero ocorrências em 2.186 detecções. Foram
substituídos por um schema **plano** com `finding:` e `intermediate_findings:`."* D05 §9.1 repeats
it as a boxed *"Correção importante de premissa"* and D05 §17 lists the exact commands with their
outputs (`grep -l '^tags:' detections/*/*.yml | wc -l → 0`, same for `^rba:`, `^datamodel:`, and
`confidence:|risk_score:|impact:` → 0; `grep -l '^finding:' → 1083`).

**Evidence strength — D05 is the stronger document, and it is the only document.** Four reasons:

1. **It is the primary reading.** D05 inspected the Splunk repository. D08 inspected a different
   repository and *cites* D05 (§10.4, §18.3). D08 contributes no independent observation of the
   Splunk schema.
2. **Its numbers are internally checkable and they check out.** `finding:` present in 1,083 files
   = TTP 1,068 + Correlation 15, which is exactly what the schema's `type`→alert-shape invariant
   predicts (*TTP: finding + optional intermediate findings; Anomaly: intermediate findings only;
   Correlation: finding only; Hunting: neither*). A report written from memory does not produce an
   arithmetic identity between two independently counted quantities.
3. **It carries detail only file reading yields.** The 336 KB schema file name; 19 required fields
   enumerated; 32 top-level fields in the canonical order **enforced by `.yamlfieldorder` +
   `scripts/enforce_yaml_field_order.py`**; the `EsTokenString` validation rationale quoted verbatim
   (unbalanced `$` delimiters, and the requirement that at least one `$field_name$` token exist);
   enum cardinalities that differ per schema for the same enum name (`AllContentEnum` = 3,192 in
   the detection schema, 356 in Story, 1,030 in Baseline) — which is the signature of dynamically
   populated enums, and is the kind of asymmetry nobody invents.
4. **It preserves the legacy forms with locations rather than denying they existed.** `rba:` in 170
   and `tags:` in 361 of the 380 `removed/` files; the first-generation
   `confidence`/`impact`/`risk_score`/`observable` spec in `deprecated/yaml-spec/detection_spec.yml`,
   quoted. It then reads the three generations as a design evolution (per-rule score → per-entity
   score → separating *alerting* from *scoring*, with `type` making the invariant build-checkable).
   This is what a careful reading looks like, and it also explains why a reviewer working from
   recollection of the Splunk schema would expect `rba:`/`tags:` to be present: **they were, until
   recently, and they still are in `removed/`.**

**What the catalog should record:** the current (G3) schema as D05 §9.1 describes it, as a
**single-source primary observation at high confidence** — not as "corroborated by D05 and D08".
D05 and D08 were produced by the same researcher (agent 12), with D08 written after the 429
interruption from evidence already in context. Their agreement adds zero independent evidence.

**One precision the catalog must preserve** or it will create a false contradiction later:
`datamodel:` does not exist as a **field** (0 of 2,186), while **1,106 detections (50.6%) mention
`datamodel` inside the `search` SPL** (D05 §9.3). Field absence and SPL usage are different claims
about different things. Both are true.

**Remaining gap, recorded as such:** `contentctl-ng==1.1.1` is closed-source with no public
repository and no declared licence, so the *mapping* from schema fields to generated
`savedsearches.conf` stanzas (`finding` → `action.notable`, `intermediate_findings` →
`action.risk`) is `[DOC]`-grade in D05's own labelling, read from schema descriptions rather than
from generator code. D05 flags this correctly in §13 and §16.

### 4.2 Correlation type inventory — **both interpretations recorded, evidence insufficient**

D01: 7 types, from `[spec-repo] json-schema/sigma-correlation-rules-schema.json`.
D02: 8 enum members (incl. `VALUE_MEDIAN`) + 10 accepted literals (incl. `temporal_extended`,
`temporal_ordered_extended`), from `sigma/correlations.py:36-65`.

Both are plausibly accurate about their own artifact, and the artifacts are versioned
independently. **Neither report notices the divergence**, which matters because D01 flags three
other spec↔implementation drifts and would plainly have flagged this one had it been seen — so the
omission is an oversight, not a judgement.

**Missing evidence to settle it:** the `type` enum in the correlation JSON Schema at the exact tag
`v2.1.0` that `.github/workflows/sigma-validation.yml:5` pins, read against pySigma 2.0.1's
`SigmaCorrelationType`. One file fetch each. Until then record **both**, plus the operational
consequence: a `value_median` correlation may convert and fail schema validation.

### 4.3 Parameterization — **no conflict; a scope correction**

D04/D06 say named parameters are absent from both corpora and that neither is reusable as a
template without manual editing. Nothing in the corpus contradicts this, and I confirmed the
supporting numbers are consistent across both reports. The correction is one of scope, not of fact
(F-05): Sigma's `|expand` placeholders and Splunk's generated `_filter` macro are adjacent
mechanisms in *other* references, so "absent from both hunt corpora" is right and "absent from the
corpus" would be wrong.

### 4.4 Non-conflicts I checked and found consistent

- D01's description of pySigma internals against D02's — consistent throughout (same author, so
  this is a coherence check, not corroboration): modifier set, condition grammar precedence,
  `them` handling, quantifiers limited to `1|any|all`, rejection of pipe syntax, validator counts
  (31 core + 51 SigmaHQ).
- D01's `logsource: {}` is schema-valid (no `required`, no `additionalProperties: false`) against
  D02's `SigmaLogSource` invariant that at least one of category/product/service must exist. These
  are not in conflict: the **implementation is stricter than the normative schema**, which is
  itself a finding both reports handle correctly.
- D05's `ls macros/ | grep -c '_filter'` → 0 against D05/D08's "`_filter` macro in 100% of rules" —
  consistent: the macros are *invoked* by all 2,186 detections and *generated by the build*, not
  stored.

---

## 5. Claims I could not verify

Recorded as unverified, not as doubtful. All are external-fact claims that my mandate forbids me
from re-researching, and none changes a conclusion above.

1. **Repository metrics and dates across all eight reports** (stars, forks, last push, release
   cadence, HEAD commit hashes, the 2026 dates throughout). Not checkable from here. The one I
   would sample first is D03's, for the reason in F-12.
2. **D03's version incompatibility** — sigma-cli 3.1.0 pinning `pysigma <2.0.0` against pySigma
   2.0.1. High-consequence for anyone building a pipeline, trivially checkable against PyPI, and
   not checked by me.
3. **D05's `contentctl-ng` closed-source claim** (PyPI package with no public repo, no licence
   metadata, `requires_python >=3.14`) and the declared freeze of `splunk/contentctl`. This is the
   load-bearing fact behind "the content is Apache-2.0 but the build is not reproducible from open
   source", which is D05's most consequential weakness for external reuse.
4. **The internals of `contentctl-ng`** — how replay is executed, how the `_filter` macro is stubbed
   during testing, how `--mode CHANGED` resolves dependencies, how dynamic enums are populated.
   D05 marks all of these as inference and names them in §16. Unverifiable by anyone without the
   source, so this is a permanent gap rather than a sampling target.
5. **D08's "0 of 46 rules would pass `sigma-cli check`".** D08 §Limitações item 5 states plainly
   that no tool was run (per the briefing's own prohibition), so the claim is inference from
   observed defects — ~23 hyphenated tactic tags, `name:` absent from all 46 while the correlation
   syntax requires it, deprecated pipe-aggregation, three coexisting backslash-escape conventions.
   The reasoning is sound and I would expect it to hold, but **the catalog must record it as
   inferred, not measured.** Same grade for "rule X will never fire" and "rule Y matches every
   failed authentication": those are readings of boolean logic, not measurements.
6. **All external URLs cited by D08** — three IAPS papers, the GTIG blog, the Unit 42 post, the
   Microsoft `2026/03/06` post, the Nebulock repos, MITRE CTID posts. D08 fetched none and says so.
   This includes the extraordinary Case 6 claim (Hugging Face / OpenAI, "first publicly disclosed
   and verified case of AI models autonomously compromising an uninvolved third party
   end-to-end"), which rests entirely on one policy paper. D08 hedges it correctly in the right
   place.
7. **D01's JSON Schema version drift** (schema self-titled "V2.0.0 (2024-08-08)" while CI pins tag
   `v2.1.0`). Specific and plausible; one fetch would settle it.
8. **D04's licence reading (ELv2)** and D06's (MIT). Both reports mark their interpretation as
   non-legal-advice, and D04 explicitly flags as `UNVERIFIED` whether "software" in ELv2 covers
   rule/hunt *content* the way it covers code. Correctly handled; leaving as is.
9. **Whether any KQL query in D06's corpus is actually invalid.** D06 is careful here and I endorse
   the phrasing: it does not claim invalid KQL exists, only that **nothing in the repository would
   prevent it**, and that the observed metadata-error pattern makes systematic KQL verification
   unlikely. That is the correct epistemic position and should survive into the catalog unaltered.
10. **D07's independent-tooling results.** I could not re-run D07's parser, duplicate-key loader,
    embedded-vs-canonical diff or fixture checks. I did verify that its three defect claims are
    internally coherent, mutually independent, mechanically explicable, and each accompanied by a
    named fix — which is as far as review can take them without the repository.

---

## 6. Consolidated detection-engineering model

What the corpus actually supports, stage by stage, with **demonstrates** reserved for a reference
that shows the transition happening and **documents** for one that describes it.

| Stage | Demonstrates | Documents only | What nothing in the corpus does |
|---|---|---|---|
| **1. Hypothesis** | — | D04 (3 hunt methods in README, **no TOML field recording which**; hypothesis fused into `description` prose); D01 (140 peer-reviewed hunting hypotheses, as rules, with no plan/pivot/correlation) | Nobody separates hypothesis from description, or records a falsification criterion |
| **2. Hunt query** | D04 (143 hunts, 246 queries, ES\|QL-dominant, 96.5% with an explicit window, frequency/rarity analysis enforced by a `KEEP`-or-`STATS…BY` gate); D06 (1,245 real queries, richest KQL repertoire: `join` 25%, `make-series` 4.7%, `series_decompose*`, `externaldata`) | — | No named parameters (F-05); D06 has no window in 68.7% of queries; no result/finding artifact in either |
| **3. Hunt → detection** | **D07 only**, at query-text level: constraint demotion (parent-process constraint moved from logic into tuning prose + URL constraint added — precision-in-one-environment becomes recall-across-environments); constraint inversion (positive parent allowlist → negative "anything but managed deployment", with a durability argument); verbatim promotion (`finger.exe` + `@`, `level: high`). Also the **narrowing measurable**: 34 hunt-technique citations → 13 detection-technique citations, surfaced rather than hidden | D04 (explicitly out of scope: "pivot into the UI"); D05 (`type: Hunting` exists as a content class, no promotion mechanism) | **The promote/don't-promote decision is recorded nowhere.** D07: 5 of 7 queries dropped, no `promoted: false`, no rejection note, no backlog — including two the author's own notes rate highly |
| **4. Validation (form)** | D01, D02, D03, D05, D07 — see F-01 | D08 (prescribes to the reader, never runs) | Satisfiability; filter effectiveness; duplicate YAML keys; declared-vs-implemented telemetry (F-03) |
| **5. Test (behaviour)** | **D05** (attack data → HEC replay → container → assert count; `expected_results: 0` = FP test in the same mechanism; 95.4%; `exit 1` gate); **D01** (470 EVTX positive at 13.7% + 7 clean baselines for FP, Windows-only, `low` exempt, gate disarmed) | D07 (11 fire/quiet fixtures, **0 executed**, with near-miss quiet events drawn from each rule's own FP list — good test design that nothing runs) | Recall. `match_count: 1` proves non-vacuity, not coverage. D05's `--mode CHANGED` means transitive regression (a shared macro change breaking untouched detections) is not gated |
| **6. Deploy / package** | D05 (`contentctl-ng build` → `DA-ESS-ContentUpdate.tar.gz` → Splunkbase/ESCU, with `appinspect` comparing against the previous release); D01 (5 ZIPs sliced from **ordered** `status × level` enums — zero manual curation) | D03 (`sigma convert -f savedsearches` can emit importable artifacts) | D01's hunting rules are in **no** release package although the script supports it; D07 has 0 releases, 0 tags |
| **7. Tune** | D01 (`known-FPs.csv`: 87 empirically observed FPs, self-validated); D07 (Suricata `rev:` cycle forced by adversary infrastructure rotation, n=1) | D04 (`notes` prose: pivot/tuning/FP/telemetry-caveat all in one untyped `list[str]`, FP discussed in 11.9% of hunts); D05 (`_filter` macro at 100% as the designed tuning seam) | No feedback loop learns from a FP anywhere. D06 has no `notes`-equivalent field at all |
| **8. Retire** | D01 (`deprecated/` 172 + `unsupported/` 87, generated index, monthly cron, inline reasons); D05 (`deprecation_info` + 380 tombstones + build-time removal-version check) | D07 (ladder documented, never traversed; nothing `stable`, nothing `deprecated`) | D08: all 46 rules permanently `experimental` |

**Three invariants the corpus establishes with enough independent support to treat as load-bearing:**

1. **What is validated is what is complied with.** Elastic validated ES|QL syntax and
   `KEEP`/`STATS…BY` → zero violations on those axes; did not validate types, MITRE IDs or links →
   a type violation is *attested in its own test file* and the ATLAS links 404. Sentinel validated
   almost nothing → 163 type violations, 3 duplicate GUIDs, 7 invented tactics, one field with two
   separators. Splunk validated field order, schema closure and referential integrity → those
   classes of defect do not appear. SigmaHQ validated field names per logsource → that class
   disappears; it did not validate satisfiability → an unsatisfiable `status: test` rule ships.
   **Every field of any proposed schema must be born with the test that enforces it, or it will not
   exist in practice.**
2. **What is indexed is what is retrievable.** Elastic indexed `mitre` → technique lookup is O(1);
   did not index `integration` or `language` → telemetry lookup is a 143-file scan. Sentinel
   indexed nothing → every query is a 1,452-file scan. Corollary stated well by D06: **every filter
   you expose must be answerable from the index.**
3. **State and type must never live in free text.** The two worst retrievability defects in the
   corpus are Sentinel's 207 migration stubs — lifecycle state encoded in `description`, which is
   the field semantic search uses, producing 14.3% structural false positives — and Elastic's
   `notes`, where the critical caveat "AWS redacts `user_data`" is indistinguishable from "review
   the results". Both are real knowledge made inaccessible by a missing field.

**On the deterministic/generated split**, the model I would defend, as the union of D02 §15.3 and
D07's empirical defects:

- **Deterministic (code), no model involvement:** YAML load with duplicate-key rejection (before
  parse); typed metadata; modifier existence and combination sanity; condition parse; orphan
  detection and dangling reference; selector resolves to something; wildcard-vs-modifier; ATT&CK ID
  existence against a snapshot; regex compilability in the target engine; field name against the
  target pipeline (with `StrictFieldMappingFailure` **on by default**, correcting the original's
  weakest point); query syntax in the dialect; target expressiveness; **plus the three the corpus
  shows are missing** — predicate satisfiability, filter effectiveness, and declared-vs-implemented
  telemetry cross-check.
- **Enumerate, never generate:** logsource triple, category, modifier, field name (given a
  pipeline), backend, output format, correlation method, ATT&CK ID, entity type. All finite, all
  queryable. Free generation over a finite set is the cheapest avoidable error source in the corpus.
- **Genuinely a model's job:** hypothesis formulation; the promote/don't-promote decision and its
  recorded rationale; the precision↔recall rebalance at the hunt→detection boundary; writing the
  FP/tuning/caveat prose; and classifying existing untyped prose into typed fields.
- **Nobody's job, and must not be claimed:** that a converted query finds data in a real index, and
  that a rule detects the intended behaviour. Both are assertions about an environment. Only
  execution settles them, and only D01 and D05 execute anything.

---

## 7. What the consolidated catalog should record

**Per reference** — category, and the four validation layers scored separately (never one
"validated" flag): the F-01 table is written to be lifted directly.

**Schemas** — four records, each with its authority level and its evidence grade:

| Schema | Record | Grade |
|---|---|---|
| **Sigma rule** | Normative JSON Schema: `required: ["title","logsource","detection"]`, `detection.required: ["condition"]`, **no** `additionalProperties: false` (custom fields legal, and used: `regression_tests_path` in 470 rules), `logsource` with no internal `required` so `logsource: {}` is schema-valid. SigmaHQ *convention* hardens this to 10 required fields and is explicitly **not** part of the spec. pySigma is stricter than the schema (≥1 of category/product/service). Enums: `status` ×5, `level` ×5, `related[].type` ×5. **33** modifier identifiers (not 32). Zero adoption: `fields`, `name`, `taxonomy`, `license`, `scope`, `correlation` | High — line-anchored, internally consistent, cross-checked against the implementation description |
| **Splunk EventBasedDetection** | 32 top-level fields in build-enforced canonical order, 19 required; `type` ∈ {TTP, Anomaly, Correlation, Hunting} **determines** the permitted `finding` / `intermediate_findings` / `threat_objects` combination; `finding:` in 1,083 = TTP 1,068 + Correlation 15; `EsTokenString` validates `$token$` balance and non-emptiness; **no** `tags`/`rba`/`confidence`/`impact`/`risk_score`/`datamodel` **fields** (0/2,186) while `datamodel` appears in 50.6% of `search` bodies; `additionalProperties: false`; closed enums generated from the repo | High, **single-source** — see §4.1. Do **not** record as corroborated by D08 |
| **Elastic hunt TOML** | Single `[hunt]` table; 10 fields in 143/143 (`author, description, integration, uuid, name, language, query, notes, mitre`) + `references` in 30/143; zero structural variants; plain `@dataclass`, **no type coercion** (the same repo uses marshmallow for its detection rules); `language` is **per-hunt, not per-query**, ambiguous in 46 multi-query hunts | High on the schema itself; **sample the file:line citations** (F-10) |
| **Sentinel hunt YAML** | No specification anywhere in the directory; the only normative doc (`QUERY_TEMPLATE.md`, 2021-02-01) describes a `// Name:` comment format **no file uses**. 23 top-level keys; only `description` universal; `id`/`name` 99.9%, `requiredDataConnectors`/`query` 85.7%, `tactics` 74.8%, `relevantTechniques` 52.8%, `version` 35.6%, `entityMappings` 11.6%, `metadata` 9.6%; `description-detailed` (343) **and** `description_detailed` (23); 207 query-less migration stubs; 3 duplicate GUIDs; 163 scalar-where-list | Medium-high on aggregates; **lowest verification grade in the corpus** (F-10) |

**Open drifts to carry forward, each with the one fetch that would close it:**
spec↔implementation on correlation types (`value_median`, extended temporal literals) — §4.2;
`attack.stealth`/`attack.defense-impairment` used in 1,508 tags and absent from the v2.1.0 tag
appendix, while `attack.defense-evasion` which the appendix lists has **zero** active uses;
JSON Schema self-titled V2.0.0 pinned at tag `v2.1.0`; `utf16le` in spec, absent from the
implementation; sigma-cli 3.1.0 `pysigma <2.0.0` vs pySigma 2.0.1.

**Corroboration accounting** (F-06) — record author grouping next to every cross-report agreement:
agent 10 = D01+D02+D03, agent 11 = D04+D06, agent 12 = D05+D08, agent 7 = D07. Only D07 ↔ the
D01/D02 analysis crosses an author boundary.

**Evidence grading** (F-10) — flag D06 and D08 as second-wave reports with declared reduced
second-pass verification, and D08 additionally as carrying a declared sub-agent chain of custody
for its verbatim quotes and field counts.

**Never record as measured:** D08's `sigma-cli check` failure prediction and its per-rule firing
claims (inference from static reading, correctly declared as such); any statement that a converted
query will match data.

**Record as the corpus's single best-evidenced negative result:** D07's ES|QL translation of its
own flagship detection does not fire on its own canonical true-positive fixture, while the Sigma,
KQL, SPL and LogScale forms of the same rule do. That one fact carries F-01, F-02, F-03 and F-04
simultaneously, and it was found by a reviewer who ran something.

---

*No file outside this review was modified. No recommendation is made about the project that
motivated the research.*
