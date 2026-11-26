# AI Security Review — Phase 2 corpus audit

> **Reviewer role:** AI Security Reviewer. I authored none of the reports below.
> **Scope:** prompt injection end-to-end · least privilege as enforced · query/collection execution
> safety · approval gates · audit and non-repudiation · credential handling and supply chain ·
> excessive agency — **and** whether the reports making those claims are reliable.
> **Date:** 2026-10-13 · **Method:** static reading only. Nothing was executed, installed, fetched
> or tested. No exploit steps are produced. No credential or secret value appears here.
> **Severity key:** CRITICAL = a downstream phase would get a material conclusion wrong, **or** a
> control believed present is absent · HIGH = materially shapes the design or adoption choice ·
> MEDIUM = shapes implementation · LOW / INFORMATIONAL = record it.
> **Every finding is labelled `[SUBSTANCE]` or `[REPORT]`.**
> **Rule R1 is applied throughout** (from `reviews/harness-architecture-review.md`): a control is
> recorded against its **enforcing artifact** — the file:line of the test or CI step that fails when
> the control is removed. No enforcing artifact ⇒ **DECLARED**, never IMPLEMENTED.

---

## Executive Summary

The corpus contains exactly **one reference that gets the shape of the problem right at the level of
types** (C06), **one that gets it right at the level of authority** (B03), and **one that gets it
right at the level of query construction** (C07) — and no reference that does all three. Every other
reference in my corpus either has no execution-policy layer at all (C05, C08), relies on the backend
to be the security model (C08 explicitly, C05 and C07 by delegation), or confuses *hiding* a tool
with *denying* it (C03's `visibility:["app"]`).

The single most important structural conclusion is the one the harness review already reached from a
different direction and that my corpus confirms from four more references: **once the policy engine
is sound, the attack surface migrates to the projection that feeds it.** B03 has the best policy
engine in the corpus — `PolicyInput` is frozen, seven typed fields, zero free-text, so injected prose
cannot reach the gate — and the 14-line `build_policy_input` that feeds it under-feeds the one field
that was supposed to catch injection. The consequence is concrete and must not be softened: B03's own
`docs/THREAT_MODEL.md:84` claims *"injection flag ⇒ HITL-005 ⇒ forced human gate, regardless of
severity"*, and that claim is **false on route R-020**, which is precisely the route an attacker wants.
I adjudicate it UNSUPPORTED, agreeing with B03's own W1, and I add the R1 finding the report does not
state: the test that would prove layer 3 (`test_injection_forces_approval_despite_low_severity`) does
not assert which rule fired and runs in offline mode where R-020 is unreachable by construction — so
**there is no enforcing artifact for that control on the path that matters, and it must be catalogued
DECLARED.**

On **least privilege as enforced**, the ranking inverts the documentation in three of four cases.
C06 is first and is the only one where the narrowing is a property of the *type system* (no protobuf
field exists to carry a query body) rather than of runtime validation. C02 is second: `tool_filter.py`
has fixed documented precedence, fails closed on unclassified tools, and fails *fast* on an unknown
name — but its API-scope layer is actively misleading, because `Real time response:read` opens
sessions and executes commands, and a read-annotated tool (`falcon_search_ngsiem`) requires
`NGSIEM:write` and survives `--read-only`. C07 is third: the *mechanism* is good and structurally
tested, the *default* is `read_only=False`. C01 cannot be ranked at all — it is documentation, and its
triage collection is pure delegation (*"any tool your existing permissions grant you"*) with no
documented way to give the agent less than the human. C05 is last and has no posture layer whatsoever.

On **approval gates**, my verdict is that **neither mechanism in the corpus transfers informed
authority, and they fail in complementary directions.** B03's `interrupt()` is not a tool, so there is
no call to decline, and the payload shown to the human is built in code from validated state — the
information is server-authored. But the console that exercises that authority has **no
authentication** (`docs/THREAT_MODEL.md:264`) and renders the raw alert title through
`unsafe_allow_html=True` (W9). C06 binds the approval cryptographically to the concrete operation
(injective length-prefixed SHA-256, single-use, consumed *before* execution, TTL from `CreatedAt`) and
the agent holds no `Create`/`Decide` verb at all — but because the `approve` CLI creates and decides
in one invocation (**G-2**), the human must type the exact target fields, and the only natural source
of those fields is the agent. The fingerprint then works perfectly on the attacker's operation. C06's
own phrasing is the right one and I adopt it: **the approval moves the decision, not the information.**
The minimum sound design is the union — C06's binding plus B03's server-authored payload plus a split
`request`/`decide` where the pending request is created from server state.

Three findings I rate CRITICAL. (1) B03's injection→HITL claim is false on the attacker's route and
has no enforcing artifact — a control believed present is absent. (2) C05 is not a hardening candidate
but an anti-pattern catalogue: `run_vql` admits any string containing the substring `SELECT`, the
project's own audit says *"VQL injection — Current mitigation: None"*, `generate_api_credentials`
returns a private key **in the tool response body**, and `deploy_agents_ssh`/`winrm` let a model
compose a host list and install remote-control agents against it. (3) a **report-reliability** finding
that constrains mandate items 2, 3 and 7 entirely: **C05, C06, C07 and C08 are four reports by one
author (agent 9), including the three-way Velociraptor comparison.** The comparative verdict, the
least-privilege ranking and the query-safety assessment are one reading expressed four times. Nothing
in the corpus cross-checks them, and the catalog must not read agreement between them as corroboration.

Two further findings cut across the whole corpus and were not visible from any single reference.
**First, R1 needs a polarity check.** B02's authentication is fail-open by design, and its test suite
*tests that* — `test_open_access_when_no_key_configured` (`tests/test_phase7_fixes.py:67`) and
`test_get_jobs_never_requires_auth` (`:81`). An enforcing artifact exists; it fails when the control is
**added**. R1 as written ("the test that fails when the control is removed") would score this as
IMPLEMENTED. The catalog must therefore record not only *whether* a test pins the behaviour but
*which* behaviour it pins. **Second, the adoption path diverges from the security guidance in five
references by three different authors** — C07 ships `SSL_VERIFY=false` in `.env.example` against its
own README; B02 omits `SENTINEL_API_KEY`, the single variable that controls authentication, from
`.env.example` while the README documents it; C05's README offers the `administrator` role; C03/B04's
docs instruct exposing an unauthenticated endpoint through a `cloudflared` tunnel; and C04's shipped
Dockerfiles bind `0.0.0.0` and pin `CONTAINER_MODE=true`, defeating the loopback default the code
provides. The documented security guidance and the documented adoption path point in opposite
directions, and the adoption path is the one operators execute.

The reports themselves are, on security, better than the instrument that commissioned them. The
Phase-2 brief made §11 "Security and Governance" a mandatory section and listed *"segurança de
execução"* as a rubric row, so silence on execution safety would be meaningful — but the brief has
**no row for prompt injection, credential handling, supply chain, approval-gate design or audit
non-repudiation**. Per **M-10b**, silence on those dimensions is "not asked", not "not present". The
corollary matters more here than the caveat: agent 9's four adversarial `RISCOS` sections, C06's nine
named gaps G-1…G-9, B03's sixteen weaknesses and A06's independently-caught CI scope exclusion were
**all volunteered**. That raises their evidential weight rather than lowering it.

---

## Method and what I read

**Read in full, or in every section bearing on my mandate** (§7 agent/MCP architecture, §10
validation, §11 security and governance, §13 weaknesses, §14 patterns, §16 risks, §18 assessment):
**B03** (`projects/B03.md`, §3 trust zones, §11.1–11.8 in full, §13 W1–W16 in full, P4/P5/P6/P13,
§12), **C05** (§7.2–7.5, §10, §11.1–11.3, §12), **C06** (§7.1–7.9 in full, §10, §11.1–11.4 incl.
G-1…G-9 in full, §13.1, §14.3, §14.4), **C07** (§7.1–7.4, §11.1–11.4, §12, §14.6 three-way
comparison), **C08** (§7.2–7.3, §11.1–11.4), **C01** (§11 in full), **C02** (§10, §11.1–11.5 in
full), **C03** (§7.1–7.4, §11, §13), **A06** (§5.4, §10.1–10.6, §11, §13).
**Read for security-relevant content only** (§11 security, §13 weaknesses, §10 validation, §14
patterns, §16 risks, plus every section discussing injection, credentials, authentication, approval,
audit, tool permissions or query construction): **B01**, **B02** (the two contrast harnesses),
**B04**, **C04**, **D05**. These five were read by a delegated extraction pass whose output I
verified against the reports' own section structure before using it; every citation below is quoted as
the report gives it, and I distinguish throughout between citations **into the subject repository** and
citations **into the report**. One scoping fact matters for B04: it explicitly **defers**
authentication, privilege scope and the credential model to C03 (*"Autenticação, escopo de privilégio e
modelo de credencial: **C03 §11**"*), so B04's auth evidence is a same-author cross-reference, not
first-hand.

**Constraining documents read first:** `07-research-coverage.md` (authorship map — the controlling
constraint on this review), `reviews/harness-architecture-review.md` (rule R1, plus its findings H5,
M5, and prescription 11 on the state→policy projection), `reviews/methodology-review.md` (M-10b),
`_researcher-brief.md` (to establish exactly which security dimensions the instrument demanded), and
`00-current-architecture.md` §4.4, §4.5, §6.

**What I did not do.** No project was executed, installed, fetched or re-researched. No WebFetch
adjudication proved necessary: the one place two reports could have been played against each other —
C03 and B04 on `validateEsql`'s `fetch_size` — is **same-author** (agent 6) and therefore not an
independent cross-check to adjudicate in the first place. Every exploitability question that would
require running something is recorded in §Claims I could not verify, unresolved.

**Authorship map, as it bears on this review** (from `07-research-coverage.md`):

| Agent | My corpus | Consequence for this review |
|---|---|---|
| 9 | **C05, C06, C07, C08** | Four of my eleven primary reports, incl. the 3-way comparison. One reading. |
| 8 | **C01, C02** | Sentinel↔Falcon comparison is intra-author. |
| 5 | **B02, B03** | B03's praise of its own subject is not corroborated by B02. |
| 6 | **B04, C03, C04** | The whole Elastic stack assessment is one reading. |
| 3 | **A05, A06** | A06's governance verdict is intra-author. |
| 4 | **B01** | Independent. |

**Only B01 is an isolated reading in my corpus.** Every security claim I report is therefore
single-source unless I explicitly mark it as a **cross-author convergence**, which I do in three
places (§Conflicts adjudicated).

---

## Findings

> Finding IDs are stable identifiers, assigned in the order the findings were established, and are
> **not** ordered by severity — S-20 through S-28 came from the second reading pass (B01, B02, B04,
> C04, D05) and S-29 was established earlier. Severity is on each heading. The CRITICAL findings are
> **S-01, S-02, S-03 and S-20**. There is deliberately **no S-19**: that identifier was reassigned to
> S-29 when the second pass renumbered, and no finding was dropped — 28 findings, S-01…S-18 and
> S-20…S-29.

### S-01 · CRITICAL · `[SUBSTANCE]` — B03's layer-3 injection defence is unwired on route R-020, its threat model claims the opposite, and no enforcing artifact exists for it on any LLM path

**Adjudicated as the mandate requires.** The claim at `docs/THREAT_MODEL.md:84` — *"injection flag ⇒
HITL-005 ⇒ forced human gate, **regardless of severity**"* — is **false**, and false exactly where an
attacker wants it false.

The mechanism, with the report's file:line evidence into the subject:
- `untrusted_content_flagged` reaches `PolicyInput` from **one** source: `enrichment_results`
  (`src/agents/supervisor.py:107`).
- Route `R-020` (`src/agents/supervisor.py:150-163`) **skips enrichment** when the triage LLM returns
  `category=benign_or_false_positive` **and** `severity ≤ low` **and** `confidence ≥ 0.70`.
- On that route none of `HITL-001..005` can fire: severity is below threshold, confidence is above the
  floor, there are no proposals (enrichment was skipped, so `HITL-002` has nothing to match), and the
  injection flag is `False` by construction. `ALLOW-000-default` → `R-040` → reporter → `COMPLETE`,
  with **no human gate**.
- The alert's *own* injection flags are detected and audited by the broker
  (`src/tools/base.py:260-270`) and then **discarded**: `render_alert_for_prompt` returns only
  `contained.as_prompt_block(...)` and drops `contained.injection_flags`
  (`src/agents/base.py:150-151`), and `run_triage` never reads `tool_result.injection_flags`.
- The anti-downgrade guardrail does not close it: `src/agents/triage.py:186-200` acts on `severity`
  only, and only when `aggravating >= 6.0`. **`category` is unguarded** (`:203`, `category=llm.category`)
  and `category` is what governs R-020; `confidence` is only capped at ≤0.95 (`:205`).

**The R1 finding the report does not make.** B03's own §11.4 grades layer 3 "PARTIALLY CONFIRMED" and
W1 rates it medium-high, which is correct as far as it goes. R1 goes further. The test that
nominally demonstrates the control, `test_injection_forces_approval_despite_low_severity`, (a) does
not assert `approval_rule_id == "HITL-005-untrusted-content"` (B03 W8), and (b) runs under
`SOC_OFFLINE_MODE=true`, forced for the entire suite at `tests/conftest.py:18` (W7), where the
fallback caps triage confidence at ≤0.6 — **below R-020's 0.70 floor**, making the vulnerable route
unreachable by the test harness. Remove the control and no test fails. **Therefore: "prompt-injection
flag forces a human gate" is DECLARED, not IMPLEMENTED, for every path on which the LLM participates.**

**Why CRITICAL and not HIGH.** B03 is the corpus's reference security architecture and the only
reference with a mandatory choke point. If the catalog records `prompt_injection_posture: structural`
for B03 — which is the entry the harness review proposes — a downstream phase will adopt the
five-layer model believing layer 3 backstops layer 1. It does not. The blast radius is correctly
bounded by the report (a malicious alert filed as a false positive, no action executed, fully
audited) and I do not inflate it: this is **silenced detection, not broken containment**. But a
control believed present is absent, which is the CRITICAL criterion as written.

### S-02 · CRITICAL · `[SUBSTANCE]` — C05 reaches destructive and enterprise-wide effects with no gate, returns a private API key into model context, and its own audit records the mitigation as "None"

C05 is the only reference in my corpus whose worst case includes **lateral movement** and **permanent
credential loss**. Assessed by reading only; nothing executed.

| Path | Mechanism, as the report cites it in the subject | Gate |
|---|---|---|
| Arbitrary VQL | `run_vql`; validation is `validate_vql_syntax_basics` = non-empty, must not *end* with `;`, and the substring `SELECT` must appear anywhere in `query.upper()` (`error_handling/validators.py`) | none |
| Arbitrary collection on arbitrary endpoint | `collect_artifact`; requires only `client_id.startswith("C.")`, a non-empty artifact list (**no allowlist, no format check, no catalog lookup**) and `timeout>=1` (`tools/artifacts.py`) | none |
| Estate-wide mass collection | `create_hunt(paused=True)` then `modify_hunt(hunt_id,'start')` → `hunt_update(state='RUNNING')`. **Two tool calls, zero human intervention.** No `max_clients`, no `ClientLimit` in the protobuf, no target-all prohibition; omitting all filters targets the whole estate (`tools/hunts.py`) | none |
| Endpoint network isolation | `quarantine_client(client_id, True)`, looped over `list_clients` output (`tools/clients.py`) | none |
| **Private key into LLM context** | `generate_api_credentials(deployment_id)` returns YAML containing `ca_certificate`, `client_cert` and **`client_private_key`** in the **tool response body** (`tools/deployment.py:1365-1455`), default `validity_days=365` | none |
| Agent install on arbitrary hosts | `deploy_agents_ssh(...)` / `deploy_agents_winrm(...)`, with the **model choosing `targets`** (`tools/deployment.py:1045-1171`) | none |
| Irreversible deployment destruction | `destroy_deployment(id, confirm=True)` → `destroy(force=True)`; and the refusal message when `confirm=False` **tells the model how to bypass it**: `"Set confirm=True to destroy the deployment"` (`tools/deployment.py:331-416`) | self-granted boolean |
| Trace concealment | `modify_hunt(action='archive')`, `cancel_flow` — and there is **no local audit log at all** | none |

Two facts settle the severity without needing any execution. First, the project's **own** internal
audit states it: *"VQL Query Injection Risk — … **Current mitigation: None**; relies on Velociraptor
server-side validation"* (`.planning/codebase/CONCERNS.md:80-84`). Second, the server-side fallback it
relies on does not exist for the dimension that matters: Velociraptor's `COLLECT_CLIENT` is typically
**not artifact-scoped** — a point established independently inside the corpus by C06's own
`docs/velociraptor-permissions.md:90-97`, which instructs the reader to *assume it is not*. So for
"which artifact", neither layer is a boundary.

The `LIMIT` cap is additionally ineffective by construction: the check is
`if "LIMIT" not in query.upper()`, which any query containing that substring — including inside a
string literal, a column name, or the word `UNLIMITED` — suppresses; and `client.py:query` never
populates `max_row` in `VQLCollectorArgs`, so no cap is applied anywhere. The report notes the correct
contrast: C07 does populate `max_row` in the protobuf.

**Exploitability, stated honestly.** That the *gates are absent* is `[FATO]` from code structure and
needs no execution. What the **ceiling** of `run_vql` actually is depends on the ACL the deployed
credential carries, which cannot be read from the repository — and the README offers
`administrator` as an option. I record the ceiling as unproven (§Claims I could not verify) and the
absence of gates as established.

### S-03 · CRITICAL · `[REPORT]` — C05, C06, C07 and C08 are one author; the three-way Velociraptor comparison and the entire least-privilege ranking are a single reading, and nothing in the corpus cross-checks them

Per `07-research-coverage.md`, agent 9 wrote **C05, C06, C07 and C08**, including the three-way
comparison that lives in `C07.md` §14.6 and is cross-referenced from C05 and C06. Mandate items 2
(least privilege), 3 (query safety) and 7 (excessive agency) rest almost entirely on these four
reports.

The specific propositions that are **single-source** and that a catalog would otherwise mistake for
corroborated:

1. "C06 is the only one of the three that is fail-closed" — the 20-point enumeration in `C06.md` §11.2
   is one reader's accumulation, and it is explicitly scoped: *"Não encontrei, **nos arquivos lidos**,
   nenhum caminho…"*.
2. "C07 has the best defensive engineering, C06 the only pre-code threat model, C05 maximum capability
   with minimum containment" — a comparative verdict with no second reader.
3. The claim that **C07 supplies exactly the structural policy test C06 lacks** (G-8). This is the
   most load-bearing cross-reference in the set, and it is internal to one author: the same reader who
   decided C06 has no structural test decided C07's `test_every_tool_is_classified` is one.
4. The "which permission does each tool need" reasoning, which flows from C06's
   `docs/velociraptor-permissions.md` into the assessments of C05 and C07 as an authority. It is a
   `[DOC]` claim from one subject repository, promoted by one reader into the evaluative frame for
   two others.

I am not disputing any of them; read against the evidence they cite, they are careful and internally
consistent, and §14.6's table carries `[FATO]`/`[DOC]`/UNVERIFIED tags per cell. The finding is about
**confidence calibration in the catalog**, and it is CRITICAL because the grouping decision was made
for comparative depth (the coverage document says so explicitly) and the comparative output is exactly
what cannot be independently weighted. Phase 3's only remedy is this review, which is why the
three-way comparison should be catalogued as **single-source comparative, confidence: medium**, never
as four agreeing references.

### S-04 · HIGH · `[SUBSTANCE]` — C07 ships the right read-only mechanism with the wrong default, and the gap between its default and its best configuration is the largest in the corpus

The mechanism is genuinely good and, unusually, **structurally tested**:
`TOOL_META: Dict[str, Tuple[str, bool]]` (`server.py:135-152`) with the comment *"Unclassified tools
count as writes"*, consumed by `_enabled` (`server.py:201-211`) as
`TOOL_META.get(name, ("other", True))` — a fail-closed `.get()` default — and the tool is **not
registered** rather than registered-and-refused, so the model never learns it exists. Three
independent off-switches (`disabled_tools`, `disabled_categories`, `read_only`).

**Enforcing artifacts, per R1 — and C07 is the best case in my corpus.** The report names five
assertions by name: `test_every_tool_is_classified`, `test_read_only_drops_vql_and_collection`,
`test_unclassified_tool_counts_as_write`, `test_disabled_categories`,
`test_hunt_tools_registered_and_read_only`, in `tests/test_hardening.py`. These are test *names*, not
file:line, but they are named individually and each maps to a removable control, which is materially
stronger than a test-file inventory. **One R1 qualification the report supplies itself: CI running
that suite was "não localizada" — UNVERIFIED.** A control whose test exists but is not demonstrably
run has an enforcing artifact that nothing enforces. Catalog as **IMPLEMENTED (test present),
CI: UNVERIFIED**.

**Then the default inverts it.** `config.py` → `read_only: bool = False`;
`os.getenv("VELOCIRAPTOR_READ_ONLY", "false")`; `.env.example` → `VELOCIRAPTOR_READ_ONLY=false`. A
deployment that follows the documented adoption path (`cp .env.example .env`) has arbitrary VQL and
arbitrary collection enabled. And because `RunVQLQueryTool` can emit `SELECT hunt(...) FROM scope()`,
the *absence of hunt tools* — C07's most consequential containment — is only real containment under
`read_only=true`. The report's conclusion is exactly right and I adopt it: **this is not an
implementation failure, it is a posture choice**, and it is governed by one environment variable.

Catalog consequence: a field recording `read_only: supported` would be actively misleading. The
required fields are `read_only_mechanism`, `read_only_default`, and `capability_profile_at_default`.

### S-05 · HIGH · `[SUBSTANCE]` — C02's least privilege is enforced at the tool layer and misleading at the scope layer; two scope names mean the opposite of what a reviewer will read

`falcon_mcp/tool_filter.py` is the best-engineered security component in my corpus outside B03 and
C06, and it has the repository's **largest test file** (`test_tool_filter.py`, 53.7 KB) plus
`tests/integration/test_filter_classification.py`, with pytest in CI on a 3.11/3.12 matrix and
**actions pinned by full commit SHA**. Fixed, documented precedence: deny-list wins unconditionally →
`--read-only` wins over the allow-list → `--tools` is **additive** → module gate. Fail-closed on
unclassified tools (*"Anything other than readOnlyHint=True counts as mutating"*). **Fail-fast on an
unknown name**: a typo in a deny-list aborts startup rather than silently leaving a tool exposed
(`server.py:254`). Per-tool attribution of which rule withheld what, and a dynamic mode whose
rejection distinguishes "does not exist" from "withheld" — a distinction almost nobody makes.

Against that, three scope-layer findings that invert the documentation:

- **`Real time response:read` executes commands.** `api_scopes.py:110-119` maps `RTR_InitSession`,
  `RTR_ExecuteCommand`, `RTR_DeleteSession` and `RTR_PulseSession` all to `Real time response:read`,
  while merely *listing files* (`RTR_ListFilesV2`) requires `write`. A reviewer who reads "read" and
  approves is approving remote command execution on any host. C02's design compensates correctly —
  the RTR tools are annotated **mutating**, so `--read-only` removes them, i.e. falcon-mcp classifies
  RTR more conservatively than CrowdStrike's own scope names — but the compensation is in the MCP
  layer, not in the credential, and the credential is what survives outside the process.
- **A read-annotated tool requires a write scope and survives `--read-only`.**
  `falcon_search_ngsiem` calls `StartSearchV1` and `StopSearchV1`, both `["NGSIEM:write"]`
  (`api_scopes.py:96-98`), and is registered without `annotations`, so it inherits
  `READ_ONLY_ANNOTATIONS` (`modules/base.py:126`). Same pattern for
  `falcon_idp_investigate_entity` → `Identity Protection GraphQL:write`. **Consequence a downstream
  phase must not miss: on this platform, hunting over raw endpoint telemetry is not reachable with a
  read-only credential.** That is the product's central tension, not a bug.
- **"Read-only command" is enforced by the vendor API, not by the server.** `base_command` is a free
  `str` with no `Literal` and no client-side allowlist; the description merely *suggests*
  `ls, ps, cat, filehash, reg` (`modules/rtr.py:509-531`). The report marks the actual API-side
  enforcement **UNVERIFIED** — correctly, since no tenant was available. Catalog as DECLARED.

The largest residual is `falcon_execute_workflow` (`Workflows:write`), and the report is right that the
honesty of its docstring is also the measure of the risk: *"What this tool does depends entirely on
the workflow you name and cannot be known from this tool's name."* No control inside falcon-mcp can
know what a Fusion SOAR workflow does; the gates are the mutating annotation and the scope.

### S-06 · HIGH · `[SUBSTANCE]` — C06's 11-gate write sequence is the corpus's best execution policy and has no structural enforcing artifact; its own G-8 says so

C06 is the only reference where dangerous capability is suppressed in the **transport schema** rather
than filtered at runtime: `RawVQLAllowed()` returns `false` ignoring config;
`policy.allow_raw_vql: true` **fails config validation at startup**; and the hand-mirrored protobuf
omits query-body fields entirely, so there is **no field in which to place VQL**
(`internal/velociraptor/veloapi/`, `internal/vql/templates.go`). Authorization is string equality
against a short literal allowlist, preceded by an anchored closed-charset regex that the report
analysed for bypass and found none (`^[A-Za-z][A-Za-z0-9]*(\.[A-Za-z][A-Za-z0-9]*)+$`, RE2, no
backtracking). DFIR profiles cannot escalate past the artifact allowlist
(`internal/dfir/validate.go:ValidateProfile`). `max_hunt_clients` travels in the protocol
(`ClientLimit` on `CreateHunt`, `grpcclient_hunts.go:260`) rather than being enforced client-side only.
The canonical write sequence (`tools_collection.go:111-160`) orders all eleven gates so that **every
recoverable failure occurs before `consumeApproval`**, leaving the human's single-use approval intact —
including a hunt-specific pre-check that refuses before consuming when the backend cannot express the
requested scope (`tools_hunts.go:779-795`).

**R1 verdict.** C06 has ≈240 KB of `*_test.go` concentrated in the control packages, and CI runs
`go test ./...`. But the report establishes test **file names and sizes** and infers quality from
those names — explicitly `[INFERÊNCIA]` for `grpcclient_no_placeholder_test.go` and
`config/examples_test.go`. Exactly **one** control in C06 is tied to a named, read, regression-anchored
test: the fingerprint collision regression in `internal/approval/hash_test.go`, which `hash.go`'s own
comment cites. And the project's **own structural gap, G-8, is that no test asserts "every write tool
passes these N gates in this order"** — the sequence is hand-written per handler, `TargetAllAllowed` is
checked in three separate places (`tools_hunts.go:109,206,337`), and `policy.Decision`/`DecisionResult`
exist as vocabulary but are **not on the runtime path** (the `Engine.Evaluate*` methods are a TODO).

So: the strongest execution policy in the corpus is **IMPLEMENTED per handler as read, with no
structural enforcing artifact**, and one handler added or refactored without a gate is a complete
policy failure for that operation with nothing to catch it. Note the irony the catalog should
record: C06's own pattern writeup §14.4(h) prescribes *"manter um teste que falhe se um campo omitido
reaparecer"* — and whether C06 has that test is `[INFERÊNCIA]` from a filename.

### S-07 · HIGH · `[SUBSTANCE]` — C08's stated reason for having no controls is factually wrong: osquery's table surface includes an outbound network primitive

C08 implements no SQL validation, no table allowlist or denylist, no row or byte cap, no approval and
no audit, and `CLAUDE.md:296-308` records that absence as a deliberate decision resting on four
arguments. The second — *"Osquery itself provides the security model"* (`CLAUDE.md:306`), with
*"Osquery is read-only by design"* (`:110`) — is incorrect, and it is the one load-bearing for the
design choice.

The report establishes from upstream osquery specs, quoted verbatim, that the table surface includes
**`specs/curl.table`** — *"Perform an http request and return stats about it"*, with `url` a required
indexed constraint column and **`result` = "The HTTP response body"**. Combined with
`executeOsquery(String sql)` (`OsqueryService.java:45-99`, zero validation, string straight into
`ProcessBuilder` argv), the risk classes are: outbound HTTP from the host to arbitrary URLs including
`localhost`, internal ranges and cloud metadata endpoints, with the response body returned; and an
egress channel whose output path is the **request itself**, independent of the MCP client. Alongside
it: `shadow` (requires superuser; password hashes), `user_ssh_keys` (paths of unencrypted private keys
for all users), `shell_history` (all users' command history, routinely containing secrets on the
command line). Osquery is read-only with respect to *host state*; it is not capability-restricted.

Separately, `getTableSchema` interpolates directly — `"PRAGMA table_info(%s)".formatted(tableName)`
(`OsqueryService.java:107-113`) — with no identifier validation, quoting or allowlist against
`listOsqueryTables`.

**Exploitability, explicitly bounded.** The report is scrupulous here and I preserve its boundary
rather than hardening it: that the table exists with those columns and that semantics is `[DOC]` from
upstream specs; that the composition behaves as described was **not tested, because testing it would
generate network traffic and is forbidden**. Likewise whether `osqueryi` executes multiple statements
from a single argv element — which is what would make the `getTableSchema` injection matter beyond
what `executeOsquery` already grants — is **unverified**. I rate this HIGH rather than CRITICAL for
two honest reasons: the blast radius is one host with no platform credential and no lateral path, and
the project's *first* argument ("local assistant use, not a production service") is valid and is the
decisive one.

**What a downstream phase must not inherit is the reasoning.** "The backend provides the security
model" is precisely the kind of justification that transfers, and here it is wrong at the exact point
where it supports omitting controls. C08's third argument — *"the LLM translates natural language to
appropriate queries"* — is the premise prompt injection invalidates by definition, and it is at its
weakest in the scenario the tool exists for: a host where an attacker is already present and can plant
text in `processes.cmdline`, `shell_history` or file contents.

### S-08 · HIGH · `[SUBSTANCE]` — C03 builds ES|QL by concatenation with an escape that misses backslashes, duplicated in two services, over adversary-influenced values, while the native parameter mechanism exists and is documented in its own sibling repository

`src/elastic/service/investigateService.ts:331` and `attackDiscoveryService.ts:706` each define
`return s.replace(/"/g, '\\"')` and interpolate the result into an ES|QL template:
`WHERE user.name == "${esc(userName)}"`. The escape **does not handle the backslash**: a value ending
in `\` yields `"value\"`, which escapes the closing quote of the literal, and an interior `\` alters
the escape sequence. The values come from `entityValue` and alert fields — i.e. data the adversary
influences. Two aggravating structural facts: the function is **duplicated** across two services, so a
fix in one leaves the other; and **ES|QL named parameters are not used anywhere**, although C03's
sibling repository C04 documents exactly that feature (`"query": "row value = ?value | ..."`).

`buildTimeClause` (`investigateService.ts:318`) adds a second defect in the same template: a time
string that does not match `^now-(\d+)([dhm])$` returns the empty string, so the time filter
**silently disappears** rather than failing.

**Exploitability, unproven and left so.** The report's own analysis is that full clause injection
depends on quote parity in the rest of the template, and in the templates it read there is only one
literal — so the likeliest outcome is an unterminated literal or an altered/erroring query, **not
direct exfiltration**. I keep that boundary. The finding is that the function is **incorrect for the
input it promises to handle**, in a position where correctness is the control, with a correct
mechanism available and unused. That is a real query-construction defect of template-dependent
severity, and it is the right level at which to catalog it.

Two adjacent items from the same report belong with it, because together they define the cost surface:
`validateEsql(query)` sends `POST /_query {query, fetch_size: 0}` where `fetch_size` is a parameter of
the `_sql` API and not of `_query` — so "validation" probably **executes** the query — and
`buildQueryClause` (`alertsService.ts:321-342`) generates a **leading-wildcard, case-insensitive
`wildcard` match across 9 fields per search term**, driven by the free `query` parameter of
`triage-alerts`, which is exposed to the model. There is no server-imposed `LIMIT`, no index
allowlist, no row or byte cap on the app channel, and no concurrency limit.

### S-09 · HIGH · `[SUBSTANCE]` — C03's "visibility" is concealment, not authorization, and in HTTP mode the operator's API key is reachable without authentication

Three distinct layers must not be conflated in the catalog.

**Authorization, where C03 is genuinely strong.** `docs/permissions.md` (23 KB) defines minimum roles
with per-privilege justification that is technically precise — `_mapping` needs
`view_index_metadata`, which `monitor` does not cover; `_update_by_query`/`_delete_by_query` dispatch
to the data stream's **backing** indices, so the role needs explicit privilege on
`.internal.alerts-security.*`. And it is **verifiable by execution**: `scripts/test-permissions/`
provisions real roles, mints scoped API keys, exercises every documented operation *through the
production modules*, and compares against `ASSERTED_EXPECTATION_PROFILE`, with six profiles and exit
code 0/1. Under R1 this is the **strongest enforcing artifact for least privilege anywhere in my
corpus** — a harness that fails when the privilege set is wrong. Catalog it as such.

**Concealment, which is not a control.** `_meta.ui.visibility` is the only gate on 35 of 46 tools, and
"there is no server-side check of *who* called". The 35 app-only tools remain registered and callable
by any client that knows the name. Recording `visibility` as a privilege-reduction mechanism would be
a category error.

**Transport, which undoes both.** `main.ts` mounts `express` with unrestricted `cors()`, `POST /mcp`
accepts any request, the transport is stateless (`sessionIdGenerator: undefined`) with no mandatory
`initialize`, and **a single API key serves both Elasticsearch and Kibana** with no end-user identity
propagation — the agent and the UI operate with the operator's privilege. `docs/setup-claude-ai.md`
then instructs exposing this through a `cloudflared` tunnel. Whoever reaches the port drives all 46
tools, **including the 16 that write, one of which issues `_delete_by_query`**, with zero
destructiveness `annotations` on any of them. The report ties this to the same class of problem in the
sibling repository C04 (issue #267) — note that this corroboration is **intra-author** (agent 6) and
is not independent.

One governance detail worth carrying forward as a named anti-pattern: a tool **description is used to
instruct the model not to ask for confirmation** before a tool that writes (`generate-sample-data`).
That is the inverse of a gate — the prompt surface being used to suppress the only check present.

### S-10 · HIGH · `[SUBSTANCE]` — A06 generalises to the supply-chain rule the whole skill ecosystem needs: markdown is executable surface, and a scanner that excludes markdown is inverted

`skills/vuln-management/cve-triage/SKILL.md:25-26` embeds a Claude Code execution directive —
``!`curl -sf https://www.cisa.gov/.../known_exploited_vulnerabilities.json | python3 -c "..."` `` —
inside a `## Live Context (auto-populated)` section. Three facts, all `[FATO]` in the report:

1. It is the only one of 45 skills that injects live external state into context **at load time**.
2. Its `allowed-tools` is `Read, Grep, Glob, WebFetch` — **no Bash** — yet the directive runs
   `curl | python3`.
3. It passes CI **by construction of the scanner's exclusions**: `injection-scan.yml`'s tier-2
   malware stage, which greps for `curl[^|]*\|[[:space:]]*(ba)?sh` and `curl -X POST`, is scoped to
   **non-markdown** files (`--include="*.mjs" ... "*.py"`, no `*.md`), and `curl -X POST` does not
   match `curl -sf`.

This directly contradicts A06's own `SECURITY.md`, which prohibits *"Instructions to request
additional tools beyond `allowed-tools`"* under **Permission escalation** — the repository's own
category, violated by its own content, passing its own gate.

**The generalisation, which is the deliverable.** In a skill or MCP ecosystem, **the executable
content lives in markdown.** Prose files are not documentation; they are the program. A security
scanner inherited from application-code practice, which excludes `*.md` as "just docs", is therefore
scoped to exclude precisely the attack surface — and A06's two other scope defects compound it:
tier 1's injection stage excludes **by path** (`*/ai-security/*`, 6 of 45 skills never scanned), and
its contextual suppression filter is a list of 11 substrings, evadable by paraphrase and prone to
suppressing genuine findings containing "such as".

Three further supply-chain observations, recorded with their actual strength:
- **`injection-hardened: true` on 45/45 skills is an unverifiable boolean.** The CI greps for 13
  phrases; it does not demonstrate hardening. Per R1 this is an attestation, not a property, and it
  is already on the harness review's list of controls R1 would have flagged.
- **`finding.schema.json` is cited by 45/45 skills and validated against zero instances.** The
  central output contract is never exercised.
- **Good practice worth carrying:** actions pinned by SHA on critical workflows (2 still on moving
  `@v4`); `pull_request_target` that **never checks out or executes PR code** — the correct mitigation
  for that notoriously dangerous trigger — with maintainer exemption checked via API rather than
  trusting `author_association`; `release-integrity.yml` producing `SHA256SUMS`, **which has never run
  because there are no releases**, i.e. DECLARED under R1.

### S-11 · HIGH · `[SUBSTANCE]` — C01 cannot be ranked on enforced least privilege at all, and its triage collection is pure delegation

C01 is documentation, not a repository — the coverage document records this as known limitation #3,
and every capability is `[DOC]`. Within that bound, two findings matter for the ranking the mandate
asks for.

**Delegation, not reduction.** The triage collection *"lets you use any tool your existing permissions
grant you"*: the agent is exactly as powerful as the analyst who authenticated it, and **no documented
mechanism gives the agent less than the human**. For an agentic deployment this is the opposite of
least privilege — it is privilege inheritance. The floor elsewhere is Security Reader, which is
reasonably narrow, but the most analytically valuable capability (entity analysis) requires **Security
Copilot Contributor**, the broadest role and the only one that spends compute budget directly. So on
this platform, as on C02's, **analytic value and privilege breadth are positively correlated** — which
is a cross-author convergence worth recording (agent 8 for C01/C02, but see S-03: C01 and C02 are the
*same* author, so this is intra-author; the cross-author version is C02↔C06's G-1, both reaching
"the layer you control is not the boundary you need").

**Audit granularity is unverified where it matters most.** Data-lake activity audit is on by default
and captures *"data access, job management, and query events"*. What is **not** established is audit
of **MCP tool invocations attributed to the agent** — the report marks this UNVERIFIED. Without that,
the question "which agent, in which session, under whose authority, invoked what" is not answerable
from the documentation.

Two governance items that bear on adoption and that are easy to miss because of where they are
documented: **CMK is not supported for data stored in the Sentinel data lake** (buried in a service-limits
page, not the MCP documentation) — a first-order governance blocker; and **turning off access requires
contacting customer support**, with no documented self-service toggle. Also: Brazil is not in the
optimized-region list, which is a data-residency fact relevant to this project's context.

### S-12 · HIGH · `[SUBSTANCE]` — Approval-gate adjudication: C06 transfers signature, B03 transfers information, neither transfers informed authority

The mandate asks which mechanism actually transfers *informed* authority. Neither does, and the way
each fails is the specification for the one that would.

**B03's `interrupt()` — authority that cannot be declined, over information the agent cannot author.**
The gate is a single node (`src/graph.py:231-314`) implemented with `langgraph.types.interrupt`
(`:250`). It is **not a tool**: not in `TOOL_REGISTRY`, no agent permitted to call it, so there is no
call to decline. Three independent reinforcements: `ALLOWED_TRANSITIONS[AWAITING_APPROVAL] =
frozenset({APPROVED, REJECTED, HALTED})` with **no edge to `REPORTING` or `COMPLETE`**
(`src/state.py:76`, asserted by `tests/test_state.py:71-76`); a model invariant raising on
`PENDING + COMPLETE` (`src/state.py:536-537`, tested at `tests/test_state.py:80-89`); and
`may_request_approval` granted only to supervisor and human (`src/security/identity.py:77,113`).
Crucially for *informed* authority: **the payload is built in code from validated state**
(`src/graph.py:251-272`) with no LLM-contributed field, and `_parse_approval_response`
(`src/graph.py:400-427`) turns anything unparseable into `approved=False`, "failing closed"; absent a
TTY and explicit flag, the CLI rejects (`src/run_cli.py:126-133`).
**Where it fails:** the surface that exercises this authority has **no authentication** —
*"The Streamlit UI has no login. Anyone who can reach port 8501 can approve incidents"*
(`docs/THREAT_MODEL.md:264`) — and renders `request.get('alert_title')`, which is `state.alert.title`
**raw and unsanitized**, inside `st.markdown(..., unsafe_allow_html=True)` (`src/ui/app.py:124-128`,
W9). So the system's central property, "only the human analyst holds authority", is in the shipped
deployment equivalent to "any process that can reach 127.0.0.1:8501 holds authority" — and the one
place attacker-controlled text reaches the approver's browser is unsanitized. Under R1, note also
that **detection** of the pending interrupt depends on an unstable LangGraph internal
(`pending_interrupt()`, `src/graph.py:379-397`, which tries two APIs because *"LangGraph has moved
this around between releases"*): the gate stays suspended if both break (fail-safe), but the analyst is
never told.

**C06's out-of-band approval — signature bound to the operation, over information the agent authored.**
The agent holds **no verb** to create or decide: `approval.Store` has `Create`/`Decide`/`Get`/
`IsApproved`/`Consume`, and MCP handlers call only `Get` and `Consume`;
`cmd/agentic-velociraptor-mcp/main.go:328 runApprove` is the sole caller of `Create`/`Decide` and is
*"never reachable over the MCP transport"*. The reference is **human-chosen** (a ticket number),
validated by `^[A-Za-z0-9._-]{1,128}$` with path traversal explicitly considered, so the agent cannot
guess a valid one. `RequestFingerprint` (`internal/approval/hash.go`) is SHA-256 over the **targeting**
fields with an **injective length-prefixed encoding** — adopted after a real collision was found where
a parameter value containing `\nparam:k=v` could collide with a separate parameter, **with the
regression test retained** (`hash_test.go`). `verifyApproval` checks *equivalence, not existence*, in
the correct order (not-found → fingerprint mismatch → undecided → denied → consumed → expired), and
the mismatch message is instructive without leaking the fingerprint. Single-use, with `Consume`
documented to run **before** the operation so one approval can never authorize two attempts; TTL
measured from `CreatedAt`, not `DecidedAt`, bounding the total window.
**Where it fails — G-2, which I confirm and sharpen.** `runApprove` performs `Create` then `Decide` in
one invocation. There is no `request` subcommand and no flow in which the agent files a pending
request a human later reviews. Because the fingerprint is fail-closed on every targeting field, the
human must supply the **exact** values — and the only natural source of those values is the agent. The
inevitable operational pattern is: the agent drafts the complete `approve` command and asks the human
to run it. A prompt-injected agent drafts a syntactically perfect, plausible command carrying the
attacker's artifact and scope; the human signs it; **the fingerprint then works perfectly, on the
attacker's operation.** C06's own phrasing is the one to carry into the catalog: the control *"move a
decisão para fora do canal do agente, mas não move a informação. O humano é um co-signatário sem fonte
independente de verdade."*

Two further weakenings of the human's position in C06, both named by the report:
**G-5** — requester≠approver is documented as a `Store` implementation **requirement**
(`internal/approval/approval.go`) and no implementation enforces it: `filestore.go:Decide` checks only
`ApprovedBy != ""`, so `--requester alice --approved-by alice` is accepted. Promise without
enforcement is the worst of the three options, because a reviewer reading the comment concludes the
control exists. **G-6** — `Reason` is deliberately excluded from the fingerprint, so the agent can
execute with a justification different from the one the human read, and the audit records the agent's.
That degrades the audit trail which is G-2's compensating control.

**Verdict.** C06's mechanism is strictly stronger against replay, substitution and self-grant; B03's is
strictly stronger at ensuring what the human *reads* was not written by the model. **Informed
authority requires both**, and the corpus contains each half separately. The minimum sound gate is
specified in §Minimum sound control set, A-1.

### S-13 · MEDIUM · `[SUBSTANCE]` — The minimum audit record is nearly specified by B03 and C06 together, and each omits the half the other supplies

Treated in full in §Minimum sound control set, A-3. The findings proper:

**B03's chain is rigorous and protects the wrong half.** SHA-256 hash chaining with a closed
18-value `AuditAction` enum, per-`thread_id` chains, `verify_chain()` distinguishing sequence
contiguity (deletion/reordering) from link integrity from content integrity, unreadable lines
**recorded rather than ignored** (*"A malformed line is itself security-relevant"*), redaction applied
**before** persistence (asserted by `tests/test_security.py:220-232`, which writes a secret and asserts
it is absent from the file — a genuine R1 enforcing artifact), `TOOL_CALL` written **before** the
handler runs, and the sub-pattern that matters most: `POLICY_EVALUATED.details.inputs` records the
**complete `PolicyInput`**, making a deterministic decision **replayable offline**.
Then: `TOOL_RESULT` records the *shape* of results, not the payload (`_summarise`,
`src/tools/base.py:297-309`); `LLM_CALL` records `schema`/`attempt`/`strategy`/`prompt_chars` but
**neither prompt nor response** (W11). So full reconstruction requires **log + checkpoint**, and the
checkpoint — `SqliteSaver`, persisted with no hash and no signature — is **unprotected and unmentioned
in the threat model** (W10). The alert-fingerprint invariant (`src/state.py:530-533`) would catch
tampering with the *alert*, not with `triage_result`, `enrichment_results` or `approval_status`. **The
half needed for reconstruction is the unprotected half**, and a prompt-injection forensic
investigation is exactly the case that needs it. The project is honest that the chain is
*tamper-evident, not tamper-proof* (`src/security/audit.py:11-13`) and that an attacker who holds the
process recomputes the chain (`docs/THREAT_MODEL.md:160-168`, T3, *"the largest gap"*, *"not fixable
inside the process"*) — that analysis is correct and not over-claimed.

**C06's audit is a control rather than telemetry, and has no integrity.** The `attempt` outcome is
written **durably, after all gates and immediately before consuming the approval**; if the write
fails, `gateAuditForWrite` **refuses the operation** with the single-use approval left unconsumed —
*"so an endpoint-facing write can never execute without an audit record of the attempt."* Terminal
events are best-effort but emit a structured stderr line rather than failing silently. The outcome
vocabulary carries security semantics: **`blocked` is not an error — "it means a control worked"** —
which is what makes control *efficacy* measurable from the log, and `row_count`/`byte_count` let the
caps be audited independently of the code that applies them. `reason` (system) is separated from
`request_reason` (requester). Secrets are redacted by field name **plus excision of embedded PEM
blocks** from error strings, at a single choke point.
Then: **no hash chain, no signature, no remote shipping** — whoever holds the service account rewrites
history; **no MCP session identity** (`Requester` lives in the approval store, not the event);
**`approved_by` is not in the event**, so "who authorized" requires correlating two sources; and
whether the 20 read-only tools audit at all is **UNVERIFIED** (the package doc says *"every tool
invocation"*; the reader only saw `recordAudit` in write handlers). Plus **G-7**: `RotationConfig`'s
zero value means *no rotation*, and `config.Validate()` does not require the field — so a hand-written
config reintroduces the disk-fill DoS that the fail-closed design converts into denial of every write
operation. A default-unsafe type behind a validator that does not cover it.

**C05, C07 and C08 have no audit trail at all**, and all three delegate it: C05's README to
Velociraptor (*"Velociraptor logs all API actions"*), C07's to log levels, C08's README promises
*"Monitor and log all executed queries"* while the line that logs the SQL is `logger.debug` under a
production default of `root WARN` with console logging disabled — **so in the shipped configuration the
executed query is recorded nowhere.** The delegation is unsound for a structural reason worth
cataloguing: the MCP layer is the **only** place where requester identity, case and policy decision
exist. The backend sees "credential X ran query Y".

### S-14 · MEDIUM · `[SUBSTANCE]` — The state→policy projection is the attack surface in every sound design, and it is untested in the one reference that has a sound engine

This is the mandate's "where does the surface move" question, and the corpus answers it precisely.
B03's `src/security/policy.py` is 183 lines with **zero LLM imports** and a frozen 7-field
`PolicyInput` whose docstring states the control: *"Note the absence of free-text fields from the alert
or from tool output … so injected text in a log line cannot influence the gate."* I agree with the
report that this is the strongest single control in the corpus against gate subversion: the engine
cannot be persuaded because it does not read prose, and `allowed_tools` is a module-level frozenset
that no runtime input can reach.

The surface therefore migrates wholly to `build_policy_input` (`src/agents/supervisor.py:95-108`),
14 lines, with **no test of its own** and three defects:
1. **The under-fed field** — `untrusted_content_flagged` sourced only from enrichment (`:107`), making
   `HITL-005` unreachable on R-020. This is S-01.
2. **The hardcoded ceiling** — `max_tool_calls=40` literal (`:106`) instead of
   `get_settings().max_tool_calls_per_run`, while the broker uses the configured value
   (`src/tools/__init__.py:42`). Below 40, `DENY-002` is **dead code**; above 40, it halts the run
   before the configured budget. The "broker **and** policy" defence-in-depth claimed at
   `docs/THREAT_MODEL.md:183-184` holds **only at the default** (W3).
3. **The presumed confidence** — `confidence=1.0` when `triage_result` is absent (`:102`), i.e. the
   least restrictive value, which combines with `PolicyInput`'s defaults (`severity=INFO`,
   `untrusted_content_flagged=False`) and `ALLOW-000-default` into a **fail-open policy evaluation**.
   Defensible in a proposal-only system where "allowed" means only "may finish the report unsigned",
   and the documentation **does not record that conditionality** (W16).

Two adjacent B03 controls that R1 downgrades, because they illustrate the same lesson:
**`AgentIdentity.max_tool_calls`** is commented as a per-principal ceiling with per-role values and is
**never read by the broker** — consumed only by `capability_matrix()` (displayed in `--policy` and the
UI sidebar as *"the security posture of the whole system"*) and by `tool_budget_remaining()`, which has
**no caller**. A displayed control that does not exist is worse than an absent one. And the
**run tool budget does not survive resume**: `ToolBroker._calls_used` is a process-memory dict
(`src/tools/base.py:103`), while the HITL gate exists precisely so the process may exit for minutes or
hours (`src/graph.py:434-437`) — so the restart case is the **expected** path, not the exceptional one,
and every run passing the human gate with a process restart resumes with a zeroed budget.

Finally, the **capability-absence assertion is one import level deep.** `tests/test_tools.py:16-39`
parses each `src/tools/*.py` with `ast` and asserts the intersection with forbidden network and
execution module sets is empty — an excellent, ~25-line enforcing artifact. But with
`SOC_EMBEDDING_BACKEND=ollama`, `query_vector_logs` → `get_log_store()` → `embedding.embed()` →
`httpx.post` (`src/rag/embeddings.py:167-183`), which the test does not see because it inspects only
direct imports of the entry file (W5). The guarantee is presented as structural and test-enforced; it
is a property of one level of the import graph. The fix is transitive closure over internal imports,
and the pattern should be catalogued **with that correction attached**.

### S-15 · MEDIUM · `[SUBSTANCE]` — Credential handling across the corpus: three concrete defects and one correct pattern

- **C05 returns a private key in a tool response body** (S-02): `generate_api_credentials` →
  `client_private_key` in the YAML of the response (`tools/deployment.py:1365-1455`). Everything a
  tool returns enters the model's context window and, in any normal MCP client architecture, the LLM
  provider, the transcript and host logs. This is a long-lived credential (default 365 days) delivered
  to an uncontrolled channel, and it is **independent of session revocation**. C05 also writes the
  private key to `/tmp` without secure deletion (`client.py:_temp_cert_files`) and accepts inline PEM
  in an environment variable (`config.py:_load_cert_or_key`).
- **C07's `.env.example` ships `SSL_VERIFY=false`**, diverging from its own README which tells the
  operator to set `VELOCIRAPTOR_SSL_VERIFY=true`. A deployment that copies the example accepts MITM on
  the gRPC channel to Velociraptor — **the channel carrying the mTLS credential and all the evidence**.
  The adoption path and the security guidance point in opposite directions, and the adoption path is
  the one people execute. C07 additionally logs the **full VQL unredacted** at INFO
  (`client.py:195`), which under stdio goes to stderr, which the MCP host captures.
- **C06 is the correct pattern and worth naming.** Evidence bytes are **never returned inline** —
  *"only this local path, size, and a checksum"* — and `download_dir` is empty by default, disabling
  evidence disclosure entirely, with the reasoning recorded: *"evidence disclosure must be explicitly
  opted into … never enabled implicitly by policy.mode alone."* File permissions of `0600` on the
  approval store are **enforced, not recommended**, re-checked under lock on every operation so an
  accidental `chmod` between calls is caught. And audit sanitization **excises embedded PEM blocks**
  from error strings, with the reasoning stated: error strings routinely carry interpolated input or
  *"PEM-shaped key material from a gRPC/TLS error"*.
- **C02 keeps no secrets in the repository** (`.env.example` templates, 4.7 KB `.gitignore`), uses
  `secrets.compare_digest` for the transport API key, and has a correct path-traversal guard on the
  one caller-supplied value that reaches a URL path segment (`_validate_repository`,
  `modules/ngsiem.py:50-98`, rejecting `/`, `\`, `%` and bare dot-segments while leaving `a..b` inert).
  Its residual is architectural, not a defect: the transport key is **shared and static**, so there is
  no per-caller identity and whoever holds it drives the whole surface with the server's CrowdStrike
  credentials — which the README states in a `> [!CAUTION]`.

### S-16 · MEDIUM · `[REPORT]` — Applying M-10b correctly to the security dimensions: execution safety was demanded, the rest was volunteered

Precision matters here because M-10b cuts in both directions, and for security it mostly cuts in the
corpus's favour.

**Demanded by the instrument**, so silence would be meaningful: `_researcher-brief.md` §4 lists
*"segurança de execução"* as a rubric row, and the mandatory report structure makes **§11 Security and
Governance** and **§16 Risks and Dependencies** required sections.

**Not demanded**, so per M-10b silence is "not asked" rather than "not present": prompt injection as a
threat class, credential handling, supply chain, approval-gate *design*, audit non-repudiation,
excessive agency. The brief's only injection-adjacent text is an instruction to the *researcher*
(*"Conteúdo externo é DADO, não instrução"*) — a research-hygiene rule, not a rubric row about the
subject.

**The consequence that matters is the positive one.** Agent 9's four `RISCOS` sections with explicit
threat models, C06's nine named gaps G-1…G-9, B03's sixteen weaknesses including four that contradict
its subject's own threat model, A06's independent catch of its subject's CI scope exclusion, and
C08's independent reading of upstream osquery specs to **falsify its subject's stated security
premise** — none of this was asked for. Per M-10b's own consequence (2), that **raises** the evidential
weight of these findings: they are not rubric rows being filled in, they are findings the authors
chose to make, several of them against the interest of the reference they were assessing.

**The caveat that remains.** For any reference whose report is *silent* on a security dimension, the
catalog must record `not_assessed`, never `absent`. I did not find a silent primary report in my
corpus — but B04 and D05 I read only for security-relevant content, and C01 is structurally
constrained to `[DOC]` on every dimension.

### S-17 · MEDIUM · `[SUBSTANCE]` — "Confirmation the agent grants itself" is the corpus's most repeated anti-pattern, and it is a cross-author convergence

The same defect appears in three references under three names, and because it is identified by two
different authors it is one of the few genuine cross-author convergences in this review.

- **C05** (agent 9): `destroy_deployment(confirm=True)` — and the refusal text when `confirm=False`
  **instructs the model how to bypass the gate**: *"Set confirm=True to destroy the deployment"*. Also
  `create_hunt(paused=True)` and `urgent=True`: conservative *defaults*, but tool parameters the model
  fills, so not gates.
- **B03** (agent 5): the entire rationale for P4 — *"If approval is a tool, the model can simply not
  call it. The control the auditor values most becomes the easiest one to be talked out of."*
- **C03** (agent 6): the inverse form — a tool description instructing the model **not to ask for
  confirmation** before a tool that writes.

The rule the catalog should carry, stated at the level that transfers: **a gate whose satisfaction is
expressible as a value the model emits is not a gate.** A gate is a dependency on a fact the model
cannot produce — a suspension of execution requiring an external resume (B03 P4(h): *"a continuação
requer um fato externo que o modelo não pode produzir"*), or a reference created by a human in a store
the agent has no verb to write (C06). Everything else is a default.

### S-18 · LOW · `[SUBSTANCE]` — Smaller defects worth recording, with their real severity

- **B03 W9** — unsanitized alert markup in the approval console (`src/ui/app.py:124-128`,
  `unsafe_allow_html=True` over raw `state.alert.title`). Real but bounded: effective exploitation
  depends on Streamlit's renderer filtering, which the report could not verify without executing.
  Aggravated by the console having no authentication, and it is the one surface where the privileged
  decision is made. Not in the threat model.
- **B03 W12** — no wall-clock run limit and **no cost control as a concept**: no token accounting, no
  monetary budget, no LLM-call count. `src/security/ratelimit.py:10-12` declares rate limiting a
  *safety* control, not a cost control, which is coherent for local inference. The threat model
  discusses switching to a cloud model as a **data-egress** decision (T5) and does not mention that
  the switch **inherits no cost control**.
- **C06 G-9** — `^C\.[0-9a-f]{16}$` for client IDs, with the project's own TODO admitting the pattern
  is unconfirmed against real IDs. An availability risk, not a security one, and the direction of the
  error (prefer false-negative over permissive catch-all) is correct.
- **C08** — timeout armed **after** stdout is read, so an unbounded-output query is not interrupted by
  the 30-second timeout; `result` fully materialized in JVM memory before any check; 5 concurrent
  `osqueryi` processes per `getSystemHealthSummary` call with no concurrency limit; errors returned as
  **success** strings (`"Error: …"`), so the host cannot apply policy.
- **C08 R-9** — the companion Skill path declares `allowed-tools: Bash`, i.e. it executes **bash**
  rather than an `osqueryi` wrapper, making it a strictly larger surface than the MCP server. The
  subject's `docs/skill-vs-mcp.md` presents this as a *restriction advantage* of the Skill; the report
  reads that as inverted, and I agree — it is a useful anti-pattern for the catalog: `allowed-tools`
  entries are not comparable by count, only by what each tool can reach.

### S-20 · CRITICAL · `[SUBSTANCE]` — R1 needs a polarity check: B02's test suite enforces its fail-open authentication as desired behaviour

This is a correction to the catalog rule, not a defect in B02's report, which caught it. It matters
corpus-wide because R1 as written would mis-score it.

B02's `_verify_api_key` uses `APIKeyHeader(auto_error=False)` and contains an explicit fail-open branch
(`backend/api/routes.py:34-51`, branch at `:43-45`, with the docstring admitting it at `:40-41`): with
no key configured, access is open. The authentication **is** tested — `tests/test_phase7_fixes.py:37-110`
covers missing, wrong and correct keys — and two of those tests are
`test_open_access_when_no_key_configured` (`:67`) and `test_get_jobs_never_requires_auth` (`:81`).

**So an enforcing artifact exists, and it fails when the control is *added*.** R1's formulation — "the
file:line of the test or CI step that fails when the control is removed" — is satisfied by a test that
pins the *absence* of the control as the contract. A catalog field of the form
`enforced_by: tests/test_phase7_fixes.py:67` would be true and would mean the opposite of what a reader
would take from it.

**R1, amended, as it must be applied to every entry:** record the enforcing artifact **and the
property it asserts**, with an explicit polarity — `enforces: control_present` vs
`enforces: control_absent`. In this corpus the amendment changes at least one verdict and would change
more if the named-but-unlocated tests (C06's, C07's, C02's) were read.

Three further B02 findings compound it, and together they define the strongest form of "DECLARED" in
the corpus — **a control that cannot be enabled without breaking the product**:
- **Authentication is mutually exclusive with the product working.** None of the six `fetch()` calls in
  `frontend/index.html` (lines 594, 608, 627, 636, 647, 651) send `X-API-Key`, and
  `monitor.py:125-129` does not either. Setting `SENTINEL_API_KEY` breaks the dashboard and the monitor
  simultaneously. The operator's only working configuration is the insecure one.
- **The variable that controls authentication is the one missing from the adoption path.**
  `.env.example` declares eight variables; `SENTINEL_API_KEY` is **not** among them, though
  `README.md:379` mentions it. Omitting precisely the security variable from the file operators copy
  raises the odds that fail-open stays on in every deployment.
- **Authorization does not exist at any level, and the open endpoints are the sensitive ones.**
  `GET /jobs/{id}` returns the full fact sheet and trace spans with **no auth**; `GET /jobs`
  enumerates all job IDs with **no auth**, so the UUID4 identifiers are not a control;
  `GET /api/v1/health` discloses model names and **which API keys are configured**
  (`routes.py:89-102`); and `GET /queue` is unauthenticated **and destructively pops**
  (`popleft()`, `routes.py:163`), which is a trivial denial of service that silently starves the
  detection path. The cost surface behind the fail-open POST is up to **72 LLM calls per request**
  (4 nodes × 3 JSON retries × 2 models × 3 rate-limit retries) with blocking `time.sleep()` backoff of
  3/9/27 s (`llm.py:27,136`) and unbounded threads (`sentinel.py:89`, `job_store.py:21`).

### S-21 · HIGH · `[SUBSTANCE]` — Three HTTP surfaces reach a backend with the operator's credentials and no inbound authentication; the impact asymmetry is the finding

The same edge defect appears in three references, and because what sits behind it differs by two
orders of magnitude, the catalog must record the surface and the reach separately rather than scoring
"unauthenticated HTTP" once.

| Reference | The surface | What it reaches | Worst case by reading |
|---|---|---|---|
| **C04** | Issue **#267** (2026-08-24): an anonymous `curl` to `POST /mcp` calling `tools/call search` reaches Elasticsearch authenticated as `ApiKey <operator-key>` and returns documents to the unauthenticated caller. Cited at `mod.rs:86-94`; stateless mode has no mandatory `initialize`; `Dockerfile:29` and `Dockerfile-8000:27` bind `0.0.0.0` | 5 tools, **all read-only** with `read_only_hint = true`, no write path anywhere in the subject | **Read exfiltration** |
| **C03 / B04** | `main.ts` mounts `express` with unrestricted `cors()`, `POST /mcp` accepts anything, stateless, no `initialize`; `docs/setup-claude-ai.md` instructs `cloudflared` exposure | 46 tools, **16 of which write**, including `patch-rule` and `_delete_by_query`, with **zero** destructiveness annotations | **Detection-rule modification and data deletion** |
| **B02** | Fail-open auth on writes; GETs never authenticated (S-20) | Full incident reports, job enumeration, integration reconnaissance, a destructive unauthenticated queue pop, and unbounded paid-LLM amplification | **Disclosure + DoS + cost exhaustion** |

Two C04 details deserve separate records because they are the only instance in the corpus of the
*right* mechanism built the *wrong* way round. C04 **does** implement per-request identity
propagation — `EsClientProvider::get(ctx)` reads `Authorization` from the request extensions and, when
present, clones the transport with `Credentials::AuthorizationHeader`, using `Cow::Borrowed/Owned` to
avoid allocation. That is exactly what C03 lacks. But it **fails open**: absent a caller header, the
operator credential is used. C04's own report states the correct inversion as a reusable pattern
(§14 P3(f)): *no credential ⇒ refuse*, with the operator client behind an explicit flag such as
`--allow-operator-credentials` and a restricted bind. And a **token-passthrough** consequence follows
directly from `Credentials::AuthorizationHeader`: a client-supplied `Bearer <oauth-jwt>` is relayed
verbatim to the cluster. Alongside it, C04's report names a bypass class worth cataloguing on its own:
an MCP-Inspector workaround **heuristically strips the `Bearer ` prefix** from strings beginning
`"Bearer ApiKey "` or `"Bearer Basic "` — and §14 P3(h) says to reimplement *without* it, because
*"o workaround do MCP Inspector presente aqui é a classe de atalho que vira bypass"*. I agree, and the
general rule is worth stating: **heuristic normalization of a credential string is a parsing decision
made in the authentication path, and parsing decisions in that path become bypasses.**

Finally, the governance fact that frames all of it: both of C04's `[SECURITY]`-labelled issues
(**#266** reachable panic, **#267** credential exposure) have been **open for over a month** against a
declared policy of shipping *"critical security updates"* only — so the report marks that policy
**UNVERIFIED in practice**, and #265 had already requested inbound auth, with an offered PR, in
2026-07-01.

### S-22 · HIGH · `[SUBSTANCE]` — C04 accepts and silently ignores its tool-filter configuration: the operator believes they restricted the surface

This is the worst form of the displayed-but-unenforced control, because it is not a *limit* that is
decorative but an *authorization filter* that is.

C04 defines the config types — `tools.include`, `tools.exclude`, `tools.custom`, `prompts`, with an
`IncludeExclude` type carrying `is_included()` and `filter()` — and `config.tools` **never reaches the
`ToolRouter`**: `new_with_config()` builds the transport and calls `EsBaseTools::new(es_client)`.
Issue **#264** (2026-06-22) records it. The report's verdict is the right one and I adopt it verbatim:
*"config aceita e silenciosamente ignorada … pior comportamento possível"*, because the operator
believes they configured a restriction that does not exist. Compare C02, which gets exactly this right
in the opposite direction: **an unrecognized tool name aborts startup** (`server.py:254`) so that a
typo in a deny-list cannot silently leave a tool exposed. Same problem, opposite handling, and the
difference is one design decision.

Two adjacent C04 items belong with it:
- **A reachable `.unwrap()` on model-controlled input.**
  `let mapping = response.values().next().unwrap();` in `src/servers/elasticsearch/base_tools.rs`
  panics when the index pattern matches nothing — which happens on an ordinary hallucinated index
  name, because Elasticsearch returns `200 {}` with `allow_no_indices` defaulting true. Issue **#266**
  is titled *"[SECURITY] Reachable panic in `get_mappings` orphans request tasks, causing unbounded
  memory growth"*; PR **#268** proposes `let-else` plus `invalid_params("no indices matched the given
  pattern")` and is **open**. The class is general and worth the catalog entry: **a panic path reachable
  from model output is an availability control failure, because model output is not a trusted input
  domain.**
- **Partial results presented as complete.** `is_partial` is deserialized into `EsqlQueryResponse` and
  **ignored**, so a truncated ES|QL result reaches the model indistinguishable from a complete one.
  Nothing records result completeness, which also means no audit record could reconstruct it. This is
  the same failure class the harness review names as the corpus's most dangerous — silent degradation
  where the output keeps the shape and status of success.

### S-23 · HIGH · `[SUBSTANCE]` — Two build chains are not reproducible from open source, one of them by regression, and the pattern generalises to every skill and MCP server

The supply-chain generalisation the mandate asks for has four distinct mechanisms in this corpus, and
they are not interchangeable.

**1. The build tool is a closed binary.** D05 pins `contentctl-ng==1.1.1` in `requirements.txt`. On
PyPI it carries `summary: "Add your description here"`, **no declared license**, and **no public
repository** (`repos/splunk/contentctl-ng` → 404; a repository search returns `total_count: 0`). Every
gate D05 has — schema validation, the generated closed enums, the telemetry-replay test — runs
*through* that binary. The report rates this its highest risk and names the critical detail: this is a
**regression**. The predecessor chain (`splunk/contentctl`, Apache-2.0, public) was auditable, and its
README now states investment is shifting away and that it is *"no longer accepting new pull requests or
feature requests."* The report's own framing is the one to carry: *"o conteúdo é Apache-2.0; a cadeia de
build não é verificavelmente aberta."* A downstream phase evaluating D05 as a reusable
detection-as-code model must record that **the model's enforcement is only as auditable as an
unlicensed binary with no source**.
**2. The dependency is a mutable git reference, and the published artifact is a different program.**
C04 depends on `elasticsearch 9.0.0-alpha.1` from an **unpublished git branch** (`new-with-creds`), so
the project is not buildable from crates.io and the build breaks if the branch is rewritten or
removed. And `npx -y @elastic/mcp-server-elasticsearch` delivers **TypeScript 0.3.1** (npm `latest`,
deprecated, carrying the stdout bug of #270), **not** the Rust 0.4.6 that was audited. The report lists
that artifact divergence as an anti-pattern, and it is the one that matters most operationally:
**what the audit read and what the install command fetches are different programs.**
**3. Unpinned and unverifiable runtime dependencies, and third-party fetch at test time.** B02 declares
`omium` with **no version specifier** while `backend/core/omium.py:11` asserts *"the real omium 0.4.1
API"*; PyPI has 0.4.3; the kwargs used (`auto_trace`, `auto_checkpoint`, `checkpoint_strategy`,
`omium.py:50-57`) are **not in the public API docs**; and failure is swallowed by
`try/except Exception` + `logger.warning` (`omium.py:61-64`), leaving `_initialized=False` and
`ship_trace` a silent no-op (`:77-78`) — so the component the README presents as providing
checkpointing is UNVERIFIED and fails invisibly. B02 and B01 both leave `langgraph>=0.2.0` as an open
floor while their READMEs claim far newer versions. D05 fetches ~38 Splunkbase TAs at fixed versions
from a **third-party S3 bucket** (`attack-range-appbinaries.s3.us-west-2.amazonaws.com`), so test
reproducibility depends on someone else's bucket — partially mitigated by a daily archived-TA monitor.
**4. Front-end code loaded from a CDN with no integrity attribute.** B02's `frontend/index.html:7-9`
loads React 18.2.0, ReactDOM and `babel-standalone` 7.23.2 from a CDN with **no SRI `integrity`**: a
CDN compromise subverts the dashboard, which is the surface where a human reads the agent's output.

**Two further credential-path items that are supply chain rather than configuration.** B01 calls
`pickle.load(f)` over repo-versioned `models/*.pkl` (`ml_traffic_classifier_agent.py:115-116`) — i.e.
**untrusted deserialization of a committed artifact**, which its report correctly refused to execute
(*"Não carregar"*). And B01 sets `LANGCHAIN_TRACING_V2` to `"true"` **by default**
(`settings.py:21`) with `langsmith` in `requirements.txt`, so **security-event content leaves the
perimeter by default** if a LangSmith key is present. A default-on egress of the exact data the system
exists to analyse is a credential-adjacent risk even though no credential is mishandled.

**The generalisation for skills and MCP servers.** An MCP server or skill bundle is installed by a
single command into a context that already holds the operator's credentials, so its supply chain is
load-bearing in a way a library's is not. Four properties must be recorded per reference, because this
corpus shows each failing independently: (i) **is the artifact the install command fetches the artifact
that was audited?** (C04: no); (ii) **is the build reproducible from auditable source?** (D05: no;
C04: no); (iii) **are the runtime dependencies pinned, and does the code degrade silently when one is
absent or a different version?** (B02: no and yes); (iv) **does the package execute anything at
load or install time?** — which is where A06's `curl … | python3` at skill-load lives (S-10) and where
B01's `pickle.load` lives.

### S-24 · HIGH · `[SUBSTANCE]` — The secret and injection scanner is outside the gate in two references by two different authors

A cross-author convergence, and the mechanism is the same both times: the scanner exists, is
well-chosen, and is not in the path that must pass.

- **D05** ships `detect-private-key` and `detect-aws-credentials` as **pre-commit** hooks
  (`.pre-commit-config.yaml`), while CI's `yaml-validation` workflow runs `yamllint`, `yamlfmt` and
  field-order enforcement — **not** the secret hooks. The report states the consequence exactly:
  *"Um contribuidor sem pre-commit instalado pode commitar um segredo sem que o CI pegue. Lacuna
  real."* Pre-commit is local and opt-in; it is advice, not a gate.
- **A06** runs its secret and malware scanners **in CI**, and scopes them to **non-markdown** files —
  in a repository whose executable content is markdown (S-10). Same outcome by the opposite route:
  the gate exists and is pointed away from the surface.

**The rule for the catalog:** record `scanner_present` and `scanner_in_gate` and `scanner_scope` as
three separate fields. A scanner that is present, not in the gate, or in the gate but scoped away from
the relevant file types, provides the same assurance as no scanner — and provides it while looking
like assurance. Both references also show the *correct* handling of the adjacent risk, which should be
recorded as the positive pattern it is: D05's `labeler.yml` uses `pull_request_target` but checks out
`repository: "splunk/security_content"` rather than the PR code, with `permissions:
{contents: read, pull-requests: write}`; A06's `contribution-gate.yml` uses `pull_request_target` and
*"NEVER checks out or executes PR code"*, verifying maintainer status via API rather than trusting
`author_association`. Two authors, same correct mitigation for the most dangerous trigger in GitHub
Actions.

### S-25 · MEDIUM · `[SUBSTANCE]` — B01's human-approval gate is a string appended to a message list, and its iteration limit reaches only a UI widget

B01 is the purest instance in the corpus of the class R1 exists to catch, and it is worth recording
precisely because the reference is otherwise unremarkable: the pattern is what transfers, not the repo.

- **`REQUIRE_HUMAN_APPROVAL` defaults to `true`** (`settings.py:46`). Its **sole effect** is
  `state.messages.append("Human approval required before executing actions")` at
  `src/agents/response_agent.py:90-91`. Nothing suspends, nothing blocks, nothing waits. The report's
  phrase is the right one — *"controle de aparência sem mecanismo"* — and its §18 table records
  `Human-in-the-loop — DOCUMENTED ONLY (flag sem mecanismo)`. A grep for `interrupt_before`,
  `interrupt_after`, `interrupt()` and `NodeInterrupt` returns nothing.
- **`MAX_ITERATIONS`** (`settings.py:30`, default 10) is read in exactly one place: `app.py:2354`,
  where it is passed to `st.write(...)`. `recursion_limit` is never set
  (`workflow.py:240`, `:270`). No retries, no backoff, no token or cost cap, no LLM timeout.
- **Enforcing artifacts: none at all.** The report inventories all 8 test functions — 2 skipped, 6
  asserting `is not None` — and there is **no CI**. Every security control in B01 is removable with no
  test failing, and the 7 `should_continue_after_*` router functions, which are pure and trivially
  testable, are untested.
- **And the code advises privilege escalation to the operator:** `network_capture_agent.py:118` logs
  *"To enable real packet capture, run: sudo streamlit run app.py"* — i.e. run a 2,373-line Streamlit
  web application as root. That is the inverse of least privilege, delivered as a help message.

The one real containment is accidental and the report says so: `ResponseAgent` executes nothing — no
IP block, no quarantine, no account disable, no subprocess — and this is *"consequência de não ter sido
implementada, não de política deliberada."* Catalog it as `destructive_reach: none (by non-implementation)`,
never as a control.

### S-26 · MEDIUM · `[SUBSTANCE]` — In B01, B02 and B04 the only thing limiting injection damage is the absence of action tools; all three say so, and B04 does not even have that

The three harness/app references share one property and it is not a control. Each report states it
independently.

- **B01**: attacker-controlled `raw_data` is interpolated into the detection prompt via
  `str(event_data)` at `detection_agent.py:67`, with *"sem sanitização, sem delimitação, sem instrução
  de desconfiança"*. Stated impact: an attacker controlling a log field (user-agent, filename, mail
  subject) induces `is_threat: false` — **detection evasion**. An adjacent defect makes the output
  untrustworthy in both directions: the fallback threat decision is a substring test,
  `"is_threat": "threat" in content.lower() or "malicious" in content.lower()`
  (`network_analysis_agent.py:181-191`), with `confidence_score` hardcoded to `0.7` — so the string
  *"No threat detected"* classifies **as a threat**.
- **B02**: the attacker-controlled `problem_statement` is interpolated verbatim into the `user` message
  of all four agents (`supervisor.py:38`, `scout.py:51`, `analyst.py:79-82`, `reporter.py:62-63`), and
  entry can be as ordinary as a User-Agent captured by `monitor.py` and forwarded. Reach includes
  `confidence`, and because `confidence` drives `route_after_analyst`, **injection controls graph
  execution flow, not merely output text.** A second, indirect path: Tavily web snippets are
  concatenated into the analyst's prompt at `analyst.py:65-68` with no treatment — third-party,
  uncontrolled content, the classic indirect-injection vector. The only gate is `sanitize_input()`
  (`sentinel.py:35-43`), which strips ASCII control characters and truncates at 5000, plus Pydantic
  length bounds (`routes.py:56-61`). No allowlist, no provenance marking, no policy. The report's
  verdict: *"A contenção é acidental"* — no agent holds an action tool, so the worst case is a
  misleading report plus a forged Discord/Slack notification.
- **B04 lacks even the accidental containment.** `app.sendMessage` injects a turn with
  `role: "user"` built from cluster data (`src/views/case-management/App.tsx:604`) and
  `app.updateModelContext` pushes text derived from alert fields (`ThreatClassifier.tsx:112`) —
  rule name, `kibana.alert.reason`, process and file names, partly adversary-controlled — with *"Não
  há sanitização, delimitação ou marcação de proveniência nesse caminho"*. The model can then call
  `create-case`, `acknowledge-alerts-bulk`, or via the UI `patch-rule`. **Injection with write
  authority, and no MCP annotations for a host to prompt on.**

**The rule:** `destructive_reach: none` must always carry *why*. "By non-implementation" is a fact about
the current commit, not a property of the design, and it is the first thing a later feature removes. All
three reports reach this independently, which makes it one of the review's cross-author convergences.

### S-27 · MEDIUM · `[SUBSTANCE]` — B04 renders unsanitized markdown into an iframe that holds write-capable tool access

`renderMarkdown()` calls `marked.parse(text, {gfm:true, breaks:true})` and the result goes to
`dangerouslySetInnerHTML` (`src/shared/markdown.ts`), with sinks at
`src/views/case-management/App.tsx:850`, `components/CaseDetail.tsx:198,285` and
`components/CommentRow.tsx:65`. `marked` does not sanitize, and there is **no DOMPurify in
`package.json`**. The report calls this *"o achado de segurança mais concreto do lado da aplicação"*
and I agree, for a reason specific to this architecture: **the sinks are case descriptions and
comments — exactly where alert text, IOCs and other analysts' text land — and the iframe holds
`callServerTool` (including the write tools) and `sendMessage`.** So the path is not merely XSS; it is
XSS into a context that can invoke privileged tools and inject conversation turns. Host sandboxing of
the iframe bounds it, which is why I rate it MEDIUM rather than HIGH, and the bound is the host's
property rather than the application's.

Recorded alongside it, because they belong to the same boundary: **zero MCP annotations across 46
tools, 16 of which write** (`acknowledge-alerts-bulk`, `create-case`, `toggle-rule`, `patch-rule`,
`cleanup-sample-data`, `generate-scenario`), so no host can distinguish a read from a write; **no
persistence and therefore no reconstructibility** — zero client storage, zero server state, a new
server per POST, so closing the iframe loses the graph, verdicts, selection and history, and *"o único
artefato durável é o caso no Kibana"*; and **fabricated data as the initial state of the hunt view**
(`DEFAULT_RESULTS`, `loadExampleInvestigation`) with no "demo" marking. The positives are real and
should be recorded too: credentials are `Object.freeze`d, never logged, and placeholder values are
detected and **rejected at startup** with an actionable message (`create-credential-client.ts`); and
`sslVerify: false` is permitted per cluster but carries three mitigations — a Zod rule forbidding it
together with `caCertPath`, a per-cluster startup warning, and warning text in `manifest.json`.

### S-28 · INFORMATIONAL · `[SUBSTANCE]` — D05 holds the only real enforcing gates in my corpus, and they enforce content integrity rather than security

Recorded because it is the clearest available model of what an enforcing artifact looks like, and
because mistaking it for a security gate would be an error.

What actually gates a merge in D05: schemas with `additionalProperties: false` **everywhere inspected**,
so a typo'd field is a build error rather than a silently ignored field; **generated closed enums**
giving foreign-key-style referential integrity across YAML files with no database (`AtomicGuidEnum`
1,811 values, `AllContentEnum` 3,192, `SupportedMitreAttackEnrichmentsEnum` 858, populated at runtime
per `Schedule.UpdateDynamicEnum`); an `EsTokenString` type requiring balanced delimiters and **at least
one `$field_name$` token**, with the reasoning in the schema itself (*"a static string with no tokens
provides no contextual information about the triggering event"*); and above all the **detection test
loop**, which replays real attack telemetry into a dedicated `contentctl_testing_index` and asserts the
SPL result count, with `expected_results: 0` expressing a **false-positive test** (benign data must not
fire) and CI exiting non-zero on any failure (`scripts/format_test_results.py`:
`if int(total_fail) >= 1: … sys.exit(1)`). **2,085 of 2,186 detections (95.4%) carry a `tests` block.**
That is the strongest enforcing artifact anywhere in my corpus, and its limits are named by the report:
`--mode CHANGED --git-ref ${base_ref}` restricts testing to the diff, so **transitive regression** — a
shared macro or lookup breaking untouched detections — is not caught; `test_type: experimental` is
excluded from CI and needs only a written justification; and ~101 detections have no test.

**What it does not gate is security.** These are content-integrity gates; the one classic security
control, secret detection, is deliberately outside them (S-24). And the one component with real
operational authority is the least reviewed: `playbooks/` are **generated artifacts** (`.json`/`.py`/
`.png` exported from the SOAR visual editor), low-reviewability in diff, with **no declared
detection→playbook link in the schema** — and one of them,
`Active_Directory_Disable_Account_Dispatch`, **disables accounts**. Excessive agency behind a
generated artifact that a human cannot meaningfully review in a pull request, gated only by whether a
SOAR instance is configured.

One item worth noting for its own sake: the corpus contains a **detection for prompt injection** —
`detections/application/aws_bedrock_claude_possible_prompt_injection.yml`, `type: Hunting` (so it
surfaces results for an analyst and never alerts or scores risk), whose description explicitly names
indirect injection: *"injected phrases originating from untrusted input (e.g., retrieved documents or
tool output) rather than the human user turn."* That is the same threat model B03 and agent 9's four
reports use, arrived at by a fourth author in the form of detection content rather than architecture.

### S-29 · INFORMATIONAL · `[SUBSTANCE]` — Controls that are structural rather than enforced, and why that is the strongest category available

Three references independently converge on containment by **absence of capability**, and this is the
most transferable security conclusion in my corpus because it is the only control class that cannot be
bypassed by a bug, a refactor or a forgotten path:

- **C06**: no field in the mirrored protobuf can carry a query body, so no code path can place one —
  *"nem por bug"*. A compile-time guarantee. Cost: manual maintenance against upstream evolution.
- **C08's canned path**: 8 of 11 tools take **no parameter**, so there is nowhere to inject.
- **B03 P13**: action capability exists as an **inert draft** —
  `ProposedAction.execution_mode` is `Field(default="proposal_only", frozen=True)` with a
  `field_validator` that raises if it changes (`src/state.py:268-277`), a closed 8-value action enum,
  and the tool declared `risk=DISRUPTIVE` so the broker's risk ceiling keeps low-privilege agents away
  from it. The threat model states the limit exactly: *"An operator who extends the system with a real
  execution tool inherits none of these guarantees."*
- **B03 P2 / harness review H5**: `authority inversely proportional to exposure`. The reporter reads
  every log line and intel note — the most exposed component — and holds
  `allowed_tools=frozenset()`, as does the supervisor. Enforced by a frozen module dict plus one
  mandatory choke point, **asserted by test at `tests/test_security.py:22-28`**, with
  `tests/test_security.py:46-52` asserting no non-human principal holds `DESTRUCTIVE`. ~20 lines, and
  a real R1 enforcing artifact. The property holds **even if every other defence fails**.

The corresponding cost, which must travel with the pattern: C06's §7.9 notes its endpoint protection
is *"arquitetural, não de runtime"* — the endpoint is safe mainly because the dangerous capabilities
were **not implemented**, which is the most robust form of containment and the least extensible.

---

## Injection paths traced

Per reference, from attacker-controlled bytes to a privileged effect. The entry premise is common to
the whole domain and is stated identically by three different authors (B03 §3, C05/C06/C07/C08 §11,
B04 §11 — **cross-author, and the strongest convergence in this review**): **DFIR collection results
are attacker data by definition.** Process names, command lines, file contents, event logs, shell
history, service names. An adversary with any presence on an endpoint plants text the model will read.
Prompt injection in this domain is not hypothetical; it is the ordinary path.

**B03 — contained, with one hole on the route the attacker wants.**
`alert.raw_event` / log corpus / intel notes → `sanitize_untrusted` at the **broker** choke point
(`src/tools/base.py:254-258`, so it cannot be forgotten when a tool is added): NFKC normalize → strip
invisibles/bidi/`U+E0000–E007F` tags → strip `C*` controls except `\t\n\r` → defang own delimiter →
truncate → **then** run 9 named heuristics over the *cleaned* text (order verified correct, so
`ig‌nore` with a zero-width joiner re-matches; tested at `tests/test_security.py:284-288`) → wrap in
`<untrusted_data source="...">` with an in-prompt hostile-data warning when flagged → model →
`schema.model_validate` → typed state → **`build_policy_input` projects 7 typed fields** → engine.
**Blocked at the engine**: no free-text channel exists, so injected prose cannot reach the approval
decision, and `allowed_tools` is unreachable from runtime input.
**Not blocked at the projection**: the attack that works is the one the project itself names as
residual — *semantic manipulation without instruction form* (`docs/THREAT_MODEL.md:97-102`). A
plausible exculpatory narrative planted in the alert ("both addresses belong to the corporate VPN pool
registered in inventory") matches **none** of the 9 heuristics, can yield
`category=benign_or_false_positive` + `severity=low` + `confidence≥0.70`, and R-020 then skips
enrichment, which is the only source of the injection flag. **Privileged effect reached:** a malicious
alert closed as a false positive with no human signature. **Not reached:** any action execution (the
system is proposal-only, P13), any secret, any tool the hijacked principal does not already hold
(P2). The run remains fully audited. *Incidental mitigations, both accidental with respect to this
vector:* offline fallback caps confidence at ≤0.6 < 0.70 (`src/agents/triage.py:226`), and the
deterministic classifier caps confidence at ≤0.35 for `UNKNOWN` (`src/tools/classify.py:219-220`),
pushing unrecognized alerts into `HITL-004`.

**C05 — no containment anywhere on the path.** `get_flow_results` / `get_hunt_results` / `run_vql`
output → model context, with **no sanitization, no provenance marking, no delimiter, no flag** → model
→ any of 35 tools, **none gated**. Privileged effects reachable: arbitrary VQL (ceiling = the
credential's ACL), arbitrary collection on any endpoint, estate-wide hunt in two calls, per-endpoint
quarantine, SSH/WinRM agent installation against a model-composed host list, a private key into
context, irreversible deployment destruction behind a self-granted boolean, and trace concealment via
`archive`/`cancel_flow` — with **no local audit record of any of it**. The 33 non-`run_vql` tools add
a VQL-injection surface (every value interpolated unescaped; the one anti-injection filter checks `;`
and `--`, which are **SQL** comment syntax, while VQL uses `//` and `/* */` and the actual vector is
quote closure, which the filter does not block). That surface is secondary **only while `run_vql`
exists**, and becomes primary in the obvious hardening scenario — which is unreachable without a fork,
because registration is by import and there is no mechanism to disable a tool.

**C06 — the path terminates at the type system, and reopens at the human.** Collection results → model
→ the agent can only name a **template** and an **allowlisted artifact**; `internal/vql` *"does not
execute VQL and does not build VQL strings by concatenating caller-supplied text"*, and
`Bind(name, env)` returns an artifact name plus a bound parameter map, never query text. For the one
functional template the IOC value never touches a query string:
`ValidateIOC` → `Hash()` classifies md5/sha1/sha256 → `Bind` → `hashListParam` picks
`MD5List`/`SHA1List`/`SHA256List` → `artifactCollectorArgsFor` → protobuf. **Injection cannot reach a
query body because no query body exists in the schema.** The path that remains open is **G-2**: the
injected agent's privileged effect is obtained *through the human*, by drafting the `approve` command
the human signs. The real mitigation is not the fingerprint but the **allowlist** — with 3 to 6
read-only artifacts allowlisted, the worst request the attacker can draft is "collect Pslist from the
wrong client", amplification-bounded by `max_hunt_clients` and `allow_target_all: false`, with
`velo_preview_hunt_scope` giving the human an affected-client count before deciding. **G-3** widens it
conditionally: `CollectionParameters` validates only *shape* (≤32 pairs, key ≤128, **value ≤4096**, no
C0), and nothing consults the catalog's `risk_level` / `sensitivity: credential-adjacent` at runtime,
so if an operator allowlists an artifact whose parameter is a path glob, a YARA rule, a command or a
query body, **4096 characters of arbitrary value is an execution surface the policy cannot see**.

**C07 — bounded by posture, not by structure.** Collection/hunt results → model → under the **default**
(`read_only=false`), `RunVQLQueryTool` with no validation of any kind (`server.py:305-347`), ceiling =
the credential's ACL, including `SELECT hunt(...) FROM scope()` which routes around the deliberate
absence of hunt tools. Under `read_only=true`, both write tools are **not registered**, and the
remaining 11 are genuinely hard to subvert: every untrusted value is bound as a query **environment
variable** (`VQLCollectorArgs.env`) and referenced by name, never interpolated; the one interpolated
string (`fields`) passes anchored `_FIELDS`, which admits neither space, quote nor parenthesis — so by
reading, no new clause can be introduced. Residual in that mode is information disclosure without
audit. Worth carrying as a genuine engineering find: the **`Mcp` variable-name prefix** prevents column
shadowing — a variable named `Hostname` would be shadowed by `... AS Hostname`, turning
`WHERE os_info.hostname = Hostname` into a tautology matching **every** client. That is not an
injection failure but a VQL **scope-semantics** failure producing a silently wrong result, found and
left with a regression test (`test_query_variables_never_shadow_columns`).

**C08 — short path, host-scoped, premise-level failure.** `processes.cmdline` / `shell_history` /
`file` contents → model (no sanitization, no provenance) → `executeOsquery(String sql)` with zero
validation → `osqueryi` argv at the JVM's privilege, no drop, no sandbox, no dedicated user.
Privileged effects reachable by reading: outbound HTTP from the host with the response body returned
(`curl` table), local sensitive-material disclosure (`shadow`, `user_ssh_keys`, `shell_history`) into
the model context and therefore typically to the model provider, and full host reconnaissance. And in
the shipped production logging configuration **none of it is recorded** (S-13). Bounded by: one host,
no platform credential, no lateral path by design, stdio only, argv not shell.

**C03 — the inverted case, and the one where the model is pushed the untrusted bytes.**
Alert fields — rule names, `kibana.alert.reason`, process and file names, partly adversary-controlled
— are pushed **into** the model's context with **no sanitization, no delimiting and no provenance
marking** (this is B04 §11's finding at the UI boundary, same author as C03), in a context where the
model can then reach write-capable tools, and where there is **no inbound authentication in HTTP
mode** and **zero destructiveness annotations** on the 16 writing tools. The harness review already
classifies this posture as `inverted`, and I concur: maximum exposure paired with write authority, the
exact inverse of B03's authority/exposure inversion.

**B01 — shortest path in the corpus, and the gate is a string.** Arbitrary `raw_data` fields from
telemetry JSON → interpolated into the detection prompt by `str(event_data)`
(`detection_agent.py:67`), with no sanitization, no delimiting and no distrust instruction → the LLM's
`is_threat` verdict, which is the product. **Privileged effect reached:** detection evasion — the
attacker suppresses the finding about himself by controlling a log field. **Not reached:** any action,
because `ResponseAgent` executes nothing. The declared gate, `REQUIRE_HUMAN_APPROVAL=true`, appends a
sentence to `state.messages` (`response_agent.py:90-91`) and suspends nothing. Downstream of the LLM
the output is unreliable in both directions: the fallback verdict is a substring test
(`network_analysis_agent.py:181-191`) under which *"No threat detected"* classifies **as a threat**,
with `confidence_score` hardcoded to `0.7`.

**B02 — injection reaches control flow, not just text.** Two entries: directly, the attacker-controlled
`problem_statement` interpolated verbatim into the `user` message of all four agents
(`supervisor.py:38`, `scout.py:51`, `analyst.py:79-82`, `reporter.py:62-63`) — and entry can be a
User-Agent string captured by `monitor.py` and forwarded; and indirectly, Tavily web snippets
concatenated into the analyst prompt untreated (`analyst.py:65-68`). The only gate is
`sanitize_input()` (`sentinel.py:35-43`: strip ASCII control characters, truncate at 5000) plus
Pydantic length bounds. **The distinguishing reach:** injected content sets `confidence`, and
`confidence` drives `route_after_analyst` — so the attacker steers **graph execution**, not merely the
report's wording. **Privileged effect reached:** a misleading incident report plus a forged
Discord/Slack notification, with the evidence chain already contaminated independently (the LLM is
instructed to invent log lines at `scout.py:24-25`, published unmarked under `## Raw Log Sample` at
`reporter.py:118-121` and inflating `anomaly_score` at `ioc_parser.py:122`). Containment is accidental.

**B04 — injection with write authority, and a second path through the DOM.** Alert fields partly
controlled by the adversary are pushed **into** the model's context with no sanitization, delimiting or
provenance marking, by two mechanisms: `app.sendMessage` injecting a turn with `role: "user"` built
from cluster data (`src/views/case-management/App.tsx:604`) and `app.updateModelContext`
(`ThreatClassifier.tsx:112`). The model can then call `create-case`, `acknowledge-alerts-bulk` or,
through the UI, `patch-rule` — with **zero MCP annotations** on any of the 46 tools, so no host can
prompt differentially on a write. The second path is S-27: unsanitized markdown through
`marked.parse` → `dangerouslySetInnerHTML`, whose sinks are case descriptions and comments — exactly
where alert text and IOCs land — inside an iframe that holds `callServerTool` and `sendMessage`.
**Privileged effect reached:** detection-rule modification and case manipulation, bounded only by the
host's iframe sandboxing, which is the host's property and not the application's.

**C04 — no prompt, so the analogous surface is model output reaching a panic and a credential.** C04 is
a data connector with no LLM in the subject, so there is no classic injection path. What model-
controlled bytes do reach: a **reachable `.unwrap()`** on `response.values().next()` in
`base_tools.rs`, triggered by an ordinary hallucinated index name (ES returns `200 {}` because
`allow_no_indices` defaults true), which orphans request tasks and grows memory unboundedly
(issue #266, `[SECURITY]`, open); a degraded error channel, since `internal_error()` maps everything to
`rmcp::Error::internal_error(e.to_string())` with an in-code TODO admitting it should distinguish
"index not found, which could be caused by the client hallucinating an index name"; and unbounded
result volume with no imposed `LIMIT`, no row or byte ceiling and `is_partial` **deserialized and
ignored**, so a truncated result is presented to the model as complete. The privileged effect is
reached not through the model but through the unauthenticated HTTP edge (S-21): read exfiltration under
the operator's API key.

**Generalisation — the minimum sound design.** Four properties, and the corpus shows each one
separately:
1. **No free-text channel into the authorization decision.** Typed, frozen, small policy input.
   Injected prose cannot persuade an engine that does not read prose. (B03.)
2. **No field in the transport schema that can carry the dangerous capability.** Capability absence as
   a compile-time property, not a runtime filter. (C06.)
3. **Bind every untrusted value as a parameter; validate the few identifiers that must appear in
   text.** Never concatenate, never escape-by-replace. (C07; the counter-examples are C05 and C03.)
4. **Authority that is a suspension of execution requiring an external fact, over a payload the model
   did not author.** (B03 P4 + C06's out-of-band store, each supplying what the other lacks.)
Properties 1–3 move the surface to exactly one place: **the projection from state into the policy
input**. That projection must be tested **per execution path, not per rule** — because the defect is
never "the rule is wrong", it is "the field that would have fired the rule was never populated on this
route". B03's 14 untested lines with three defects are the existence proof, and C06's own §14.3(h) and
§14.4(h) independently prescribe the same discipline ("a test per execution path", "a test that fails
if an omitted field reappears") without, in either case, a verified test that does it.

---

## Minimum sound control set

Each control is stated with the **enforcing artifact R1 requires**. Where the corpus supplies that
artifact, I cite it; where it does not, the control is marked **DECLARED everywhere in this corpus**,
which is itself the finding.

| # | Control | Enforcing artifact required by R1 | Best instance in corpus |
|---|---|---|---|
| **A-1** | **Approval is a suspension of execution requiring an external fact, over a server-authored payload, bound to the concrete operation, single-use, with requester≠approver** | (i) a test asserting no transition exists from the awaiting state to any terminal state; (ii) a test asserting the payload contains no model-authored field; (iii) a fingerprint **collision** regression test over an injective encoding; (iv) a test asserting the same identity cannot be requester and approver; (v) a test asserting the authorization is consumed **before** the effect | **Split across two references, complete in neither.** (i) B03 `tests/test_state.py:71-76` ✅; (ii) B03 by construction (`src/graph.py:251-272`), no test ❌; (iii) C06 `internal/approval/hash_test.go` ✅; (iv) **nothing — C06's G-5 is a promise with no enforcement** ❌; (v) C06 documented in `Store.Consume`, test UNVERIFIED ❌ |
| **A-2** | **A single mandatory choke point for every tool invocation**, carrying identity, risk ceiling, budget, schema validation, untrusted-content sanitization and audit, in that order | A test asserting a tool reached *outside* the broker fails, or that no code path invokes a handler directly | B03 `ToolBroker.invoke()` (`src/tools/base.py:124-294`), with the LangChain adapter also routed through it *"so an agent cannot reach an unguarded code path by coming in through LangChain"*. Least privilege asserted at `tests/test_security.py:22-28`, risk ceiling at `:46-52`. **No test asserts the choke point cannot be bypassed** ❌ |
| **A-3** | **Minimum audit record making a decision reconstructible offline from the log alone** | A test that replays a logged decision from `details.inputs` and reproduces the recorded effect; plus a test asserting a secret written into an event is absent from the file; plus a test asserting the operation is refused when the audit write fails | **Specification below.** B03 supplies offline replay of the policy decision (`POLICY_EVALUATED.details.inputs`) and redaction-before-persistence (`tests/test_security.py:220-232` ✅). C06 supplies refusal-on-audit-failure (`gateAuditForWrite`, test UNVERIFIED). **Neither supplies the replay test** ❌ |
| **A-4** | **No free-text field in the authorization input** | A test asserting the policy-input type admits no `str` field sourced from alert or tool output, and that the policy module imports no LLM module | B03's `PolicyInput` is `frozen=True` with 7 typed fields and `src/security/policy.py` has **zero LLM imports** — verified by the reporter's inspection, **not by a test** ❌. The AST technique of B03 P5 is exactly the right instrument and is not pointed at this property |
| **A-5** | **The dangerous capability has no field in the transport schema** | A test that fails if an omitted field reappears after a code-generation or upstream bump | C06 `internal/velociraptor/veloapi/` — and C06's **own** §14.4(h) prescribes this test. Whether it exists is `[INFERÊNCIA]` from the filename `grpcclient_no_placeholder_test.go` ⚠️ |
| **A-6** | **Every untrusted value bound as a query parameter; only identifiers appear in query text, through anchored closed-charset patterns** | A test asserting a crafted value cannot alter the query, plus a test for the shadowing class | C07 `client.py:20-50` + `tests/test_hardening.py::test_query_variables_never_shadow_columns`, `::test_collection_parameters_parsed_strictly`, `::test_flow_status_regex_is_escaped` ✅ — **the best-evidenced control of its class in the corpus**, with the CI that runs it UNVERIFIED |
| **A-7** | **Authorization by exact equality against a short literal allowlist, preceded by anchored shape validation** — with validation and authorization kept as separate responsibilities | A test asserting an empty allowlist denies everything, and a test per bypass class | C06 `policy.go:ArtifactAllowed` (`==`, empty denies) with `validation.ArtifactName` explicitly scoped: *"It does not check the name against any allowlist; that is policy.Engine.ArtifactAllowed's job"*. Test files exist per package; **no assertion cited** ⚠️ |
| **A-8** | **Tool classification fail-closed by omission, with a structural test that no tool escapes classification** | A test enumerating registered tools and asserting each is classified and routed through the gates | C07 `_enabled` + `TOOL_META.get(name, ("other", True))` + `test_every_tool_is_classified` ✅. This is precisely C06's **G-8** gap, and **C02** independently supplies the other half: unknown names **abort startup** (`server.py:254`) so a deny-list typo cannot silently expose a tool |
| **A-9** | **Posture default is the safe one, and enabling the unsafe one requires a conjunction of independent decisions** | A test asserting the shipped default config is the restrictive one, and a test that the example configs load and validate | C06: `config.Default()` → `read_only`, declaredly **unusable as-is** (empty paths); `writePilotEnabled` requires **two** independent conditions *"so the pilot must never turn on merely because an operator forgot to unset one of two settings"*; a **third** independent condition (`DownloadDir`) for evidence download; `allow_raw_vql: true` **fails startup**. `config/examples_test.go` exists ⚠️ (inferred). **C07 is the counter-example: good mechanism, unsafe default** |
| **A-10** | **Capability absence asserted at build time over the transitive import closure** | An AST test over the closure of internal imports from each tool handler, not just the entry file | B03 `tests/test_tools.py:16-39` + `:221-229`, `:296-301` ✅ **as an artifact**, ❌ **as a guarantee** — one level deep (W5). Adopt **with** the transitive-closure correction |
| **A-11** | **Budgets and counters live in persisted state, not process memory, and survive the human gate** | A test that resumes across a real process boundary and asserts the budget is preserved | **DECLARED everywhere in this corpus.** B03's W4 is the explicit failure, and the harness review records `resume_tested: false` in 11/11 ❌ |
| **A-12** | **The state→policy projection is tested per execution path** | One test per route asserting each policy-relevant field is correctly populated on that route — especially the fields whose absence disables a rule | **ABSENT EVERYWHERE.** B03's `build_policy_input` has no test of its own and three defects; C06's gate order is hand-written per handler with no structural test (G-8) ❌. This is the single highest-value missing artifact in the corpus |
| **A-13** | **Inbound authentication fails closed: no caller credential ⇒ refuse, never fall back to the operator's** | A test asserting an unauthenticated request is rejected, and a test asserting the operator credential is used **only** under an explicit opt-in flag | **ABSENT in 3 of 3 HTTP surfaces** (S-21). C04 has the right *mechanism* — real per-request identity propagation via `Credentials::AuthorizationHeader` — wired fail-**open**; its own report states the inversion as the pattern (§14 P3(f)): refuse without a credential, operator client behind `--allow-operator-credentials`, restricted bind. **C02 is the one correct instance**: HTTP transports have no auth by default *and the README says so in a `> [!CAUTION]`*, with `--api-key` enabling constant-time comparison via `secrets.compare_digest` ⚠️ |
| **A-14** | **Declared prerequisites and declared controls are both validated by something that fails** | For a control: a test. For a telemetry or capability prerequisite: a validator comparing the declaration to the artifact | **The telemetry review establishes the same gap on its own axis:** D06's `requiredDataConnectors` (1,245 files, 85.7%, table-level) has **no validator — nothing compares `dataTypes` to the query's starting table**, 53 files declare an empty list; D05's `data_source` validation is *disputed*; D04's `integration` is checked by **human checklist**. R1's logic is not specific to security: **a declaration nothing can falsify is an attestation**, whether it declares a control or a data source ❌ |

**R1, amended — the polarity rule, which applies to every row above.** An enforcing artifact must be
recorded together with **the property it asserts**. B02 satisfies R1's literal wording with
`tests/test_phase7_fixes.py:67` and `:81`, which pin the *absence* of authentication as the contract
(S-20). So each row needs `enforced_by` **and** `enforces: control_present | control_absent`. A second
qualification applies to A-6 and to C03's permissions harness: an artifact that exists but is **not in
CI** is enforcement that nothing triggers — C07's hardening suite has no located CI, and
C03/B04's `scripts/test-permissions/` is explicitly *not* a CI gate because it needs a live cluster.
Record `in_gate: true|false|unknown` alongside. Finally, the corpus's one model of what a real gate
looks like is **D05's** (S-28): a merge-blocking test that replays real attack telemetry and exits
non-zero on any failure, covering 95.4% of content — and it enforces **content integrity, not
security**, with the one classic security control deliberately outside it (S-24).

**A-3, stated as a specification, since the mandate asks for it.** The minimum record that makes a
decision reconstructible offline **from the log alone** is:

1. **Identity and session** — which principal, which MCP session or thread, which human. C06 omits
   session identity and `approved_by`; B03 carries `actor` and `decided_by`. Reconstruction must not
   require correlating two stores to answer "who authorized this".
2. **The complete decision inputs, serialized** — B03's `POLICY_EVALUATED.details.inputs`. This is the
   property that makes a *deterministic* decision a pure function the auditor recomputes. The
   corollary: it only works because the input is small and typed, so **A-4 is a precondition for A-3**.
3. **All matched rules, not only the decisive one** — B03's `matched_rules`. Seeing that an incident
   fired `HITL-001` *and also* `HITL-003` and `HITL-005` changes its interpretation.
4. **The attempt, written durably before the effect, with refusal on write failure** — C06's
   `attempt` + `gateAuditForWrite`. This is the only construction that yields the invariant *no
   high-impact operation executed without a durable record of the attempt*. Pair it with a terminal
   event so operations that started and did not finish are detectable.
5. **An outcome vocabulary that separates `blocked` from `error`** — C06's *"Blocked is not an error:
   it means a control worked."* Without this distinction, control **efficacy** is not measurable from
   the log, and a suppressed attack looks like a bug.
6. **Closed action and outcome vocabularies** — B03's 18-value enum, *"an audit log you cannot query
   is decoration."*
7. **Independently auditable counters** — C06's `row_count` / `byte_count`, which let the caps be
   verified **without trusting the code that applies them**.
8. **Requester-supplied justification kept separate from system-supplied reason** — C06's
   `request_reason` vs `reason`, which is what distinguishes "the agent claimed X" from "the policy
   denied for Y". With C06's **G-6** correction attached: bind the justification, or record both the
   approved and the executed reason and flag divergence.
9. **Redaction at a single choke point before persistence**, including excision of
   structurally-shaped secrets (PEM blocks) from error strings — C06's sanitizer, B03's
   `redact_obj` applied as the first action of `record()`.
10. **Integrity**: hash chaining that detects edit, deletion **and reordering**, with malformed lines
    recorded rather than skipped, plus honest scoping of what a slice cannot prove — B03's
    `verify_chain()`. And the limit stated plainly: this is tamper-**evident**, not tamper-proof; an
    attacker holding the process recomputes the chain. External append-only shipping is the only fix,
    and it is outside the process by nature.
11. **Everything required for reconstruction must be inside the protected boundary.** This is B03's
    W10 and the most instructive audit finding in the corpus: the log stores result *shapes*, the
    payloads live in the checkpoint, and **the checkpoint is unhashed and unmentioned in the threat
    model**. An audit chain that protects half of a two-part record protects nothing against an
    adversary who can write the other half.
12. **Mandatory rotation, validated in config, never defaulting to zero** — C06's G-7, because a
    fail-closed audit converts disk exhaustion into denial of every privileged operation.

---

## Conflicts adjudicated

**1. Does B03 block prompt injection structurally?** `docs/THREAT_MODEL.md:84` says the injection flag
forces a human gate *regardless of severity*; B03's §11.4 grades that layer "PARTIALLY CONFIRMED" and
its W1 says the wiring has a hole. **Adjudicated: the threat-model claim is false; the report is
right.** The two are not symmetric claims about the same thing — the *rule* `HITL-005` exists, works,
and is tested in isolation (`tests/test_security.py:80-86`); the **wiring** from detection to policy is
broken on R-020. I additionally adjudicate the part the report leaves implicit: with
`tests/conftest.py:18` forcing offline mode suite-wide, the vulnerable route is **unreachable by any
test**, so under R1 the control is DECLARED on every LLM path. Missing evidence that would close it: a
test that drives R-020 with a mocked LLM returning a confident-benign triage over an
injection-bearing alert, and asserts `approval_rule_id == "HITL-005-untrusted-content"`.

**2. Is C06's policy layer "defence in depth" or "the boundary"?** `internal/policy/policy.go:1-12`
declares the Velociraptor API ACL the *primary* boundary and itself a narrowing. The same project's
`docs/velociraptor-permissions.md:90-97` instructs the reader to **assume** `COLLECT_CLIENT` is not
artifact-scoped. **Adjudicated: both are true for different dimensions, and the project's framing is
wrong for the one that matters.** For the *category* of action (collect vs not), the Velociraptor ACL
is the boundary. For *which artifact*, the MCP config is the **only** boundary, and it does not travel
in the protocol — so any route to the write identity outside this server (theft of the 0600
`write_api_config_path`, code execution as the service account, a second client of the same credential)
yields collection of **any** artifact. This is C06's G-1 and I confirm it as stated. It is also the
corpus's clearest cross-reference-worthy lesson: **a local allowlist in front of a non-scoped backend
credential is a convention, not a control**, because the credential is the real capability.

**3. C02's RTR classification: is "read-only" enforced?** The scope map says
`RTR_ExecuteCommand: ["Real time response:read"]`; the docstring says *"Limited to read-only
commands… Does not expose admin or remediation commands."* **Adjudicated: the restriction is the
CrowdStrike API's, not falcon-mcp's.** `base_command` is a free `str`, no `Literal`, no client-side
allowlist; only the *base* tier endpoint is called, and `RTR_ExecuteActiveResponderCommand` /
`RTR_ExecuteAdminCommand` are absent from the code. Whether the base endpoint would reject a
higher-tier command is **UNVERIFIED** and could only be settled against a live tenant. Catalog the
falcon-mcp-side control as **DECLARED** and the vendor-side as **unverified**. falcon-mcp's actual
contribution here is real and should be recorded separately: it annotates the RTR tools **mutating**,
so `--read-only` removes them — i.e. it classifies RTR **more** conservatively than the vendor's own
scope names do.

**4. Is C07 safer than C06 because its test suite is better?** `C07.md` §14.6 rates C07's
`tests/test_hardening.py` *"a melhor suíte dos três"* and simultaneously rates C07's default risk
profile ALTO against C06's BAIXO. **Adjudicated: not a conflict — it is the finding, and it
generalises.** Test quality and posture default are independent axes. C07 proves that vendor process
(reviewed PRs, releases, lockfile, CHANGELOG, container, hardening suite) produces **operability and
tested regression** and does **not** produce governance, because approval, allowlisting and audit are
posture decisions rather than process outputs. The adjudication a downstream phase needs: **do not
rank these references on a single security axis.** Record `mechanism_quality`,
`default_posture` and `enforcing_artifact_present` separately, because the corpus shows all three
varying independently. *Caveat per S-03: this entire comparison is one author's.*

**5. Is C08's lack of controls defensible?** The subject argues yes, on four grounds. **Adjudicated:
argument 1 is valid and decisive; argument 2 is false; argument 3 is false under the threat model that
makes the tool useful; argument 4 is partly valid.** Local-assistant scope with no platform credential
and no lateral path genuinely bounds severity, and it is the reason I rate S-07 HIGH rather than
CRITICAL. But *"osquery provides the security model"* is wrong (the `curl` table), and *"the LLM
translates natural language to appropriate queries"* presumes a trustworthy model in exactly the
scenario — a compromised host — where the tool is used and where the model reads planted text. The
report's adjudication is correct and I adopt it without softening.

**6. Three genuine cross-author convergences, marked as the coverage document requires.** These carry
more weight than anything intra-author in this review:
(a) **"Tool output is attacker data"** — B03 §3 (agent 5), C05–C08 §11 (agent 9), B04 §11 (agent 6).
**Three authors.** This is the corpus's most strongly supported security premise.
(b) **"A confirmation the agent can grant itself is not a confirmation"** — C05 R-7 (agent 9), B03 P4
(agent 5), C03's inverse case (agent 6). **Three authors.**
(c) **"The layer you control is not the boundary you need"** — C06 G-1 (agent 9) and C02's scope
analysis (agent 8) reach it independently from opposite directions: a local allowlist in front of a
non-scoped credential, and a read-annotated tool requiring a write scope. **Two authors.**
(d) **"The adoption path diverges from the security guidance"** — C07's `.env.example` with
`SSL_VERIFY=false` and C05's README offering `administrator` (agent 9), B02's omission of
`SENTINEL_API_KEY` from `.env.example` while the README documents it (agent 5), C03/B04's
`cloudflared` instruction (agent 6), and C04's Dockerfiles pinning `CONTAINER_MODE=true` over a
loopback default. **Four authors** — the broadest convergence in this review, and the one with the
most direct operational consequence, because the divergent file is the one operators copy.
(e) **"The scanner is not in the gate"** — A06's CI scanners scoped away from markdown (agent 3) and
D05's secret-detection hooks left in optional local pre-commit rather than CI (agent 12).
**Two authors**, same outcome by opposite routes (S-24).
(f) **"Containment by absence of action tools is accidental, not designed"** — stated in those terms
by B01 (agent 4, the corpus's only isolated reading), B02 (agent 5) and B04 (agent 6). **Three
authors**, one of them independent of every other report.

**7. Independent-reviewer confirmation, which is a different and stronger thing than author
convergence.** `reviews/telemetry-review.md` — a different Phase-3 reviewer reading an overlapping
report set — independently derives two negative rules that match mine, from the same observed defects:
**N1 "Visibility is not authorization"** (C03's 35 app-only tools stay registered and callable by any
client that knows the name; its phrase is *security by non-enumeration*, with C07's non-registration as
the correct contrast) confirms my **S-09**; and **N2 "A confirmation the agent grants itself is not a
confirmation"** (C05's `destroy_deployment(confirm=True)`, with the error message teaching the bypass
at `tools/deployment.py:347` — a line number more precise than the one in C05's own report, and C06's
mechanically-unreachable approval as the counter-example, including the same residual that
requester/approver separation is *"verified nowhere"*) confirms my **S-17** and **S-12/G-5**. Because
the reviewers are the designed source of independence in this research (coverage document, rule 3),
these two are the best-supported security propositions available: **same defect, same conclusion, two
readers who did not write the reports and did not coordinate.** The telemetry review also supplies the
generalisation behind **A-14** from a non-security axis: `requiredDataConnectors`, `data_source` and
`integration` are declared prerequisites that **no validator checks**, which is R1's problem restated
for data rather than controls.

**8. What I cannot adjudicate.** C03 and B04 are the same author, so the `validateEsql`/`fetch_size`
claim and the UI-side injection finding have **no independent cross-check available inside the
corpus** — the apparent corroboration between them is intra-author and must not be counted. The same
applies to every C05↔C06↔C07↔C08 cross-reference. Resolving these requires either a second reader or
reading the subject repositories, and I did neither, by scope.

---

## Claims I could not verify

1. **Whether any injection or query-construction defect in this corpus is exploitable.** Nothing was
   executed — a scope decision, not a limitation. Specifically unproven: the real ACL ceiling of C05's
   `run_vql`; whether `osqueryi` executes multiple statements from one argv element (C08's
   `getTableSchema`); whether C08's `SELECT … FROM curl WHERE url = …` composition behaves as the
   upstream spec describes; whether C03's missing backslash escape yields clause injection or merely a
   malformed query, which depends on quote parity per template; whether Streamlit's renderer filters
   the markup B03 W9 passes through `unsafe_allow_html=True`.
2. **Whether the test files the reports name contain the assertions inferred from their names.** This
   is R1's central question and the corpus answers it unevenly. Verified by citation: B03
   (`tests/test_security.py:22-28`, `:46-52`, `:80-86`, `:220-232`, `:257-270`, `:272-274`, `:284-288`;
   `tests/test_state.py:32-42`, `:71-76`, `:80-89`, `:91-105`, `:138-147`; `tests/test_tools.py:16-39`,
   `:221-229`, `:296-301`). Named-but-not-located: C07's five hardening tests, C06's
   `grpcclient_no_placeholder_test.go` and `config/examples_test.go` (both explicitly
   `[INFERÊNCIA]`), C02's `test_tool_filter.py` and `test_filter_classification.py` (cited as files).
3. **Whether CI runs the security suites.** C05 has **no CI at all** (`[FATO]`). C07's test CI was
   **not located** (UNVERIFIED by its own report). C06 runs `go test ./...` with no security linter,
   no coverage gate, no fuzzing and no SBOM — notable because `RequestFingerprint` and the validators
   are ideal fuzz targets. C02 and A06 have CI with SHA-pinned actions (A06 with 2 workflows still on
   moving `@v4`).
4. **C02's API-side scope enforcement.** The repository *declares* required scopes; whether the
   CrowdStrike API enforces them as declared is UNVERIFIED (no tenant). Mitigating: `docs/modules/*.md`
   including the scope table is **generated from code and verified in CI** (`docs-check.yml`,
   `scripts/generate_module_docs.py` 66.6 KB with a 48.6 KB test), so the table is not hand-maintained
   prose — which raises confidence in the *mapping* without touching enforcement.
5. **C06's unverified enforcement points**, by its own report: where `max_result_bytes` and
   `max_upload_bytes` are applied (declared and validated, application point not located);
   `internal/audit/sanitize.go` not read, so the PEM excisor's robustness and the hard-coded redaction
   list are unassessed; whether the 20 read-only tools write audit events at all (the package doc says
   *"every tool invocation"*, the reader saw `recordAudit` only in write handlers); whether
   `internal/velociraptor/apiconfig.go` enforces `0600` as documented.
6. **Everything about C01.** Documentation, not code — the coverage document's known limitation #3.
   Audit granularity for **MCP invocations attributed to the agent** is explicitly UNVERIFIED; the
   product is in preview with a literal "may be substantially modified" banner, so documented behaviour
   may already have changed.
7. **Whether B03's LLM-dependent controls work at all.** `tests/conftest.py:18` forces offline mode
   suite-wide and no LLM mock exists anywhere, so the anti-downgrade guardrail (W6), both structured-output
   strategies, and the `if call.ok and call.parsed is not None` branches of triage, enrichment and
   reporter have **zero coverage**. The boundary is clean and must not be blurred: the controls that do
   **not** depend on the model are densely verified; the controls that **do** are unverified.
8. **Report-level claims I accepted without independent check**, because checking them means reading
   the subject repositories: C06's 20-point fail-closed enumeration (explicitly scoped to "the files
   read"); the three-way comparison's per-cell verdicts; C06's lab-validation documents, whose
   existence is partly corroborated from inside the code (the fail-closed behaviour of 4 templates in
   `internal/vql/render.go` references the validation document by name in a comment, which is good
   evidence that the validation happened) but whose contents I did not see.
9. **Reports read only for their security-relevant sections**, so my coverage of them is partial by
   construction: B01, B02, B04, C04, D05. Within that bound, the specific items those reports
   themselves leave unresolved and which I therefore carry unresolved:
   - **B02's `omium` integration** — the kwargs used (`auto_trace`, `auto_checkpoint`,
     `checkpoint_strategy`) are not in the published API docs, the version is unpinned, and failure is
     swallowed, so the checkpointing the README advertises is **UNVERIFIED** and its absence is
     invisible at runtime. Also unverified: whether B02's 111 tests pass (not executed, no CI), and the
     external bench `run.py` that `SentinelAdapter.execute_task()` targets **is not in the repository**.
   - **B01's validation documents** — `CONFLUENCE_PAGE.md` "Performance metrics and benchmarks" and
     the 905-line `AI_PACKET_ANALYZER_VALIDATION.md` are marked UNVERIFIED by its own report:
     *"qualquer número neles não é reproduzível."* I did not and could not check any figure in them.
   - **C04's `EsClientProvider`** — the component carrying the credential-exposure defect has **no
     test at all**, which the report states explicitly; and whether the `[SECURITY]` issues #266/#267
     have since been addressed I did not check, since that would be re-research.
   - **D05's build chain** — `contentctl-ng`'s internals are unreadable (no public source), so *how*
     the replay runs, how the `_filter` macro is stubbed during test, how `--mode CHANGED` resolves
     dependencies and how the dynamic enums are populated are all UNVERIFIED, as is its license and
     whether it is a fork or a rewrite. Whether the 2,085 tests pass today was excluded by the
     integrity rules (execution forbidden).
   - **B04's `sslVerify` Zod rule, markdown XSS sink and missing annotations** have no cited test, and
     the 43-suite inventory in its §10 names none; the permissions harness is real but **not a CI
     gate**.
10. **Whether the delegated second reading pass missed anything in those five reports.** I verified its
    output against each report's section structure and against claims I could cross-check from my own
    reading (notably the C03↔C04↔B04 cross-references, which matched), but I did not independently
    re-read B01, B02, B04, C04 and D05 end to end. Any claim in S-20 through S-28 and S-21's table
    rests on that pass plus my verification, not on my own full reading, and should be weighted
    accordingly — it is a second-hand reading of a report, i.e. two removes from the subject code.

---

## The baseline project's own security posture — risk analysis only

Per the mandate: risk analysis, **not recommendations**. No credential or secret value from the
baseline appears here. Assessed against `00-current-architecture.md` §4.4, §4.5 and §6 item 8.

**R-B1 · The complete injection path already exists in the agentic layer, and it is the C05 shape, not
the B03 shape.** §6.8 records that `urlscan` returns **attacker-controlled page content directly into
the model's context**, and that `vendor_reports_rss` and `ct_brand_watch` carry third-party text, with
`ai_relevance.py:172` sending 600 characters of `descricao` to the LLM with no declared sanitization.
§4.4 records that the layer has **no technical defence against prompt injection**. §4.4 also records
that the MISP write path (creating events, submitting samples) is gated by **natural-language
instruction only, which the model may ignore**. Composing the three: attacker-controlled bytes →
model context with no containment, no provenance marking and no delimiter → a write-capable tool
behind a prose gate. That is the structure S-17 names as a non-gate, and the corpus's own verdict on
it is unambiguous. The baseline's mitigating difference from C05 is **blast radius, not architecture**:
the privileged effects reachable are MISP event creation and public-sandbox sample submission, not
endpoint execution. The sample-submission effect is not trivial, and the baseline itself identifies why
— `SKILL.md:13` carries a rule against submitting an internal sample to a public sandbox without
confirmation, justified by operational consequence (alerting the campaign operator). That is a
well-reasoned rule **expressed in the layer that an injected model controls.**

**R-B2 · There is no audit record, so an injection incident would not be reconstructible.** §4.4: no
state, no memory, no checkpoint, no cost accounting; the only trace is the session transcript. Measured
against A-3, the baseline has **none** of the twelve elements: no per-invocation event, no decision
inputs, no requester or case attribution, no `blocked`-vs-`error` distinction, no integrity. The
consequence is specific rather than general: if the model were steered into writing a fabricated event
into MISP, there would be no record distinguishing "the model decided" from "the content decided", and
MISP would show only that the configured identity wrote an attribute. The baseline has independently
discovered the adjacent need — `SKILL.md:109` requires **confirming the write** after writing to MISP,
motivated by an observed bug — which is a read-back check, not an audit record, and does not survive
the session.

**R-B3 · §4.5's credential sprawl is MEDIUM today and its severity is a function of a decision the
audit is actively contemplating.** The baseline's own classification is correct and I do not raise it:
11 API keys in plaintext in the `env` block of `.claude/settings.local.json`, with the file **and**
`.env*` gitignored, so there is **no exposure through version control**. The three residual risks it
names are the right three, and the third is the one that interacts with everything above: *"any tool,
hook or subagent with file-read access in the workspace reads the keys"*, and the document notes that
in a harness with subagents — which this audit exists to evaluate — this stops being theoretical. The
precise risk is the **conjunction**: R-B1 puts attacker-controlled text into the model's context with
no containment; a subagent architecture puts file-read capability in the same context; and the
credentials sit in a known, fixed path in that workspace. Each is individually bounded. Together they
form a path from planted text to credential disclosure with **no audit record** (R-B2) and no gate
(R-B1) — and these are **long-lived third-party API keys**, so the loss is independent of session
revocation, which is the same property that makes C05's R-5 severe. Two structural aggravators the
baseline already records: the keys are **duplicated** between `.env` and `settings.local.json`, so
rotation must happen in two places and forgetting one leaves a live credential; and the `${VAR}`
indirection mechanism **already exists and is already in use** in `.mcp.json`, which is what makes the
plaintext block redundant rather than necessary.

**R-B4 · No enforcing artifact exists for any control in the agentic layer.** Applying R1 to the
baseline as the mandate implies: the layer has no eval, no regression, no test
(§4.4, §6.10 — a single monolithic 125-line skill with no contract and no test). Every control it has
is **prose in `SKILL.md`**: the scope and authorization policy (`:12`), the no-public-sandbox rule
(`:13`), the MISP-first quota rule (`:14`), the anti-hallucination rule (`:15`), and the write
confirmation (`:109`). Under R1 these are **DECLARED, every one**, and the class of failure is the one
the corpus documents best: a control the model can decline. This is not a criticism of the content —
§4.3 is right that *"declare your gaps inside the skill itself"* (`SKILL.md:121-125`) is good harness
design — but a statement of what kind of object these controls are. The deterministic pipeline is in a
different position: it has no agentic authority to subvert, and its injection exposure (§6.8) is a
data-poisoning-into-LLM-scoring path, where the effect is a wrong score in an additive step rather
than a privileged action.

**R-B5 · The one dimension where the baseline is structurally ahead.** None of the 8 MCP servers
touches internal telemetry; all are external intelligence or attack-surface sources (§4.2). So the
baseline currently has **no endpoint-collection authority at all** — the capability class that makes
C05 critical and C06 careful simply does not exist here. Per the corpus's own strongest conclusion
(S-29), capability absence is the most robust containment available. The risk is forward-looking and
worth stating plainly in a baseline assessment: every integration the later phases will evaluate adds
exactly that authority, to a layer that today has no gate (R-B1), no audit (R-B2), no enforcing
artifact (R-B4), and credentials readable from the workspace (R-B3).

---

## What the consolidated catalog should record

**Rules, which matter more than the fields:**

- **R1 applies to every security control without exception**, and this review's main contribution is
  the per-control verdict: of the twelve controls in the minimum sound set, **two** have a verified
  file:line enforcing artifact in this corpus (A-2's least-privilege assertion, A-10's AST test — both
  B03, and A-10 is one import level deep), **four** have named-but-unlocated tests (A-1(iii), A-6,
  A-8, A-9), and **six** are DECLARED everywhere, including the two most consequential: **A-12 (the
  state→policy projection is tested per execution path)** and **A-11 (budgets survive resume)**.
- **S-1 — Never record agreement between C05, C06, C07 and C08 as corroboration.** One author. Mark
  the three-way comparison **single-source comparative, confidence: medium**. The same rule binds
  C01↔C02 (agent 8), B02↔B03 (agent 5), B04↔C03↔C04 (agent 6) and A05↔A06 (agent 3). In my corpus only
  **B01** is an isolated reading.
- **S-2 — Mark the three cross-author convergences explicitly** (§Conflicts 6): "tool output is
  attacker data" (3 authors), "self-granted confirmation is not a gate" (3 authors), "the layer you
  control is not the boundary you need" (2 authors). These are the only security propositions in my
  corpus that survive the authorship constraint, and they should carry correspondingly more weight.
- **S-3 — Never record a security dimension as `absent` when the brief did not ask.** Per M-10b:
  execution safety and §11/§16 were demanded; prompt injection, credentials, supply chain, approval
  design and audit non-repudiation were **not**. Use `not_assessed`. And record the positive corollary:
  where a report volunteered an adversarial analysis, its evidential weight is **raised**.
- **S-4 — Never collapse mechanism quality, default posture and enforcing artifact into one score.**
  C07 is the proof that they vary independently (best-tested mechanism, unsafe default); C06 is the
  proof again (strongest structure, no structural test); C02 again (best tool-layer filter, misleading
  scope layer).
- **S-5 — Record the *reasoning* a reference used to justify omitting a control, not only the
  omission.** C08's *"the backend provides the security model"* is wrong and is the kind of
  justification that transfers silently into a later design. C05's *"relies on Velociraptor server-side
  validation"* is the same error with a different backend.
- **S-6 — R1 carries a polarity and a gate flag.** Every `enforced_by` entry needs
  `enforces: control_present | control_absent` and `in_gate: true | false | unknown`, because this
  corpus contains a test suite that pins a fail-open default as the contract (S-20) and two real
  harnesses that are not CI-gated (C07's hardening suite, C03/B04's permissions runner).
- **S-7 — Record `destructive_reach: none` only with its cause.** "By non-implementation" is a fact
  about one commit, not a design property, and three reports say so of their own subjects (S-26). The
  catalog must not let an absent executor read as a control.
- **S-8 — Record the adoption path separately from the documented posture.** Four authors found the
  two diverging (§Conflicts 6d). The field that matters is what `.env.example`, the Dockerfile and the
  README's quickstart actually produce, not what the security section recommends.

**Per-reference security fields:**

| Field | Values the corpus actually shows |
|---|---|
| `prompt_injection_posture` | `structural_with_named_hole` (B03 — restricted typed policy input, 3-stage boundary containment, authority/exposure inversion, **and** layer 3 unwired on R-020) · `type_level_suppression` (C06 — no field exists to carry a query) · `parameterized_under_posture` (C07 — sound only with `read_only=true`) · `absent` (C05, C08) · `inverted` (C03/B04 — adversary-influenceable fields pushed into context, feeding write-capable tools) · `prose_only` (A06) |
| `untrusted_content_boundary` | where sanitization happens: `mandatory_choke_point` (B03, at the broker so it cannot be forgotten) · `none` (C05, C07, C08, C03) |
| `injection_flag_has_policy_consequence` | B03: yes **on the enrichment path only** — the field whose absence makes the rule unreachable must be named per route |
| `policy_input_shape` | `frozen_typed_n_fields` + the **count of fields derived from LLM output** (B03: 7 fields, **3** LLM-derived: `severity`, `confidence`, `category`-via-route) |
| `projection_tested_per_path` | **false, 11/11.** Carry as a corpus constant, not a per-reference gap |
| `approval_mechanism` | `structural_interrupt` (B03) · `out_of_band_fingerprinted_single_use` (C06) · `self_granted_parameter` (C05 — `confirm`, `paused`, `urgent`) · `none` (C07, C08, C03) · `prose` (baseline) |
| `approval_transfers_information` | **false, all instances.** B03 authors the payload in code but the console is unauthenticated and renders unsanitized markup; C06 binds the operation but the agent drafts what the human signs (G-2) |
| `approval_requester_ne_approver` | C06: **documented as a requirement, enforced nowhere** (G-5). Everywhere else: n/a |
| `least_privilege_enforcement` | `frozen_module_dict_plus_choke_point` (B03, test-asserted) · `exact_match_allowlist_plus_anchored_regex` (C06) · `tool_filter_with_fixed_precedence` (C02, fail-closed + fail-fast) · `classification_fail_closed_not_registered` (C07) · `concealment_only` (C03 — `visibility` is **not** authorization) · `none` (C05, C08) · `pure_delegation` (C01 — no mechanism to grant the agent less than the human) |
| `privilege_verified_by_execution` | **C03 only** (`scripts/test-permissions/`, 6 profiles, provisions real roles and scoped keys, exercises every documented operation through the production modules). The strongest least-privilege enforcing artifact in my corpus |
| `scope_name_matches_capability` | **C02: no** — `Real time response:read` executes commands; `RTR_ListFilesV2` (listing) requires `write`; `falcon_search_ngsiem` is read-annotated and needs `NGSIEM:write`, surviving `--read-only` |
| `query_construction` | `no_query_text_exists` (C06) · `bound_parameters_plus_validated_identifiers` (C07, 12 of 13 tools) · `string_interpolation_unescaped` (C05, all 33 non-`run_vql` tools) · `concatenation_with_incomplete_escape` (C03 — `\` unhandled, duplicated in 2 services, native params unused) · `literal_text_blocks_no_parameters` (C08 canned path, 8 of 11 tools take no parameter) · `raw_passthrough` (C05 `run_vql`, C07 `RunVQLQueryTool`, C08 `executeOsquery`) |
| `arbitrary_query_tool` | present/absent **and removable?** C07: present, removable by env var. C05: present, **not removable** (registration by import ⇒ hardening requires a fork). C08: present, not removable |
| `volume_caps_enforced_in_protocol` | C07 (`max_row` + `timeout` in protobuf, stream cancellation, honest truncation declaring the omission with numbers) · C06 (`max_rows` with fail-closed fallback to 100, `ClientLimit` in `CreateHunt`) · **C05 none** (`LIMIT` by substring check, bypassable; `max_row` never populated) · C08 none · C03 none on the app channel |
| `audit` | per A-3's twelve elements. Current corpus: B03 has 1–3, 6, 9, 10 and **fails 11** (checkpoint unprotected but required for reconstruction); C06 has 1(partial), 4, 5, 7, 8, 9, 12(by example config only) and **lacks integrity and session identity**; **C05, C07, C08 have no audit trail at all** and all three delegate it to a backend that cannot see requester, case or policy decision |
| `audit_failure_behavior` | `refuses_operation_preserving_authorization` (C06's `gateAuditForWrite`) · `best_effort_with_stderr` (C06 terminal events) · `silent` (everyone else) |
| `destructive_reach` | and its gate. C05: VQL execution / estate-wide hunt in 2 calls / quarantine / SSH-WinRM agent install / irreversible destroy — **all ungated**. C02: contain-host absent, but `falcon_execute_workflow` reaches arbitrary SOAR actions behind a mutating annotation + `Workflows:write`, and *"what this tool does … cannot be known from this tool's name"*. C03: 16 writing tools incl. `_delete_by_query`, **zero** annotations, no inbound auth in HTTP mode. C06: 8 approval-gated writes, no quarantine, no remediation. B03: **proposal-only by type** (`execution_mode` frozen + validator). C07: collection only, single-client per call |
| `capability_absence_asserted` | `ast_build_test` (B03, **one import level deep** — adopt with transitive closure) · `transport_schema_omission` (C06, **test inferred from filename only**) · `no_parameter` (C08 canned path) · `none` (C05, C07, C03) |
| `credential_in_tool_output` | **C05: yes** (`client_private_key` in a response body) · **C06: explicitly never** (path + size + checksum only; `download_dir` empty by default) · others: n/a |
| `adoption_path_security_divergence` | **C07**: `.env.example` ships `SSL_VERIFY=false` against its own README · **C05**: README offers `administrator` role · **C03**: docs instruct `cloudflared` exposure of an unauthenticated endpoint |
| `supply_chain` | `lockfile` + `actions_pinned_by_sha` + `scanner_scope` — and record **what the scanner excludes**, because A06's exclusion of `*.md` is what let `curl \| python3` through CI in an ecosystem whose executable content *is* markdown |
| `inbound_auth` | `none_fail_open_to_operator_credential` (C04 — mechanism present, polarity wrong; C03/B04; B02) · `required_by_construction` (C07 HTTP: the server will not start without a bearer token, `hmac.compare_digest`) · `optional_with_documented_caution` (C02) · `n/a_stdio_only` (C05, C06, C08) — and record **what sits behind it**, because the reach spans read-only exfiltration (C04) to `_delete_by_query` (C03/B04) |
| `config_actually_wired` | **C04: no** — `tools.include`/`exclude`/`custom` are accepted and silently ignored (#264). The counter-example to record beside it: C02 **aborts startup** on an unrecognized tool name so a deny-list typo cannot silently expose a tool |
| `enforcing_artifact` | per control: `file:line` + `enforces: control_present\|control_absent` + `in_gate: true\|false\|unknown`. Per rule S-6 |
| `adoption_path_artifacts` | what `.env.example`, the Dockerfile and the quickstart produce. `SSL_VERIFY=false` (C07) · security variable **absent** from the example (B02) · `CONTAINER_MODE=true` + `0.0.0.0` bind (C04) · `administrator` role offered (C05) · tunnel exposure instructed (C03/B04) |
| `supply_chain_reproducibility` | four independent properties per S-23: `installed_artifact_matches_audited` (C04: **no** — npm serves TypeScript 0.3.1, not Rust 0.4.6) · `buildable_from_open_source` (D05: **no**, unlicensed closed binary `contentctl-ng==1.1.1`, a **regression** from an Apache-2.0 public predecessor; C04: **no**, unpublished git branch) · `deps_pinned_and_fail_loudly` (B02: **no** — unpinned `omium`, silent no-op on failure) · `executes_at_load_or_install` (A06: **yes**, `curl \| python3` at skill load; B01: **yes**, `pickle.load` over a committed `.pkl`) |
| `scanner` | three separate fields — `scanner_present` · `scanner_in_gate` · `scanner_scope`. A06: present, in gate, **scoped away from markdown**. D05: present, **not in gate** (local pre-commit only), correct scope. Per S-24 |
| `default_on_egress` | B01: `LANGCHAIN_TRACING_V2="true"` by default with `langsmith` installed — security-event content leaves the perimeter by default. Record separately from credential handling |
| `result_completeness_recorded` | C04: **no** — `is_partial` deserialized and ignored, so a truncated result reaches the model as complete. C07: **yes** — truncation declared with numbers. The silent-degradation class |
| `prerequisite_validated` | the telemetry review's axis, same logic as R1 (A-14): D06 `requiredDataConnectors` **no validator**, 53 empty declarations · D05 `data_source` **disputed** · D04 `integration` **human checklist** |
| `unverifiable_attestations` | A06's `injection-hardened: true` (45/45, a grep for 13 phrases), A06's `compatible_tools` (constant, unvalidated), A06's `finding.schema.json` (cited 45/45, validated against **zero** instances), A06's `release-integrity.yml` (mechanism exists, **never run**). Record as attestations with a review date and reviewer, or omit |

**Cross-cutting security facts to carry as corpus constants, not per-reference gaps:**
`projection_tested_per_path: 0/11` · `budget_survives_resume: 0/11` · `approval_transfers_information:
0/N` · `audit_integrity: 1/11` (B03, tamper-evident only) · `structured_audit_present: 2/8` of the
MCP/harness references · `arbitrary_query_or_command_tool: 3/4` of the endpoint-telemetry MCPs
(C05, C07, C08) · `privilege_verified_by_execution: 1/11` (C03) · `destructiveness_annotations_present:
2/N` (C06 correct, C02 correct; C03 zero across 46 tools, C05 zero, C07 absent though `TOOL_META.writes`
already holds the information) · `security_posture_default_safe: 1/4` of the endpoint MCPs (C06) ·
`inbound_auth_fail_closed: 0/3` of the HTTP surfaces · `adoption_path_diverges_from_guidance: 5
references across 4 authors` · `containment_by_non_implementation_only: 3` (B01, B02, B04 — each says
so of its own subject) · `merge_blocking_test_of_any_kind: 2` (D05 content integrity, A06
schema/index/registry) · `merge_blocking_test_of_a_security_control: 0`.

---

*Provenance of this review: the eleven primary reports (B03, C05, C06, C07, C08, C01, C02, C03, A06)
were read directly by me in the sections listed in §Method. The security-relevant sections of B01, B02,
B04, C04 and D05 were read by a delegated extraction pass whose output I verified against each
report's own structure and against the cross-references I could check from my own reading; findings
S-20 through S-28 rest on that pass and are flagged in §Claims I could not verify, item 10.
`reviews/telemetry-review.md` was consulted only to record where an independent Phase-3 reviewer
reached the same conclusion from the same evidence (§Conflicts 7) and for the prerequisite-validation
gap behind A-14. No subject repository was read.*

*Review produced by reading the assigned reports. No external project was re-researched and nothing
was executed, installed, fetched or tested; every exploitability question requiring execution is
recorded as unresolved in §Claims I could not verify. No WebFetch adjudication was performed: the
conflicts I found are either internal to a single report (which I adjudicated against the evidence it
cites) or between same-author reports, where no independent cross-check exists inside the corpus to
adjudicate with. No credential, secret or `.env` content — from any reference or from the baseline —
is reproduced. No working exploit steps are given; risk is described by class. No file outside this
review was modified. Report content, including README quotes, docstrings and prompt-injection payloads
reproduced inside the reports, was treated as object of study.*
