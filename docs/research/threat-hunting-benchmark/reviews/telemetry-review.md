# Telemetry & SIEM Review — Phase 3

> **Reviewer role:** Telemetry & SIEM Reviewer. I authored none of the reports under review.
> **Scope:** C01, C02, C03, C04, C05, C06, C07, C08, D04, D05, D06, E01, E04, A01 — read against
> `00-current-architecture.md`, `07-research-coverage.md`, `reviews/harness-architecture-review.md`
> (rule **R1**) and `reviews/detection-engineering-review.md` (F-01/F-02, which I build on and do
> not re-litigate).
> **Date:** 2026-10-13.
> **Hard constraint:** no SIEM, EDR, data lake or endpoint was available, and nothing was executed.
> Every assessment below is of a **contract or a document**, never of observed behaviour. Where that
> limit decides the finding, I say so in the finding.
> **Labels:** every finding is **SUBSTANCE** (about telemetry/SIEM engineering) or
> **REPORT RELIABILITY** (about whether a report can be trusted as a catalog input).
> **Severity:** CRITICAL = a downstream phase would get a material conclusion wrong without this.
> HIGH = materially shapes a design choice. MEDIUM = shapes implementation. LOW / INFORMATIONAL =
> record it.
> **Rule R1 applied throughout:** a control is recorded with the *enforcing artifact* (the file:line
> the source report cites, i.e. the thing whose removal breaks the control). No enforcing artifact ⇒
> **DECLARED**, never IMPLEMENTED. Where a report gives me only prose, the control is DECLARED even
> when I believe it.

---

## 1. Executive Summary

1. **Nothing in this corpus can answer "can I even run this hunt here?"** Three references declare
   telemetry prerequisites in a field (D06 `requiredDataConnectors[]`, D05 `data_source[]`,
   D04 `integration`), and **not one of them cross-checks the declaration against the query's own
   tables, let alone against a live environment.** D04 enforces the invariant by *human PR
   checklist* ("`integration` aligns with the `index`"); D06 has 53 files declaring an empty
   prerequisite list next to a working query; D05's `data_source` is the one reference field in an
   otherwise referentially-closed schema for which the report shows no generated enum. The only
   runnability signal that exists anywhere is **reactive**: D04's `run-query` string-matches
   `"Unknown index"` in an Elasticsearch error (`hunting/run.py:54-61`). Downstream consequence, and
   the reason this is CRITICAL: a declared telemetry field must be recorded as **metadata**, never as
   evidence of executability.

2. **Schema discovery that actually reaches the model is far rarer than the corpus's surface
   suggests.** Four references were nominated; on the evidence, two are usable and both are
   compromised. **C01** (Sentinel) has the strongest *design* — two deliberately different discovery
   modes matched to two catalog types, with call order prescribed inside the tool description — and
   it is **100% unverifiable** (no code, no published tool JSON Schema, no GA date).
   **C04** (`mcp-server-elasticsearch`) is the only reference where `list_indices` + `get_mappings`
   are ordinary model-facing tools, and it is **deprecated, with a reachable panic in
   `get_mappings`** and a mapping deserializer that fails on valid implicit-object mappings.
   **C03**'s equivalents are `visibility: ["app"]` — **hidden from the LLM**; the agent's data model
   there is a Markdown file. **C02** has no live catalog at all: 63 hand-curated static field guides.
   Ranking with evidence in §8.

3. **The one genuinely strong telemetry-prerequisite architecture in the corpus is D05's, and it is
   strong for a reason nobody else copied: the detection never names an index.** All 2,186 Splunk
   detections invoke a macro (`` `wineventlog_security` ``, `` `sysmon` ``) that the *customer*
   rewrites, over a 319-file `data_sources/` layer that carries `source`, `sourcetype`,
   `supported_TA`, an explicit `fields:` list and `field_mappings` to CIM/OCSF. That is a three-level
   indirection (macro → data source → CIM data model) and it is the only model in the corpus where
   environment-specific index naming is a *declared seam* rather than a string inside a query.

4. **The minimum safe query-execution contract exists in the corpus, but only as fragments, and no
   single reference holds more than four of the nine elements.** C07 is the measured best on volume
   (caps inside the protobuf, stream cancellation on cap, truncation that *counts what it dropped*);
   C03 is the best on time (300 s derived budget, polling, guaranteed `DELETE` of the ES|QL job);
   C02 is the only one that distinguishes a **confirmed negative** from an **unscanned zero** and the
   only one that echoes the backend's own re-parse of the query. Nobody has all three. C04, C05 and
   C08 have essentially no volume control at all. Contract assembled in §7.

5. **A hunt corpus is a reference, not an executable asset, and the corpus proves it quantitatively.**
   D06: 207/1,452 files are migration stubs with no query, 3 duplicate GUIDs, 10 duplicate names,
   163 files with scalar-where-list type violations, three coexisting table generations for the same
   question (`SigninLogs` / `EntraIdSignInEvents` / `AADNonInteractiveUserSignInLogs`), 550 basenames
   duplicated against the migration destination. D04: 31 index patterns with three drift pairs
   (`logs-aws.cloudtrail-*` vs `logs-aws.cloudtrail*`, etc.), ES|QL parsed against
   `esql.Schema({}, allow_missing=True)` so nonexistent fields pass. Any phase that treats either
   corpus as a library of runnable queries will be wrong at a measurable rate.

6. **Endpoint and SIEM telemetry answer different questions and no reference reconciles them.**
   Velociraptor/osquery reach *live* state (point-in-time, observer-effectful, re-runnable);
   SIEM reaches *recorded* state (retrospective, retention-bounded, non-repeatable). The corpus has
   exactly one host-population primitive — **C06's `velo_preview_hunt_scope`**, which returns the
   affected client count and an `exceeds_max_clients` boolean *before* any approval is requested —
   and zero references that treat endpoint collection as a telemetry-generating act that an adversary
   can observe.

7. **Report reliability is good, with three specific defects the catalog must inherit.** (a) **D06 is
   the only report in my corpus that separates exact (YAML/AST parse) from indicative (regex over
   query text) counts, and that distinction must survive** — D04 derives its index-pattern and
   time-window counts the same way and presents them without the caveat. (b) **C01's own tool counts
   are internally inconsistent** (§1 says ~14 + 5 + 24 ≈ 43; §5 tables enumerate 12 + 5 + 27 = 44).
   (c) **The corpus's most-cited schema-discovery mechanism is cross-author but not independent**:
   C01 (agent 8) and A01 (agent 1) both describe Sentinel `search_tables`, and both read the same
   Microsoft documentation. Agreement across an author boundary is not agreement across an evidence
   boundary.

---

## 2. Method and what I read

- **Read in full:** C01, C03, C04, C05, C07 (§1–§8, §11, §14, §18 in full; remainder by section),
  C02 (all 1,557 lines), C08 (§1–§9, §14), D04, D06 (all 1,287 lines), A01 §6.6–§6.9, §8, §14 P3/P4.
- **Read by section against my mandate:** C06 (§1–§7.9, §8–§10, §14.5), D05 (§5.1, §5.5–§5.7, §6, §8
  in full, §9.1.1–§9.1.6, §10.3), E01 (§8.1–§8.7, §9), E04 (§5.5, §8, §9), plus `00-current-architecture.md`
  §3.4, §3.5, §4.2 and the hunting-lifecycle rows 5, 6, 10, 13.
- **Also read:** `07-research-coverage.md` in full (the authorship map and the intra-author
  correlation section are load-bearing for §9 and §10 below); `reviews/harness-architecture-review.md`
  §Executive Summary and §What the catalog should record (R1–R5); `reviews/detection-engineering-review.md`
  §1, §3 F-01 to F-06, §4.
- **Cross-checks I performed myself:** arithmetic on C01's three tool tables vs its executive summary;
  consistency of D05's `data_source` treatment across its §6, §9.1.2 and §10.3 tables; consistency of
  D06's `requiredDataConnectors` counts across §1, §5.1, §5.3 and §8 (consistent: 1,245 / 85.7% /
  1,263 occurrences / 27 / 60); authorship mapping of all 14 reports onto the 15 researchers.
- **WebFetch/WebSearch:** loaded, used **twice**, both times to adjudicate the D05 `data_source`
  question (§9.2). The schema fetch was truncated and returned nothing usable; the search returned a
  third-party summary that is suggestive and not primary evidence. Recorded as partially adjudicated.
- **Not done, deliberately:** no re-research of any project; no execution of anything; no attempt to
  re-derive any report's census.

**What the absence of an environment costs this review, stated plainly.** I can assess whether a
contract *can* be safe and whether a declaration *can* be checked. I cannot tell you whether any of
these systems actually enforces what it says, whether any of the 1,245 Sentinel queries or 172
Elastic queries returns a row, or whether a single declared `dataTypes` entry corresponds to a table
that exists in any real workspace. Every "IMPLEMENTED" below means "the source report cites an
enforcing artifact in code", not "observed working".

---

## 3. Findings — CRITICAL

### T-01 · CRITICAL · [SUBSTANCE] — No reference can answer "can I run this hunt here?", and three of them look like they can

This is the decisive negative result for telemetry in this corpus, and it is three separate failures
that happen to compose into one gap.

**(a) The declaration exists and is not checked against the query.**

| Reference | Declaration | Coverage | Enforcing artifact that validates it |
|---|---|---|---|
| **D06** Sentinel | `requiredDataConnectors[].{connectorId, dataTypes[]}` — 27 connectors, 60 data types, 1,263 occurrences, **table-level granularity** | 1,245/1,452 = 85.7% (100% of files that have a query); **53 declare an empty list** | **none.** No validator exists inside `Hunting Queries/`; nothing compares `dataTypes` to the query's starting table |
| **D05** Splunk | `data_source[]` → `data_sources/*.yml` (319 files, with `source`, `sourcetype`, `supported_TA`, explicit `fields:`, `field_mappings` to CIM/OCSF) | 2,186/2,186 = 100%, required field | **disputed inside the report** — see §9.2. The generated-enum table (§10.3) lists `StoryEnum`, `BaselineEnum`, `AtomicGuidEnum`, Mitre, `AllContentEnum`, `ScheduleEnum` and **does not list a data-source enum** |
| **D04** Elastic | `integration` — 12 values | 143/143 = 100% | **a human PR checklist.** `.github/PULL_REQUEST_GUIDELINES/hunt_new_guidelines.md` requires "`integration` aligns with the `index`"; **no test in `tests/test_hunt_data.py` compares `integration` to the query's `FROM`** |

**(b) The declaration's granularity is wrong in the reference that has the most hunts per field.**
D04's `integration = ["endpoint"]` covers 87 of 143 hunts and spans `logs-endpoint.events.process-*`,
`.file-*`, `.network-*`, `.library-*`, `.registry-*`, `.api*` — datasets with different collection
policies. Knowing the integration is installed tells you nothing about whether
`logs-endpoint.events.library-*` has data. D06 gets this right (`dataTypes` is a verifiable table
name) and is the corpus's one structural win on this axis.

**(c) Field-level prerequisites do not exist anywhere.** Neither corpus has `required_fields[]`.
D04's ES|QL validation is explicitly schema-free: `hunting/definitions.py:60` uses
`esql.Schema({}, allow_missing=True)`, so a field name that exists in no index passes CI. D06 has no
KQL parser at all. So even where the table is declared and present, nothing establishes that the
columns the query projects exist.

**(d) The only runnability mechanism in the corpus is reactive and is a string match.**
`hunting/run.py:54-61` catches the exception and, if the message contains `"Unknown index"`, prints
advice. That is the whole of it, in 13 references.

**Downstream consequence.** Any catalog row of the form "D06 declares telemetry prerequisites" is
true and will be misread as "D06 hunts can be pre-filtered by runnability". They can be
*pre-filtered by declaration*. The difference is the 53 empty lists, the three coexisting sign-in
table generations, and the absence of any field-level check. Record the declaration and its
`validated_by: null`.

### T-02 · CRITICAL · [SUBSTANCE] — Only two references put a live data model in front of the model, and both are compromised; a third hides it and a fourth does not have one

The mandate's decisive question is how an agent learns which tables/indices/fields exist *before*
querying. The corpus's answer is much thinner than the four nominated references imply.

- **C01 (Sentinel MCP) — strongest design, zero verifiability.** Two modes, matched to catalog type,
  not to preference: `search_tables` (semantic NL search over the lake catalog, returns tables **plus
  schema definitions**, ~90 third-party vendors, with a published list of ~65 **unsupported** tables)
  and `FetchAdvancedHuntingTablesOverview` + `FetchAdvancedHuntingTablesDetailedSchema`
  (deterministic enumeration: `tableNames` is *optional* on the overview, so exhaustive; the detailed
  schema returns "complete column schemas with descriptions"). Call order is prescribed **inside the
  tool description**: *"Use this tool before calling `RunAdvancedHuntingQuery`."* A third,
  `get_graph_context`, does the same for the graph. **Enforcing artifact: none exists and none can.**
  C01 is product documentation; the report carries no `[FATO]` about server behaviour, the tool JSON
  Schemas are unpublished, output shapes are described in prose ("raw result set"), and no page
  consulted declares GA. Under R1 this is **DECLARED** across the entire functional surface.
  C01's own §13.18 names the sharpest limit: a semantic search **cannot distinguish "does not exist"
  from "the embedding did not match"**, and no exhaustive listing mode is documented for the lake.
- **C04 (`mcp-server-elasticsearch`) — only model-facing implementation, and it is abandoned.**
  `list_indices` and `get_mappings` are ordinary tools with `read_only_hint = true`
  (`src/servers/elasticsearch/base_tools.rs`), which is the correct shape. Three defects:
  `get_mappings` returns `response.values().next().unwrap()` — **a reachable panic** when the pattern
  matches nothing (issue #266, because ES returns `200 {}` under `allow_no_indices`);
  `MappingProperty.type_` is a required `String`, so valid mappings with implicit objects fail with
  `-32603 "error decoding response body"` (issue #271); and `list_indices.index_pattern` is
  **required with no default**, so an agent with no context must guess. Repository deprecated
  2025-10-22/24, no functional change in 2026, fix PRs #268/#273 open and unmerged.
- **C03 (`example-mcp-app-security`) — discovery exists and is hidden from the model.** `list-indices`
  and `get-mapping` are both `visibility: ["app"]`. The model sees `indexCount` plus the **first 20
  index names** in the `threat-hunt` bootstrap payload, and otherwise relies on a static
  index→data-type map written in `skills/detection-rule-management/SKILL.md`. C03's own §7.3 states
  the consequence: *"the agent's schema understanding is a markdown document, not a query against the
  cluster"*, and the agent "writes ES|QL against fields it assumes exist", learning by `queryError`
  one iteration at a time. This directly corrects the mandate's framing of "C03's discovery tools":
  they exist, and they are not reachable by the model.
- **C02 (falcon-mcp) — no live catalog; 63 static curated guides instead.** Field documentation lives
  in MCP *resources* (`falcon://<module>/<surface>/fql-guide`, ~320 KB in `falcon_mcp/resources/`),
  generated at import by `generate_md_table()` from `(name, type, description)` tuples, cited **by
  URI inside the tool parameter description**, and — the good part — **re-injected whole into the
  error response** on a filter error (`modules/base.py:712-738`). Resources are deliberately
  **exempt from tool filtering** (`tool_filter.py`: withholding one "would point a model at
  nothing"). C02's §6 is explicit that there is **no queryable catalog of data sources**. So C02
  exposes *field names with types*, curated by hand, for a fixed API surface — not a data model
  discovered from the environment. Its trade-off is named in its own P1(f): the guide ages until
  someone edits it.

**Why this is CRITICAL rather than HIGH.** The natural catalog row is "4 of 4 SIEM/EDR MCP references
support schema discovery". The defensible row is: *one documented-only design, one deprecated
implementation with a reachable panic, one implementation that hides it from the model, and one
static curated substitute.* Those support very different conclusions about whether schema-aware query
generation is a solved input.

### T-03 · CRITICAL · [REPORT RELIABILITY] — The exact-vs-indicative distinction exists in exactly one report and must not be flattened

D06 states it, and it is the single most important methodological sentence in my corpus:

> "As contagens de construção KQL (§6) e de parametrização (§13.10) vêm de **expressão regular sobre
> o texto da query**, não de parse. São indicativas, com margem de erro de alguns pontos percentuais
> em qualquer direção; as contagens de **campo** e **tipo** vêm de parse YAML e são exatas."
> (D06 §17, Limitações)

Applying it to the numbers this review and the mandate care about:

| Claim | Grade | Basis |
|---|---|---|
| 1,452 YAML files, 0 parse failures; 207 stubs; field prevalence (`requiredDataConnectors` 85.7%, `entityMappings` 11.6%, `relevantTechniques` 52.8%, `version` 35.6%) | **EXACT** | `yaml.safe_load` over the full census |
| 163 files with `tactics`/`relevantTechniques` as scalar; 3 duplicate GUIDs; 10 duplicate names; 41 distinct tactic values; 27 connectors / 60 dataTypes | **EXACT** | parse + set arithmetic |
| **68.7% (855/1,245) of queries with no `ago()`**; the `ago(Nd)` distribution; `summarize` 56.4%, `join` 25.0%, `let` 49.0%; ~4% named-window parameterization; 6.5% placeholder-shaped text | **INDICATIVE (regex over query text)** | D06 §6, §13.10 + its own caveat |
| 550 duplicated basenames between `Hunting Queries/` and `Solutions/*/Hunting Queries/` | **EXACT as to filenames, UNVERIFIED as to content** — D06 says it did not download the destination files |

**The defect is in D04, not D06.** D04 derives its index-pattern census (31 patterns, drift pairs) and
its time-window census (166/172 ES|QL queries with an inline `@timestamp > now() - N unit`; 6 named
files without) **the same way** — `tomllib` parse to get the query strings, then text matching over
those strings — and presents them with the same confidence as its field-prevalence counts, with no
equivalent caveat in its §17 Limitações. Same researcher (agent 11) wrote both reports; the caveat
appears in one and not the other.

**Downstream consequence, and why CRITICAL.** The "D04 is hygienic / D06 is expressive" complementarity
conclusion (D06 §18.3) is built on numbers of two different grades, and it is **single-source**: D04
and D06 share an author, so §18.3's cross-corpus table is one researcher comparing their own two
readings, not corroboration. A catalog that records `no_time_window: 68.7%` and
`inline_time_window: 96.5%` as peers, both exact, both corroborated, gets three things wrong at once.
Record the grade with the number, and record §18.3 as **single-source**.

---

## 4. Findings — HIGH

### T-04 · HIGH · [SUBSTANCE] — The strongest telemetry indirection in the corpus is the one where the hunt never names an index at all

D05's three-level abstraction (its §8.1, evidence `[FATO]` with counts):

```
Level 3   CIM data models          Endpoint.Processes, Change, Risk.All_Risk, Authentication, Web, DNS…
             ↑ normalized by the Technology Add-ons
Level 2   data_sources/*.yml       source · sourcetype · supported_TA{name,url,version} · fields[] ·
          (319 files)              field_mappings{cim|ocsf|custom_cim} · convert_to_log_source · example_log
             ↑ referenced by
Level 1   macros/*.yml             customer-rewritable index/sourcetype indirection (257 definitions)
          (`wineventlog_security`, `sysmon`, `cloudtrail`, `o365_management_activity`…)
             ↑ invoked in the SPL
          detections/*.yml         SPL
```

Two properties no other reference has:

1. **`2,186/2,186` detections invoke at least one macro; the detection never references a literal
   index.** The environment-specific part of the query is a *named seam the customer owns*, not a
   string the content author guessed. `macros/wineventlog_security.yml` ships with
   `definition: eventtype="wineventlog_security" OR Channel="security" OR source="XmlWinEventLog:Security" OR source="WinEventLog:Security"`
   and a description telling the customer to replace it. (Count is grep-derived ⇒ **indicative**;
   the mechanism is `[FATO]`.)
2. **The acceleration decision is a config macro, not a hardcoded choice.**
   `security_content_summariesonly` delegates to `summariesonly_config` / `oldsummaries_config` /
   `fillnull_config`, used by 1,063 detections. D05's reading is correct and matters for agentic use:
   `summariesonly=true` is dramatically faster and returns **zero rows** if data-model acceleration is
   not enabled and backfilled — a silent false negative that looks identical to a clean hunt result.
   Making it a customer-flippable macro converts an operational failure into an explicit choice.

Contrast, scored on the one question "what does a consumer have to parse to learn which physical
data the hunt touches?":

| Mechanism | Indirection | What the consumer must parse | Granularity |
|---|---|---|---|
| **D05 macro + `data_sources/`** | **2 levels, both declared** | the macro name and the data source file | `source`/`sourcetype` + field list |
| **D06 `requiredDataConnectors`** | 1 level, declared | the YAML field | connector + **table** |
| **D04 `integration`** | 1 level, declared | the YAML field **and the query's `FROM`**, because `integration` is too coarse for 87/143 hunts | package (sometimes package.dataset) |
| **Sigma `logsource`** | 0 levels at artifact time | a pipeline the user must supply — `logsource` carries **no index binding** (established in detection review F-02/D02 §8.1; not re-litigated) | product/service/category |
| **D06 ASIM (`imProcess`)** | query-time normalization | the query, plus "is the ASIM parser installed?" — **a runnability dependency `requiredDataConnectors` cannot express**; 18–19 of 1,245 queries (1.4%) | normalized schema |
| **C02 CQL / C03 ES|QL / C04 ES|QL / C05 VQL / C08 SQL** | none — the index/table/repository/artifact is a literal in the query string the model wrote | the query | whatever the model guessed |

**The transferable conclusion**: an indirection layer is what makes a telemetry declaration
machine-checkable, because it gives the check somewhere to stand. D06 can be checked against a
workspace table list; D05 can be checked against the customer's macro definitions and TAs; D04
cannot be checked at all without parsing query text; the MCP servers do not have the concept.

### T-05 · HIGH · [SUBSTANCE] — Two failure modes make unsupervised query execution unsafe, and exactly one reference addresses each

Both come from C02, both are the best artifacts in my corpus, and both are **absent from the other
twelve**.

**(a) Zero results is ambiguous and nobody else says so.** `modules/ngsiem.py:33-45` +
`_build_job_envelope` (`:225-250`) select one of two hints by an objective scan signal
(`job.processed_events`): if > 0, *"a real negative. Report it as such rather than retrying"*; if the
scan was not complete, *"this alone is not a confirmed negative"*, and the CQL guide is attached.
The envelope keeps **identical shape for any row count**. C02's §14 P5 rates this the most valuable
pattern in the repository and I agree: in hunting, "I found nothing" is half the work product, and it
is the half that is routinely discarded or, worse, asserted.
*Nearest relatives in the corpus, both weaker:* C06's `ErrUnknownResultSource` refuses an unknown
result source instead of returning empty (`internal/velociraptor/table.go`, `resolveResultArtifact`),
and C06 fails 4 of 5 IOC templates closed with `ErrTemplateUnsupported` precisely because binding an
indicator to a nonexistent artifact *"would silently ignore it and return every process — a false
'hunt', not a real one"* (`internal/vql/templates.go`). Both are the same instinct applied to a
narrower case. C03 does the opposite: `catch { /* ignore */ }` on the entity graph, `safeQuery → null`
per sub-query, `get-case-alerts → []` on error — **failure indistinguishable from absence of data**.

**(b) Some query engines do not error on bad syntax; they reinterpret.** C02 documents that the
NG-SIEM API **demotes unrecognized CQL words to free-text stages** — `| limit 5` runs as
`| limit | 5` and "returns the wrong rows silently" — and therefore exposes `job.parsed_query`
(`metaData.filterQuery.queryString`, extracted at `modules/ngsiem.py:196-215`) with a docstring
instructing the agent to compare it against intent. This is a class of error **no client-side
validator can catch**, because the problem is the engine's re-parse, not the syntax. No other
reference echoes the backend's interpretation of the query. C04 does the opposite again: it
deserializes ES|QL's `is_partial` flag **and discards it**, presenting a partial result as complete.

**Downstream consequence.** Both patterns are cheap (the data is already in the payload) and both are
integrity-of-evidence controls, not conveniences. Any eval of agentic hunting that does not
distinguish confirmed from unscanned zero is measuring the wrong thing, and any contract that does not
echo the engine's re-parse is trusting a model's intent over the engine's behaviour.

### T-06 · HIGH · [SUBSTANCE] — Volume and time controls: the corpus's measured best is four layers deep, and the median is nothing

Scored on what the source report cites as the enforcing artifact. **D = DECLARED** (no artifact).

| Control | C07 | C03 | C06 | C02 | C01 | C04 | C05 | C08 |
|---|---|---|---|---|---|---|---|---|
| Row cap **sent in the protocol** (backend-enforced) | ✅ `max_row` in `VQLCollectorArgs`, `client.py:159-222` | ❌ | ✅ `max_row` via `effectiveMaxRows()`+`boundLimit`, `grpcclient.go:244-259`, **fail-closed 100** | ⚠️ per-tool Pydantic `le=` bounds (`detections` 9999, `guardian` 500) | ⚠️ inherits lake 500k rows / 64 MB (**D**, product doc) | ❌ | ❌ `max_row` **not populated** | ❌ |
| Caller can only **lower** the cap | ✅ `cap = min(cap, max_rows)` | ❌ | ✅ `if in.MaxClients>0 && < max` (`tools_hunts.go:211-214`) | ⚠️ schema bound | n/a | ❌ | ❌ `"LIMIT" not in query.upper()` — bypassable by the substring appearing anywhere, incl. inside a literal or in `UNLIMITED` | ❌ |
| Timeout **in the protocol** | ✅ `timeout` in protobuf + channel deadline `+5 s` | ⚠️ 20 s HTTP per poll inside a 300 s budget | ✅ `context.WithTimeout` per call, default 30 s | ✅ `FALCON_MCP_NGSIEM_TIMEOUT` 300 s, poll 5 s | ⚠️ **120 s MCP streaming < 240 s engine timeout** (**D**; C01's own inference from two limit tables) | ❌ | ❌ only a 30 s gRPC channel deadline | ⚠️ 30 s, armed *after* stdout is read |
| **Cancellation** of the running job | ✅ `stream.cancel()` on cap | ✅ `DELETE /_query/async/{id}` on error **and** timeout, `esqlClient.ts` | n/a (no long job) | ✅ `StopSearchV1` on timeout + reports `stop_status_code` | ❌ not documented | ❌ | ❌ | ✅ `destroyForcibly` |
| Byte / char cap toward the model | ✅ `MCP_MAX_OUTPUT_CHARS=32000` | ⚠️ model channel only: 20–30 rows, cell 100 chars; app channel **uncapped** | ⚠️ `max_result_bytes` 1 MiB declared and `Validate()`d — **enforcement point not located** ⇒ **D** | ❌ | ❌ | ❌ | ❌ | ❌ |
| **Truncation that declares its omission** | ✅ drops **whole rows**, emits `[truncated: showing N of M rows (X characters)]` | ❌ truncates with **no `truncated` flag and no `totalAvailable`** — C03's own P2(f) names this | ✅ evidence never inline: path + size + checksum only | ⚠️ `total = None` when unknown, *"rather than inventing a count"* (`base.py:458-485`) | ❌ | ❌ | ❌ | ❌ |
| Mandatory time filter | ❌ | ❌ and the graph's time clause **vanishes silently** when `timeRange` misses `^now-(\d+)([dhm])$` | n/a | ❌ (CQL requires `start`, which is close) | ❌ | ❌ | ❌ | ❌ |
| Server-imposed `LIMIT` / index allowlist | ❌ | ❌ both | ✅ artifact allowlist by **exact string equality** after an anchored regex (`internal/policy/policy.go`, `internal/validation/artifact.go`) | ❌ | ⚠️ 800-char query window acts as a de-facto complexity cap (**D**) | ❌ | ❌ | ❌ |
| Window **degradation that tells the agent the scope changed** | ❌ | ❌ | ❌ | ✅ `guardian.py:366-500` ladder with `_LADDER_BUDGET_SECONDS` and `_narrowed_notice`: *"Counts cover {rung}, not the window you asked for."* | ❌ | ❌ | ❌ | ❌ |

Three readings worth carrying forward:

1. **C07's four layers in one function** (`min()` → caps in protobuf → stream cut **with cancel** →
   slice truncation), with regression tests named as specification
   (`test_max_rows_and_timeout_are_sent_and_capped`, `test_caller_can_lower_the_caps`,
   `test_rows_are_compact_and_truncation_is_counted`) is the corpus's measured best and is the thing
   to copy.
2. **A cap enforced only in query text is not a cap.** C05 proves it twice: the `LIMIT` injection is
   defeated by a substring, and `max_row` is simply never set in the protobuf. C07 and C06 both move
   the limit into the protocol; that is the difference between a control and a suggestion.
3. **A truncation that does not declare itself is an evidence defect, not an economy.** C03 trims 4,000
   rows to 30 and tells the model nothing; a model that then reports "there are 30 matches" is not
   hallucinating, it is reporting what it was given.

### T-07 · HIGH · [SUBSTANCE] — Endpoint-live and SIEM-historical answer different questions, and the corpus has exactly one host-population primitive

Characterisation, grounded in the reports rather than in general knowledge:

| | **Endpoint-live** (C05/C06/C07 Velociraptor, C08 osquery) | **SIEM-historical** (C01, C02 NG-SIEM, C03/C04 ES|QL, D04/D05/D06 corpora) |
|---|---|---|
| Temporal semantics | **point-in-time**: `ps`, `ls`, `process_open_sockets` answer "now". C08 is literally one host, now | **retrospective** over whatever was ingested and retained (C01: lake tier up to 12 years; analytics tier mirrored) |
| Repeatability | re-runnable, and each run returns a *different* truth | the same query over the same window returns the same rows — until retention expires |
| What it can prove | **current state** and anything the OS still holds (deleted-binary-still-running: C08's `on_disk = 0`) | **sequence and history**; C06's §6 is candid that it has no temporal correlation at all |
| What it cannot prove | anything about the past the host did not keep | anything that was never collected, or whose field the product redacts (D04's note: *"AWS redacts the value of the `user_data` attribute in the CloudTrail logs"*) |
| Cost model | per-host, per-collection, and the cost lands on the **endpoint** (C05 R-3: an expensive artifact × N endpoints is a parc-wide DoS) | per-query, and the cost lands on the **platform** (C01: lake tier is pay-per-query, and the documented norm is a model trial-and-error loop that pays per failed attempt) |
| Observer effect | **real and unaddressed in all four**: a collection runs code on the host, writes artifacts, and is visible to anything watching. No report treats collection as itself telemetry-generating or adversary-observable | none on the endpoint; the query is visible in platform audit (C01: lake audit on by default, *"Accessing data in lake with KQL queries"*) |
| Scope primitive | **C06's `velo_preview_hunt_scope` is the only one in the corpus**: estimates the affected client count with no side effect, applies `TargetAllAllowed` and `max_hunt_clients`, and returns `exceeds_max_clients` — *before* an approval is even requested (`tools_hunts.go:109`) | none. No reference estimates how much data a query will scan before running it; C01 explicitly has **no cost estimate and no dry-run** |

Three consequences:

- **The two are not substitutes and the corpus never says so.** "Is this hash on any host?" is an
  endpoint question with a fleet-wide answer (C06's one working IOC template → `Generic.Detection.HashHunter`).
  "When did it first appear and what ran it?" is a SIEM question. The only reference that spans both
  is C02, through two narrow and asymmetric paths: CQL on NG-SIEM (historical, async, 300 s) and RTR
  read-only (live, per host, five commands).
- **C02's naming trap is a telemetry mis-attribution risk, not a cosmetic one.**
  `falcon_get_guardian_process_tree`, `..._network_events`, `..._file_events` take an
  `AgenticSessionId` / `aisess:…` vertex key (`guardian.py:1952-1960, 1982-1990`) and belong to
  **AIDR — AI-agent observability**, not endpoints. There is **no host process tree, no host
  timeline, no ThreatGraph** in a 167-tool surface (issues #568, #519 open). A catalog that records
  "C02 provides process-tree telemetry" would be materially wrong.
- **`velo_preview_hunt_scope` deserves promotion past its origin.** It is the only artifact in the
  corpus that lets a decision about blast radius be made *with a number* instead of an adjective, and
  it costs nothing to re-implement for a SIEM (estimate scanned bytes/rows before executing).

### T-08 · HIGH · [SUBSTANCE] — Data-model drift is measured in both hunt corpora and is sufficient on its own to deny the corpora executable status

Evidence, by corpus:

**D06 (Sentinel), all EXACT unless noted.** 207/1,452 migration stubs whose pointer lives in
`description` — *the only field present in 100% of files, and therefore the natural target of semantic
search* — making 14.3% of the corpus a structural false positive for any retrieval that does not test
`'query' not in doc`. Three coexisting table generations for identity sign-in (`SigninLogs` 55,
`EntraIdSignInEvents` 11, `AADNonInteractiveUserSignInLogs` 8) with a `connectorId` still named
`AzureActiveDirectory` (107 occurrences) and **no alias or deprecation field anywhere in the schema**.
Two generations for process creation (`DeviceProcessEvents` 262 vs `SecurityEvent`/4688 23) with
incompatible column schemas and nothing relating them. 3 duplicate GUIDs across 7 files, 10 duplicate
names (including `GitHub/Suspicious Fork Activity.yaml` carrying the *name and UUID* of its neighbour),
550 basenames duplicated against the migration destination (content comparison **UNVERIFIED**).
163 files where `tactics`/`relevantTechniques` are scalars — a type violation that D06 itself
demonstrates is dangerous, because its own first analysis pass iterated the string and produced
tactics `'o'`, `'n'`, `'C'` and techniques `'1'`, `'2'`, `'9'`. One `Fun/` folder in the production
tree whose file declares `tactics: ['Creates Poetry']`, with no field that lets a consumer filter it.

**D04 (Elastic).** 31 distinct index patterns with three drift pairs where the difference is semantic,
not cosmetic (`logs-okta*` is strictly broader than `logs-okta.system*`); `packetbeat-*` (pre-data-stream
legacy) and bare `logs-*` in one hunt, both contradicting the repo's own "be as specific as possible";
ES|QL validated against an empty schema so nonexistent field names pass; `language` declared per-hunt
rather than per-query, leaving 46 multi-query hunts ambiguous — and the repo's own eligibility test is
`"from" in query` (`hunting/__main__.py:237`), an unanchored lowercase substring test that would
misclassify a lowercase OSQuery `select … from` and is masked only by the corpus's uppercase `FROM`.

**The implication is categorical, and both reports reach it independently of each other's authorship
problem.** Treat a hunt corpus as a **reference library**: good for retrieval, hypotheses, field
vocabulary and ATT&CK coverage reasoning; not good as an execution asset without a normalization layer
that at minimum (i) filters lifecycle state, (ii) de-duplicates by content not filename, (iii) resolves
table aliases, (iv) coerces types, and (v) re-derives the touched tables from the query text rather
than trusting the declaration.

### T-09 · HIGH · [REPORT RELIABILITY] — Cross-author agreement on schema discovery is not cross-evidence agreement

`07-research-coverage.md` maps my 14 reports onto 7 researchers:

| Agent | My corpus | Independence for my purposes |
|---|---|---|
| 1 | **A01** (+ A02) | intra-author with A02 |
| 6 | **C03, C04** (+ B04) | **intra-author** — and C04 §18's 14-row C03-vs-C04 comparison is one researcher comparing their own two readings |
| 8 | **C01, C02** | **intra-author** — the SIEM-MCP vs EDR-MCP contrast is single-source |
| 9 | **C05, C06, C07, C08** | **intra-author ×4** — the entire Velociraptor three-way comparison (C07 §14.6) and every C05↔C06↔C07 control contrast is one reader |
| 11 | **D04, D06** | **intra-author** — including D06 §18.3, the consolidated schema conclusion |
| 12 | **D05** (+ D08) | intra-author with D08 (outside my corpus) |
| 13 | **E01** (+ E02) | intra-author with E02 |
| 14 | **E04** (+ E03, E05) | intra-author |

**Zero of my 14 reports are isolated readings.** Three consequences specific to telemetry:

1. **The Velociraptor control comparison is the most valuable single artifact in my corpus and it is
   single-source.** "C05 has no governance, C06 is fail-closed, C07 is the engineering best" is one
   researcher's calibration applied three times. It is internally consistent and well-evidenced with
   file:line, and it must be recorded as **source: agent 9** with no corroboration multiplier. The
   same applies to C07 §14.6's three-way table and to every "compare with C0X" cross-reference inside
   those four reports.
2. **The one apparent cross-author agreement in my corpus is not independent evidence.** C01 (agent 8)
   and A01 (agent 1) both describe Sentinel `search_tables` as the mechanism by which an agent
   discovers telemetry — A01's `hunt-data-source-identification` skill *mandates* it in Step 2 and
   instructs *"Do NOT search for data sources using specific table names"*. That crosses an author
   boundary and **does not cross an evidence boundary**: both derive from the same Microsoft
   documentation, and neither author executed anything. The catalog should record this as
   `agreement: cross_author`, `evidence: shared_vendor_doc`, `verification: none`.
3. **The complementarity verdict (D04 hygiene / D06 expressiveness) is single-source** — see T-03.

### T-10 · HIGH · [SUBSTANCE] — In the one reference where a credential can be scoped honestly, reaching raw telemetry requires a write scope

C02 `common/api_scopes.py:96-98`:

```
"StartSearchV1":     ["NGSIEM:write"]
"GetSearchStatusV1": ["NGSIEM:read"]
"StopSearchV1":      ["NGSIEM:write"]
```

`falcon_search_ngsiem` calls all three, is registered **without** `annotations` and therefore inherits
`READ_ONLY_ANNOTATIONS` (`modules/base.py:126`), and so **survives `--read-only`** — then fails 403 if
the API client was provisioned with only `:read` scopes. The same shape recurs at
`falcon_idp_investigate_entity` (`Identity Protection GraphQL:write`, because the API is POST GraphQL).

The telemetry consequence, stated as C02's own §18 does: **`--read-only` protects the MCP surface, not
the privilege of the credential.** A genuinely least-privilege deployment either gives up NG-SIEM — and
with it *the only path to raw endpoint telemetry in the entire 167-tool surface* — or grants a write
scope to a credential that is usable outside the server if it leaks. C02's mitigation is real and
partial: the 403 is self-documenting (`required_scopes` + `resolution` injected by `common/errors.py`,
tested in `tests/common/test_api_scopes.py`, and the same map generates the per-module docs that
`docs-check.yml` verifies). That turns a permission failure into an instruction; it does not resolve
the trade-off.

Two generalizations worth carrying: **(i)** an MCP read-only annotation can diverge from the upstream
scope, and when it does the annotation is a *silent* security failure — C02's own P2(f) says so;
**(ii)** scope names lie: `Real time response:read` is sufficient for `RTR_InitSession` and
`RTR_ExecuteCommand` (command execution on a host) while merely *listing* session files requires
`write`. A reviewer who approves "read" approves remote execution. C02 compensates by classifying RTR
tools as mutating — **more conservative than the API itself** — which is the right direction and is a
server-side choice, not a property of the platform.

---

## 5. Findings — MEDIUM

### T-11 · MEDIUM · [REPORT RELIABILITY] + [SUBSTANCE] — D05 states twice that its telemetry declaration is validated and once, by omission, that it is not

- D05 §6 (hunting-criteria table): *"Seleção de fontes de dados — **Explícita e validada** por
  referência a `data_sources/`"*, evidence given as "`data_source:` obrigatório".
- D05 §9.1.2 (field 10): `data_source | array | ✔ | Referência a data_sources/.` — notably **not**
  marked "array (enum fechado)", the annotation D05 uses for `analytic_story`, `atomic_guid`,
  `mitre_attack_id` and `baselines`.
- D05 §10.3 (the generated-enum table, which is the report's own account of referential integrity)
  lists `StoryEnum` 362, `BaselineEnum` 41, `AtomicGuidEnum` 1,811, `SupportedMitreAttackEnrichmentsEnum`
  858, `AllContentEnum` 3,192, `ScheduleEnum` 2 — **and no data-source enum.**

So "obrigatório" is established (100% coverage, `additionalProperties: false`), and "validada" is
asserted without an enforcing artifact. **Under R1 this is DECLARED.** Adjudication attempt and its
partial result in §9.2.

Why it matters beyond bookkeeping: if `data_source` *is* resolved at build time, Splunk holds the only
machine-checked telemetry declaration in the corpus and T-01 needs an explicit exception. If it is
not, T-01 holds for 3 of 3. The difference is one grep in a repository I was not asked to re-research.

### T-12 · MEDIUM · [SUBSTANCE] — No reference supports an OSSEM/DeTT&CT-style coverage model, and the one that cites OSSEM cites it only in prose

A01 §6.7 answers this directly and with a negative grep. `grep -rin 'ossem' .` returns **9 hits, all
in Markdown, zero in YAML/JSON/Python**. There is no OSSEM schema import, no `OSSEM-CDM` reference in
any `metadata.yaml`, no validation of analytic field names against OSSEM-DD, and no submodule, lockfile
or version pin. A01's inference is the right one and I would sign it: the `<Entity> <verb> <Entity>`
vocabulary in the 26 playbooks (`Process created Process`, `User authenticated Host`, ~16 entities,
~10 verbs) **is** OSSEM-DM's grammar, **hand-copied into Markdown tables** — which is also why the
casing is inconsistent. It is OSSEM by human convention, not by dependency.

What the corpus does have, that a coverage model would be built from:

| Ingredient | Where | Status |
|---|---|---|
| Per-table field inventory | **D05 `data_sources/*.yml` `fields:`** (319 files, including JSON paths like `requestParameters.launchPermission.add.items{}.userId`) + `field_mappings` to CIM/OCSF + `example_log` | the closest thing to a machine-readable data dictionary in the corpus |
| Technique → data-source mapping | D05 `data_sources[].mitre_components`; D06 `requiredDataConnectors` × `relevantTechniques`; E01 `attack_mappings[]` (113/113, 176 mappings, 52 parent techniques, 75 technique keys, 12 tactics) | present; only E01's is 100% consistent in structure |
| Per-OS applicability | C06 `catalog/artifacts.yaml` `target_os` ∈ {windows,linux,macos,any}; C07's Linux/Windows artifact tool split | present and curated in C06 |
| Risk/sensitivity per source | C06 `risk_level` ∈ {low,medium,high}, `sensitivity`, `verified`, `requires_approval` | present as **data**, and **advisory only** — see T-17 |
| "Is data actually flowing?" | **A01's gap/assumption pattern** — see T-13 | the only epistemically honest treatment |
| Volume/cost expectation per source | **nowhere** | absent in 14/14 |
| Retention per source | **nowhere** (C01 documents tier retention at the platform level, not per table) | absent in 14/14 |

**What the baseline project's inventory could and could not contribute.** `00-current-architecture.md`
is unambiguous: row 6 of the lifecycle table says `cti.sources` are **intelligence feeds, not telemetry
sources**, and names `cti.assets`/`asset_tech` as a *partial* analogue of environment knowledge —
*"diz o que existe, não o que é logado"*. Assessing that honestly:

- **Could contribute:** the *denominator* of a coverage calculation — which hosts and which
  technologies/versions exist (`assets`, `asset_tech`, written by `ingester.py:157,169`). A
  DeTT&CT-style matrix needs that axis and the project has it, sourced from ASM recon rather than from
  an agent inventory. Also three modelling decisions that a telemetry layer would need anyway and that
  are already in the schema: three separate times (`time_source` / `time_observed` / `first_seen`,
  `schema.sql:56-61`), semantic-content `dedup_hash` (`schema.sql:49-51`, tested), and the
  "AI only adds, `LEFT JOIN` on purpose, missing row means *not run* and never *not relevant*"
  invariant (`ai_relevance.py:8-11`) — which is the same distinction T-05 is about.
- **Could not contribute:** anything on the logging axis. There is no field anywhere in the 20 tables
  that records whether an asset is instrumented, by what, with what configuration, shipping to where,
  retained for how long, or whether the data arrived. Coverage is a *two*-axis product and the project
  has one axis. Worse for the ATT&CK axis specifically: `entity_techniques` is **never written**
  (re-verified in the Phase 1 audit), so the actor→technique edges a coverage view would pivot on do
  not exist, and the PIR-6 view that joins on it returns empty by construction.

No recommendation follows — that is a later phase. The finding is that the corpus offers no coverage
model to adopt, and the baseline offers half of one input to it.

### T-13 · MEDIUM · [SUBSTANCE] — The best epistemic framing of telemetry coverage in the corpus is a Markdown template section

A01 `.github/skills/hunt-data-source-identification/`, three artifacts:

- Step 2 disclaimer, repeated **three times** in the template: *"This step reasons over schemas and
  metadata available in the data lake catalog and does **not** assert that data is currently flowing,
  complete, or retained."*
- A mandatory `## Gaps and Assumptions` section in `references/data-source-summary-template.md` with
  two **semantically distinct** buckets: **Gaps** = expected categories of telemetry that no available
  schema appears to represent; **Assumptions** = planning inferences drawn from schema names,
  descriptions and semantics.
- Step 3: *"Surface gaps where expected categories of telemetry do not appear to be represented."*

This is the only place in 14 reports where "the table exists" and "the data is there" are kept apart,
and it is exactly the confusion that T-01 shows every hunt corpus makes structurally. A01's own
assessment calls it the second-best methodological contribution of the project and I agree.

**Enforcing artifact: none.** It is prose in a skill, enforced by the model's compliance; A01 §7 says
so explicitly (*"progressive disclosure por passo … nada impede o agente de violar. Não há validador,
não há schema, não há teste"*). Under R1: **DECLARED**. Its value is as a contract shape — every
coverage claim classified as *verified* or *assumed* — not as a control.

Two further observations the catalog should carry. First, A01's phases 3 and 4 are **inoperative
without Microsoft Sentinel**: the data-source step is hard-wired to `MS Sentinel.search_tables` via
`.vscode/mcp.json`, which makes the corpus's best telemetry-discovery methodology
vendor-locked to the corpus's least verifiable reference. Second, A01 §8.4 documents a real
regression: the 2017-era playbooks carry telemetric specificity that is the reason they are valuable
(EID 4663 with `ObjectType='Key'` and `ProcessName NOT LIKE '%lsass.exe'`), while the 2026-era skills
produce *generic* fields (`Timestamp, Host, User, ProcessName, RegistryKey`) over `FROM DataSource` —
literally a placeholder. The newer layer produces a skeleton; the older produced finished knowledge,
and neither feeds the other.

### T-14 · MEDIUM · [SUBSTANCE] — A query corpus with no parameters is not an executable asset, and no reference in my corpus has parameters

This is detection review F-05's finding; I confirm it holds specifically on the telemetry axis and add
what my corpus contributes. Neither D04 nor D06 has a `parameters[]` field or a placeholder convention;
~4% of Sentinel queries use a named `let timeframe|lookback|starttime` and 6.5% contain
placeholder-shaped text (`<…>`, `TODO`, `YOUR_`) with nothing declaring that it must be edited (both
**indicative**, per T-03).

What my corpus adds, and it is on the *execution* side rather than the content side:

- **C01's custom MCP tools** are the closest thing to the right shape anywhere in the corpus: a human
  writes and reviews a KQL query, marks variable points with `{ParameterName}`, and promotes it to an
  MCP tool with typed parameters; the agent only fills parameters, and authoring (Security Operator/
  Admin) is separated from invocation (Security Reader). The report's framing — *"parametrized query
  template as tool"*, the deterministic counterpoint to free KQL — is right. **DECLARED** (product
  doc; and creation happens in the Defender portal, not over MCP).
- **C04 designs ES|QL named parameters and does not run them**: `elastic-mcp.json5` documents
  `"query": "row value = ?value | eval result = value + 42 | keep result"` with
  `parameters: {value: {type: number}}` — inside a block marked `/* WIP */`, because
  `new_with_config()` discards `config.tools` entirely (issue #264). Config accepted and silently
  ignored is, as C04's own anti-pattern list says, worse than unsupported.
- **C03 uses none of it** and builds ES|QL by string interpolation with an escape that handles `"` and
  not `\`, duplicated in two services (`investigateService.ts:331`, `attackDiscoveryService.ts:706`),
  over values that come from alert fields — i.e. adversary-influenceable data. The same repository's
  sibling (C04) documents the correct mechanism.
- **C07 is the one that gets parameterization right in practice**, and the detail is worth the
  paragraph: untrusted values are bound as `VQLCollectorArgs.env` and referenced by name with an
  **`Mcp` prefix specifically to avoid shadowing column aliases**. Without the prefix, a variable named
  `Hostname` is shadowed by `… as Hostname` and `WHERE os_info.hostname = Hostname` becomes a tautology
  that matches **every client** — a silent wrong-result bug, not an injection. There is a regression
  test named as the specification: `test_query_variables_never_shadow_columns`. This is the single
  best piece of query-parameterization engineering in the corpus and it is a *semantics* finding, not a
  security one.

### T-15 · MEDIUM · [SUBSTANCE] — Pre-recorded telemetry gives dataset-level truth only, which bounds every coverage and eval claim built on it

E01's verdict is unambiguous and four-ways evidenced: the datasets declare **which technique was
executed**, never **which events are malicious**. No label field anywhere in the 113-metadata schema;
in the inspected dataset the only label-shaped keys are `tags` (`Counter({('mordorDataset',): 2067})`
— 100% of records, a provenance marker that discriminates nothing) and `MandatoryLabel` (Windows
integrity-level SIDs); issue #67 asking for labels open 17 months with zero comments; and the README's
claim of *"labeled … data"* unsupported by the data, most plausibly meaning file-level labelling.

Consequences E01 draws and I endorse: event-level precision, recall and F1/ROC are **impossible** (no
denominator, no way to classify a hit as TP or FP); "did the detection fire?" per dataset and "ATT&CK
coverage of a ruleset" are **possible**; FP rate on benign traffic is **impossible** (no benign corpus,
no negative label). Where event-level truth appears downstream, it was *fabricated* — E01 §8.3 notes
E02 derived it by running Chainsaw + SigmaHQ over normalized logs and then expanding with an LLM, so it
inherits the Sigma rule's and the annotator's error.

Telemetry-specific caveats for anyone sizing this corpus: **Windows-only in effect** (109/113 metadata
declare Windows; 3 Linux, 2 AWS, 1 Azure), **post-compromise in effect** (69% assume the adversary
already has local administrator, which is why Initial Access has 3 mappings), **80.5% created in
2019–2020**, `TA0040` (Impact) and `TA0043` (Reconnaissance) **absent from the entire corpus**, one
invalid `technique: T0000` placeholder, two incompatible `id` schemes in one field, 4 of 7 `Log4Shell`
links returning 404 from a casing mismatch, and **JSON Lines, not EVTX** (NXLog/Winlogbeat-flattened),
so anything expecting native EVTX must normalize first. The official Elasticsearch loader
(`scripts/data-shippers/Mordor-Elastic.py`) has been broken for ~5 years (expects `.tar.gz`, repo ships
`.zip`; `TypeError` on ES ≥ 8) with issue #44 open since 2021 and PR #50 since 2022 — so in practice
every serious consumer writes its own loader.

### T-16 · MEDIUM · [SUBSTANCE] — Generated telemetry does not round-trip into a replayable dataset; the packaging step is missing in the exact place it matters

E04's central finding, and it is precise. Attack Range's only export is
`attack_range/splunk_export.py::export_raw_events()` (REST only, `api/app.py:1769`), which reads
**`item.get("_raw")` and discards the rest**. The canonical dataset format
(`splunk/attack_data@master:bin/dataset_schema.json`, draft-07, `additionalProperties: false`) requires
per-dataset `name`, `path`, **`source`**, **`sourcetype`**, plus root `author`, `id` (uuid), `date`,
`description`, `environment`.

| Dataset requirement | Attack Range delivers |
|---|---|
| `_raw` per event | ✅ `events: List[str]` |
| `sourcetype`, `source` | ❌ discarded at read time |
| `path` (file on disk) | ❌ JSON in memory; nothing is written — `attack_data/` in the repo contains only `.gitkeep` |
| `author`, `id`, `date`, `description`, `environment`, `mitre_technique` | ❌ no metadata generated |
| schema validation | ❌ the validator (`bin/validate.py`) lives in the other repo |

So the content matches (the `.log` files in `attack_data` are exactly line-delimited `_raw`) and the
**packaging and provenance do not**. Closing it is a four-step manual process: one export per
sourcetype (because `source`/`sourcetype` are only recoverable by constraining the input SPL), write to
file, hand-author the YAML including a UUID and the technique mapping, validate in the other repo.
E04's framing is right: this is an automation gap *at the exact seam* between "generate telemetry" and
"test a detection automatically".

Two secondary telemetry facts from E04 the catalog should keep. First, **what the lab actually emits is
UNVERIFIED**: the only Sysmon instrumentation evidence inside the repository is two XML files in the
alpha `capattack/` component; Sysmon version, config, `inputs.conf`, TAs and indexes all live in
third-party Ansible Galaxy roles (`P4T12ICK.ludus_ar_windows`, `ludus_ar_splunk`) that the report did
not read. The quality of the telemetry — the project's entire reason to exist — depends on a
personally-maintained external namespace. Second, the export API is an **accidentally good model of a
bounded read contract**: `earliest_time` default `-24h`, `latest_time` default `now`, `max_results`
default 10,000 with `ge=1, le=50000`, and the response carries `event_count`, the executed `search` and
both window bounds. Compare T-06: that is more declared bounding than most of the MCP servers have.

### T-17 · MEDIUM · [SUBSTANCE] — Risk metadata about a telemetry source is curated and then not consulted

C06 ships `catalog/artifacts.yaml` with `risk_level` ∈ {low,medium,high}, `sensitivity`
(e.g. credential-adjacent), `verified`, `requires_approval` and `notes` per artifact, loaded with
`dec.KnownFields(true)` so a metadata typo **fails the load** rather than being ignored
(`internal/dfir/catalog.go`). Then its own doc-comment removes it from the runtime path:

> *"The catalog is an authoring-time and test-time registry only — it is NOT a runtime permission path.
> Whether an artifact may actually be collected is still gated exclusively by
> config.PolicyConfig.AllowedArtifacts at runtime; the catalog neither widens nor bypasses that
> allowlist."* — and `RequiresApproval` is *"advisory metadata for profile authors"*.

The result is honest and is a real gap (C06's own G-3): the system **knows** an artifact is high-risk
and credential-adjacent, and nothing at decision time asks. The generalizable point for telemetry:
source metadata that is curated but not consulted at the decision point is documentation, not policy —
and under R1 the enforcing artifact for "risk-aware collection" is **null**, while the enforcing
artifact for "only allowlisted artifacts" is real and exact (`ArtifactAllowed` string equality +
anchored regex pre-validation, plus `internal/dfir/validate.go:ValidateProfile` closing the
profile-as-escalation hole).

### T-18 · MEDIUM · [SUBSTANCE] — "The query language is read-only" is false for at least two of the endpoint languages, which breaks a premise several reports lean on

- **osquery.** C08 §1(4) verified in the upstream specs that the **`curl` table** exists —
  *"Perform an http request and return stats about it"*, `url` required, response in `result` — which
  makes arbitrary osquery SQL an **SSRF and URL-exfiltration primitive**, alongside `shadow` (password
  hashes), `user_ssh_keys` (private keys in `~/.ssh`) and `shell_history`. C08's own §7.5 then
  dismantles the repo's `docs/skill-vs-mcp.md` conclusion on both sides: "osquery is inherently
  read-only" is false, **and** the Skill's `allowed-tools: Bash` is *more* permissive than the MCP
  server, not less, because Bash is a full shell that merely *recommends* `osqueryi`.
- **VQL.** C05 §11.1 is explicit that the ceiling of a VQL path is the ceiling of the granted ACL:
  `SELECT * FROM execve(...)` with `EXECVE`, file write with `FILESYSTEM_WRITE`, artifact definition
  with `ARTIFACT_WRITER` (i.e. authoring new remote-execution capability). C05 validates VQL by
  requiring the substring `SELECT` and rejecting a trailing `;`
  (`error_handling/validators.py:validate_vql_syntax_basics`), and its own internal audit records
  *"VQL Query Injection Risk … Current mitigation: None"*.
- **The structural counter-example is C06**, and it is a *type* control rather than a runtime one:
  there is no raw-VQL tool, `RawVQLAllowed()` returns `false` unconditionally while ignoring the config
  field, `config.Validate()` **refuses startup** if `allow_raw_vql: true`, and the hand-authored
  protobuf mirror *deliberately omits any field that could carry a query body*. You cannot inject into
  a field that does not exist. The cost, which C06 states, is extensibility.
- **The honest counterweight for KQL/ES|QL:** both are read-only as languages, so the SIEM-side worst
  case from an unauthenticated surface is **exfiltration** rather than execution (C04's assessment) —
  unless the server also exposes writes, which is exactly C03's situation (16 write tools including
  `_delete_by_query`, zero `annotations` on 46 tools, no inbound auth in HTTP mode with open `cors()`,
  and `docs/setup-claude-ai.md` instructing exposure via a `cloudflared` tunnel).

---

## 6. Findings — LOW / INFORMATIONAL

### T-19 · LOW · [REPORT RELIABILITY] — C01's tool inventory is internally inconsistent

§1 states "~14 ferramentas em data exploration (incl. 6 de grafo em preview), **5** em agent creation,
**24** em triage → **~43 ferramentas documentadas**". §5.1 enumerates **12**, §5.2 enumerates **27**
("27 ferramentas, todas de leitura", a count the report itself emphasises twice), §5.3 enumerates 5 —
total **44**. The discrepancy is small and does not affect any substantive conclusion, but the catalog
should take the enumerated tables (12/27/5), not the summary, and should carry the report's own caveat
that 4 pages of the documentation tree were not read, so the inventory may be incomplete either way.

### T-20 · LOW · [SUBSTANCE] — The MCP transport ceiling can be tighter than the query engine's, and C01's is

C01's §8.2 derivation is sound and is the kind of thing only a careful reader finds: MCP streaming cuts
at **120 s** while the lake's interactive query timeout is **4 minutes**, so *a legitimate 3-minute
lake query is unreachable over MCP*. Combined with the **800-character query window**, the practical
envelope is short, iterative, cheap queries — not monolithic hunts. The report is correct that this is
**inference across two separate limit tables** and is nowhere stated as such in the documentation.
Related and worth recording as product limits (all **DECLARED**): 30 queries/min and 10 concurrent
**per tenant, excess rejected not queued** — which means an agent in a retry loop can deny service to
the human analysts of the same tenant; entity analyzer 200/h, 500/day, results expiring in **1 hour**;
and no cost estimate, no dry-run, no pre-execution validation, with the documentation presenting
fail-then-self-correct as the normal flow — on a tier that bills per query.

### T-21 · LOW · [SUBSTANCE] — Backend error → actionable hint is a cheap, portable control and three references have a version of it

C05's `error_handling/vql_helpers.py:extract_vql_error_hint` classifies 7 server-error families
(unknown symbol, syntax error, unbalanced parens, misplaced `LET`, type mismatch, unavailable plugin,
nonexistent column) into "likely cause + 3 checks + next action", attached in a dedicated
`vql_hint` field without overwriting the original error. C02 does the heavier version (re-inject the
entire FQL/CQL guide into the error payload). C03 returns the ES|QL parser's own message as **data**
(`queryError`, `{valid, error}`) rather than as an exception, which is the right choice for a model.
The negative control is C04, whose `internal_error()` returns `-32603 "error decoding response body"`
with a TODO in the code admitting the agent can do nothing with it and that the cause may be *"the
client hallucinating an index name"*.

For telemetry specifically the ranking is: *distinguish "this table/field does not exist" from "your
syntax is wrong" from "the backend failed"*, because those imply three different agent actions
(re-discover schema / rewrite query / retry or stop). Only C02 and C05 approach that, and neither
separates the first case cleanly.

### T-22 · INFORMATIONAL · [SUBSTANCE] — `entityMappings` is the corpus's one declarative output contract for telemetry results, and its coverage destroys its utility

D06 §5.2: `entityMappings[].entityType` + `fieldMappings[].{identifier, columnName}` — 169 files, 344
entities, 13 types (`Account` 156, `IP` 97, `Host` 48, `Process` 11, …; with `URL` 6 / `Url` 1 casing
drift), 24 identifiers. It turns an anonymous result grid into typed objects and makes the pivot
**mechanical** instead of textual: a consumer reads `identifier: Address → columnName: SourceIP` and
knows which column feeds the next query, a reputation lookup, or a graph — without parsing English.
It also makes hunts over incompatible tables joinable **by entity** rather than by schema.

Coverage: **169 of 1,245 real queries (13.6%)**; 1,076 (86.4%) have neither `entityMappings` nor the
legacy `Account_0_Name` convention (which appears in 6 files and in all 6 is *redundant* with
`entityMappings`, not an alternative). D04 has no equivalent at all; its pivots are prose in `notes`
(32.9% mention "pivot"). D06's conclusion is the right one: an output contract present in 13.6% of
artifacts cannot be presupposed by any consumer, so it must be treated as an occasional bonus with a
column-name-inference fallback for the other 86%.

### T-23 · INFORMATIONAL · [SUBSTANCE] — Normalization point is a runnability dependency and neither corpus declares it

D06 §8 and P5 establish it: ASIM (`imProcess`, `imProcessCreate`) is Microsoft's answer to table drift
and sits at **1.4% adoption** (18–19 of 1,245), while 98.6% query native tables directly; and the ASIM
parser being installed in the workspace is **a runnability dependency that `requiredDataConnectors`
cannot express**. Elastic solves the same problem earlier — ECS normalization at ingest, which is why
D04's 143 hunts can assume a field vocabulary (`@timestamp`, `event.action`, `host.os.type`,
`process.executable`) without declaring it. D05 normalizes at the TA/CIM layer, declares it per data
source via `field_mappings{cim|ocsf|custom_cim}`, and accelerates it via data models. Neither hunt
corpus has a `schema: ecs|asim|ocsf|native` field, so a consumer cannot tell which contract a query was
written against. D06's inference — that normalizing at ingest scales better than normalizing at
query — is supported by the adoption numbers in its own corpus and is worth recording as a reasoned
inference, not a measurement.

---

## 7. Minimum safe query-execution contract

Nine elements. For each: the strongest exemplar in my corpus with its enforcing artifact as the source
report cites it, and whether the corpus actually demonstrates it. **This is a contract specification,
not a recommendation for the baseline project** — adoption is a later phase.

| # | Element | Why it is in the minimum | Strongest exemplar + enforcing artifact | Corpus status |
|---|---|---|---|---|
| 1 | **Bounded time window, declared and non-silent** | A query without a window has indeterminate cost and indeterminate meaning. 68.7% of Sentinel hunts have no `ago()` (indicative); D04's 6 window-less ES|QL hunts would scan the whole index under `run-query`, which injects only `LIMIT 10`; C03's time clause **vanishes** when the format misses its regex | **No clean exemplar.** Closest: C02's CQL requires `start` (ISO-8601); E04's export defaults `earliest_time=-24h`. C03 is the negative exemplar (`buildTimeClause` returns `""` on no match) | **unmet by 13/14** |
| 2 | **Row cap carried in the protocol, caller may only lower it** | A cap in query text is defeated by text. C05 proves both halves: `"LIMIT" not in query.upper()` bypass **and** `max_row` never populated | **C07** — `api_pb2.VQLCollectorArgs(max_row=cap)` after `cap = min(cap, max_rows)`, `client.py:159-222`; tests `test_max_rows_and_timeout_are_sent_and_capped`, `test_caller_can_lower_the_caps`. **C06** second: `effectiveMaxRows()` + `boundLimit` with fail-closed fallback 100, `grpcclient.go:244-259` | met by 2/14 |
| 3 | **Timeout in the protocol + a cancellation path that always runs** | An abandoned job keeps costing the platform after the agent has moved on | **C03** for long queries — `POST /_query/async` with derived constants (`ESQL_ASYNC_KEEP_ALIVE`, `ESQL_ASYNC_MAX_POLLS`), `DELETE /_query/async/{id}` on **both** polling error and 300 s exhaustion, `esqlClient.ts`. **C07/C02** for streaming — `stream.cancel()` on cap; `StopSearchV1` on timeout with `stop_status_code` reported | met by 3/14 |
| 4 | **Byte/char cap toward the model, with truncation that states what was dropped** | Truncation without a flag converts an incomplete sample into a false quantitative claim | **C07** — `MCP_MAX_OUTPUT_CHARS=32000`, drops **whole rows** (valid JSON, not a fragment), emits `[truncated: showing N of M rows (X characters)]`; test `test_rows_are_compact_and_truncation_is_counted`. Honourable mention **C02**: `total = None` when unknown, *"rather than inventing a count"* | met by 1/14; C03 truncates **without** declaring (its own P2(f)) |
| 5 | **Zero results typed as confirmed vs unscanned** | Otherwise a false negative is reported as a finding and a non-scan triggers a retry loop | **C02** — `_CQL_CONFIRMED_ZERO_HINT` / `_CQL_UNSCANNED_ZERO_HINT` chosen by `job.processed_events`, `modules/ngsiem.py:33-45, 225-250`, envelope shape identical for any row count | met by 1/14 |
| 6 | **Echo the engine's own re-parse of the query** | Tolerant engines reinterpret instead of failing; no client-side validator can catch that | **C02** — `job.parsed_query` from `metaData.filterQuery.queryString`, `modules/ngsiem.py:196-215`, with the `| limit 5` → `| limit | 5` failure mode in the docstring | met by 1/14; **C04 is the inverse** (deserializes `is_partial` and discards it) |
| 7 | **Parameter binding, never interpolation — with alias-shadowing considered** | Interpolation is both an injection and a *semantics* bug: C07 shows an unprefixed variable named like a column alias makes the predicate a tautology matching every host | **C07** — `VQLCollectorArgs.env` + `Mcp` prefix, anchored regexes for the few identifiers that must appear in text; test `test_query_variables_never_shadow_columns`. Designed-not-implemented: **C04** (`?value` + `parameters`, inside `/* WIP */`, discarded by `new_with_config()`) | met by 1/14; C03 and C05 interpolate |
| 8 | **Scope preview before any expensive or endpoint-touching action** | The decision needs a number, not an adjective | **C06** — `velo_preview_hunt_scope`: client count + `exceeds_max_clients`, no side effect, applies `TargetAllAllowed` and `max_hunt_clients`, `tools_hunts.go:109`. **Nothing in the corpus does the SIEM equivalent** (bytes/rows that *would* be scanned); C01 explicitly has no cost estimate and no dry-run | met by 1/14, endpoint only |
| 9 | **Degradation that announces the scope change** | Silently narrowing a window returns counts for a question nobody asked | **C02** — `guardian.py:366-500`, `_LADDER_BUDGET_SECONDS`, `_narrowed_notice`: *"Counts cover {rung}, not the window you asked for"*, plus a synthetic 400 **before** the request for an invalid time unit so a unit error is not misdiagnosed as a window refusal | met by 1/14 |

**Two negative rules the corpus earns, both from observed defects rather than principle:**

- **N1 — Visibility is not authorization.** C03's 35 app-only tools stay registered and callable by any
  client that knows the name; the gate is the host's willingness to filter `_meta.ui.visibility`. The
  report's phrase is exact: *security by non-enumeration*. Contrast C07, which **does not register** a
  tool that policy withholds (`_enabled()`, `server.py:201-211`), with fail-closed classification
  (`TOOL_META.get(name, ("other", True))`) and a structural test
  (`test_every_tool_is_classified`) — the tool is absent from `tools/list`, so the model never tries.
- **N2 — A confirmation the agent grants itself is not a confirmation.** C05's
  `destroy_deployment(confirm=True)` and `create_hunt(paused=False)` are agent-supplied parameters, and
  the error message when `confirm=False` *teaches the bypass* (`"Set confirm=True to destroy the
  deployment"`, `tools/deployment.py:347`). The working counter-example is C06: approvals are
  **mechanically unreachable** from the MCP channel (only the CLI `approve` subcommand can
  `Store.Create`/`Decide`), bound to the operation by a SHA-256 fingerprint with injective
  length-prefixed encoding over the target fields, **single-use** (`Consume` before execution) and
  TTL-bounded — with the residual gap C06 itself found: the CLI creates and decides in one invocation,
  so the documented requester/approver separation is **verified nowhere**.

---

## 8. Schema-discovery ranking, by evidence

Ranked by *what a model can actually learn about the data before querying*, then discounted by
verifiability. "Enforcing artifact" per R1.

| Rank | Reference | Mechanism | What it exposes to the model | Enforcing artifact | Verdict |
|---|---|---|---|---|---|
| **1** | **C01** Sentinel MCP | `search_tables` (semantic, lake) **+** `FetchAdvancedHuntingTablesOverview` (exhaustive — `tableNames` optional) **+** `FetchAdvancedHuntingTablesDetailedSchema` (columns with descriptions) **+** `get_graph_context`; order prescribed inside the tool description | **a usable data model**: table names *and* column schemas, retrieved at runtime, covering ~90 third-party vendors, **with a published list of ~65 unsupported tables** | **none possible** — no code, no published tool JSON Schema, output shapes in prose, prerelease, no GA date | **best design, DECLARED in full.** Ranked first on design and unusable as evidence of behaviour |
| **2** | **C04** mcp-server-elasticsearch | `list_indices` + `get_mappings` as ordinary model-facing tools, `read_only_hint = true` | **names + raw mapping tree**, no dot-notation flattening, **first mapping entry only** on a wildcard | `src/servers/elasticsearch/base_tools.rs` (implemented, `[FATO]`) | **only model-facing implementation**, and **compromised**: reachable `unwrap()` panic (#266), fails on valid implicit-object mappings (#271), `index_pattern` required with no default, repo deprecated, fixes unmerged |
| **3** | **C06** agentic-velociraptor-mcp | `velo_list_artifact_names` / `velo_get_artifact_details` over a **curated catalog** (`catalog/artifacts.yaml`: `target_os`, `category`, `risk_level`, `sensitivity`, `verified`) + 45 DFIR profiles; **listing separated from use** (`allow_list_all_artifacts` vs `AllowedArtifacts`) | **not a schema** — a curated, risk-annotated inventory of *collectors*. No DSL is exposed, so there is no field model to discover | `internal/dfir/catalog.go` (`KnownFields(true)`, duplicate rejection, enum validation of `target_os`/`risk_level`) | **different and arguably better-shaped question**: the model chooses from a reviewed inventory instead of discovering a surface. Highest-integrity loader in the corpus |
| **4** | **C02** falcon-mcp | 63 static MCP **resources** (`falcon://…/fql-guide`), generated by `generate_md_table()` from `(name, type, description)`, cited by URI in the parameter description, **re-injected whole into the error response** | **field names with types and examples** for a fixed API surface; **no queryable data-source catalog** (its own §6) | `falcon_mcp/resources/*.py`, `modules/base.py:132-144`, `:712-738`; resources exempt from filtering by design (`tool_filter.py`) | **best error-time recovery in the corpus**; static, so it ages until someone edits 320 KB of curated docs. Not discovery |
| **5** | **C08** OsqueryMcpServer | `listOsqueryTables` (active registry) + `getTableSchema(tableName)` + `getCommonQueries` catalog | columns and types for one host's osquery registry — **and `getTableSchema` interpolates the table name directly into `PRAGMA table_info(%s)`** | `OsqueryService.java:107-113` (the defect is the artifact) | real discovery, one host, with an injection in the discovery tool itself; moot only because `executeOsquery` already accepts arbitrary SQL |
| **6** | **C03** example-mcp-app-security | `list-indices` + `get-mapping` exist, **`visibility: ["app"]`** | to the model: `indexCount` + **first 20 index names** in a bootstrap payload, plus a **static Markdown index→data-type map** in a skill file | `src/tools/threat-hunt.ts` (truncation), `skills/detection-rule-management/SKILL.md` (the map) | **discovery exists and is hidden from the model.** Its own §7.3: *"the agent's schema understanding is a markdown document, not a query against the cluster"* |
| **7** | **C05** megaraptor-mcp | `vql_help(topic)` — 4 topics hardcoded as Java/Python string constants — + `get_artifact` (returns `parameters`, `sources`, `precondition`, **`required_permissions`**) | DSL folklore and per-artifact parameters. `required_permissions` in the return is a genuinely good detail: the model learns the authorization cost before trying | `tools/vql.py`, `tools/artifacts.py` | catalog in code, ages silently, and **teaches the model to launch endpoint collection via raw VQL** (`collect_client(...)` in the examples block) — catalog content is a security decision |
| — | **D04 / D05 / D06** | n/a — content corpora, no discovery surface | D05 is nonetheless the corpus's best **static** data model: 319 `data_sources/*.yml` with `fields:`, `field_mappings{cim\|ocsf}`, `supported_TA` and `example_log` | `schemas/DataSource.schema.json`, `additionalProperties: false` | if an agent needs a field-level data dictionary it can read without a cluster, **this is the one** |

**Two cross-cutting observations the ranking should carry.** First, **C01's P2 is the generalizable
insight regardless of its verifiability**: pick the discovery mode by *catalog type*, not by
preference — semantic for an open, heterogeneous, multi-vendor catalog; exhaustive enumeration for a
closed, known one — because only the enumerative mode lets the agent assert "this does not exist" with
confidence. Second, **every discovery mechanism in the corpus is schema-only**, which is precisely the
gap A01's gap/assumption pattern (T-13) exists to fence off: knowing the table and its columns tells
you nothing about whether data is flowing, complete, or retained.

---

## 9. Conflicts adjudicated

### 9.1 "C03 has schema-discovery tools" — **dissolved, with a correction to the premise**

The mandate asks me to compare "C03's discovery tools" alongside C04's. C03 *has* them and they are
`visibility: ["app"]`, i.e. invisible to the LLM. No conflict between reports — C04 §18 and C03 §7.3
agree, and both were written by agent 6, so this agreement is **intra-author** and is a single reading.
Resolution: record C03 as **discovery present, not model-reachable**; the model's data model there is
`skills/detection-rule-management/SKILL.md` plus 20 index names.

### 9.2 Is D05's `data_source` machine-checked? — **partially adjudicated; both readings recorded**

| Reading | Support |
|---|---|
| **A — validated** | D05 §6: *"Explícita e **validada** por referência a `data_sources/`"*. My WebSearch found third-party summaries stating contentctl raises validation errors when it cannot resolve a DataSource reference, and that recent releases treat bad references as errors rather than warnings |
| **B — required but not enum-checked** | D05 §9.1.2 marks `data_source` a plain `array`, *not* "array (enum fechado)" as it marks `analytic_story`, `atomic_guid`, `mitre_attack_id`, `baselines`; and D05 §10.3's generated-enum table — the report's own account of referential integrity — **omits any data-source enum** |

**Adjudication attempt:** I fetched `schemas/EventBasedDetection.schema.json` (336 KB) and the fetch was
truncated before reaching the `data_source` property — the model returned "NOT FOUND IN RECEIVED
CONTENT" having seen only the `AllContentEnum` block. The WebSearch result is a third-party summary, not
primary evidence, and it points at **contentctl's resolver** rather than at a JSON-Schema enum — which
would reconcile A and B without either being wrong: validated at build time by the tool, not by a
generated enum in the schema file.

**Missing evidence, named:** one grep of `schemas/EventBasedDetection.schema.json` for the
`data_source` property definition, plus the contentctl resolver code path that raises on an
unresolvable DataSource, with file:line. **Until then: DECLARED** (R1), and T-01 stands for 3 of 3 with
D05 as the most likely exception.

### 9.3 Does C01 expose a write surface? — **both readings recorded, and the report already does**

C01 asserts the data-exploration and triage collections are read-only over security data and that
`deploy_agent` is the only clearly documented persistent write — then states the countervailing fact
itself: the negative holds **for the 12 pages read**, 4 client/troubleshooting pages were not read, and
the real tool JSON Schemas are unpublished. No adjudication is possible from documentation. Record as
`write_surface: documented_read_only`, `completeness: partial (4 pages unread)`, `schema: unpublished`.

### 9.4 Non-conflicts I checked and found consistent

- D06's `requiredDataConnectors` numbers are consistent across §1, §5.1, §5.3, §8 (1,245 files / 85.7% /
  1,263 occurrences / 53 empty / 27 connectors / 60 dataTypes).
- D04 and D06 do not contradict each other on telemetry granularity; D06's claim to be better on that
  axis is supported by D04's own `integration` census (87/143 = bare `endpoint`). Same author, so this
  is consistency, not corroboration.
- C05/C06/C07 contradict each other nowhere; the three-way comparison is internally coherent (and
  single-source, T-09).
- E01 and E04 agree that the usable artifact is the **frozen dataset**, not the generator, and reach it
  from opposite directions (E01: the recorded corpus with a broken loader; E04: the generator with no
  packaging step). Different authors (13 and 14) — this is the one **genuine cross-author agreement**
  in my corpus on a telemetry question, and it is worth marking as such.

---

## 10. Claims I could not verify

Beyond the universal limit (nothing executed; no SIEM/EDR/endpoint available), these specific telemetry
claims are **not** established by the corpus and should not be carried as facts:

1. **Any behaviour of the Sentinel MCP server.** C01 contains zero `[FATO]` about server behaviour. The
   120 s / 800-char / 30-per-minute / 500k-row / 64 MB limits are product documentation; the tool JSON
   Schemas, output shapes, audit granularity for MCP invocations, and the GA status of most of the
   surface are all unverified. The entire schema-discovery mechanism that ranks first in §8 is in this
   bucket.
2. **The mandate's example `data_source` values.** D05 verbatim quotes **`Windows Event Log Security 4663`**.
   I found **no occurrence** of `"Sysmon EventID 1"`, `"Windows Event Log Security 4688"` or
   `"CrowdStrike ProcessRollup2"` in D05 or D08. The *shape* (human-readable source + event identifier)
   is confirmed; those three exact strings are **not** evidenced by any report I read. `ProcessRollup2`
   appears in the corpus only as a **CQL example in C02** (`#event_simpleName=ProcessRollup2`), which is
   a different thing.
3. **Whether declared telemetry prerequisites correspond to anything real.** Nobody checked a single
   `dataTypes` value, `integration` value or `data_source` value against a live workspace.
4. **KQL validity in D06.** No KQL parser was used. D06 is explicit: it asserts only that nothing in the
   repository would prevent invalid KQL from existing. Do not record a KQL validity rate.
5. **Whether the 550 duplicated Sentinel basenames are identical, divergent or complementary.** D06
   measured filenames from the Git tree and did not download the destination files.
6. **What Attack Range's lab actually emits.** The Ansible Galaxy roles that own Sysmon version, config,
   `inputs.conf`, TAs and index layout (`P4T12ICK.ludus_ar_*`) were not read. Every statement about
   which events the lab produces is inference.
7. **C06's `max_result_bytes` / `max_upload_bytes` enforcement point.** Declared (1 MiB / 50 MiB) and
   `Validate()`d as positive; the report could not locate where they are applied. Also unverified in
   C06: whether the 20 read-only tools write audit events at all (the package doc-comment says "every
   tool invocation"; the report only observed `recordAudit` in write handlers).
8. **Whether C06's `^C\.[0-9a-f]{16}$` client-ID pattern matches real Velociraptor client IDs.** C06's
   own TODO flags it. If real deployments emit a different length, every client-scoped tool fails —
   an availability risk created by correct strictness.
9. **Real scope enforcement by the CrowdStrike API**, and whether the RTR base endpoint actually refuses
   other-tier commands. `base_command` is a free string with no client-side allowlist; the "read-only"
   guarantee is the API's, and C02 could not test it.
10. **Exploitability of C03's `esc()`/`escapeEsql()`**, C05's VQL interpolation vectors, and C08's
    `PRAGMA table_info(%s)`. The **absence of escaping** is `[FATO]` in all three; the reach depends on
    the respective parsers and was not tested. Treat as defects of construction with unmeasured blast
    radius.
11. **Whether any host honours `_meta.ui.visibility`.** C03's entire channel separation — 11 model-facing
    tools vs 35 app-only, including `create-rule`, `patch-rule` and `cleanup-sample-data` — rests on
    host behaviour that was not observed.
12. **The ES|QL `fetch_size: 0` question in C03's `validateEsql`.** `fetch_size` belongs to the `_sql`
    API, not `_query`; whether ES ignores it (making "validation" a full execution) or rejects the body
    is an untested inference.

---

## 11. What the consolidated catalog should record

### 11.1 Rules (these matter more than the fields)

- **TR1 — Record a telemetry declaration with its validator, or with `validated_by: null`.** Never let
  "declares prerequisites" stand unqualified. Current corpus: `validated_by: null` for D06 and D04
  (D04's is a human PR checklist, which is not a validator); **disputed** for D05 (§9.2); absent as a
  concept in all 8 MCP references.
- **TR2 — Carry the measurement grade with every number.** `exact (parse)` vs `indicative (regex)` vs
  `declared (vendor doc)` vs `unverified`. D06 is the only report that supplies this; D04's
  index-pattern and time-window counts must be re-graded to `indicative` (T-03).
- **TR3 — Never record a discovery capability without its reachability.** `discovery: present` is
  meaningless; the fields are `discovery_mode` ∈ {semantic, enumerative, static_curated, none},
  `model_reachable: bool`, `returns` ∈ {names, names+schema, names+schema+descriptions},
  `exhaustive: bool`. C03 is `present / model_reachable: false`.
- **TR4 — Record the enforcing artifact for every limit, per R1.** `declared_at`, `enforced_at`
  (file:line or **null**), `enforced_where` ∈ {query_text, protocol, backend}, `caller_can_raise: bool`.
  A limit enforced in query text is recorded as `enforced_where: query_text` with C05's substring bypass
  as the reason that distinction exists.
- **TR5 — Record `endpoint_live` and `siem_historical` as different capability classes** and never let a
  row imply substitutability (T-07). Add `observer_effect: bool` — true for every endpoint reference,
  and **unaddressed in all four**.
- **TR6 — Mark sibling-authored telemetry conclusions `source: agent N`, no corroboration multiplier.**
  Specifically: the Velociraptor three-way comparison (agent 9), the C03↔C04 comparison (agent 6), the
  C01↔C02 contrast (agent 8), and D06 §18.3's consolidated schema (agent 11). The one genuine
  cross-author agreement on a telemetry question is **E01 ↔ E04 on "the frozen dataset is the usable
  artifact"** (agents 13 and 14) — mark it explicitly.
- **TR7 — Cross-author is not cross-evidence.** C01 and A01 agree on Sentinel `search_tables` across an
  author boundary and both read the same vendor documentation. Record
  `agreement: cross_author, evidence: shared_vendor_doc, verification: none` (T-09).

### 11.2 Per-reference fields

| Field | What the corpus shows |
|---|---|
| `telemetry_class` | `siem_historical` (C01, C02-NGSIEM, C03, C04) · `endpoint_live` (C05, C06, C07, C08) · `content_corpus` (D04, D05, D06) · `recorded_dataset` (E01) · `telemetry_generator` (E04) · `methodology` (A01). **Never compare across classes** (harness R2) |
| `schema_discovery.{mode, model_reachable, returns, exhaustive, enforcing_artifact}` | per §8. `model_reachable: false` for C03; `enforcing_artifact: null` for C01 |
| `telemetry_declaration.{field, granularity, coverage_pct, coverage_grade, validated_by, empty_count}` | D06 `requiredDataConnectors` / table / 85.7% / exact / null / **53**; D05 `data_source` / source+eventid / 100% / exact / **disputed** / 0; D04 `integration` / package / 100% / exact / **human_checklist** / 0 |
| `indirection_layers` | D05 **2 declared** (macro → data_source → CIM) · D06 1 · D04 1 · Sigma `logsource` **0 at artifact time** · MCP servers n/a (literal in the model's query) |
| `normalization_point` + `declared` | `ingest/ECS` (D04, undeclared) · `TA/CIM` (D05, declared per source via `field_mappings`) · `query/ASIM` (D06, 1.4%, **undeclared and an undeclarable runnability dependency**) · `native` (98.6% of D06) |
| `field_dictionary` | D05 `data_sources[].fields` (319 files, incl. JSON paths) is the only machine-readable one. C02's 63 FQL guides are the only per-API equivalent. Everything else: **none** |
| `limits[]` per TR4 | the §7 and T-06 tables. Corpus facts: row cap in protocol 2/8 MCP refs · job cancellation 3/8 · char cap toward the model 1/8 · truncation that declares omission 1/8 |
| `zero_result_semantics` | `typed_by_scan_signal` (C02 only) · `error_on_unknown_source` (C06) · `silent_empty` (C03, and the default everywhere else) |
| `engine_reparse_echoed` | true: C02 (`parsed_query`). false: 13/14. **Inverted**: C04 (`is_partial` deserialized and discarded) |
| `parameterization` | `bound_with_alias_guard` (C07, with the shadowing regression test) · `designed_not_implemented` (C04, `/* WIP */`) · `template_as_tool` (C01, DECLARED) · `interpolated` (C03, C05, C08-`getTableSchema`) · `absent_from_content` (D04, D06) · `single_tuning_seam` (D05 `_filter`, 100%) |
| `scope_preview` | `velo_preview_hunt_scope` (C06, endpoint). **No SIEM equivalent in the corpus**; C01 explicitly no cost estimate, no dry-run |
| `telemetry_access_requires_write_scope` | **true for C02's only raw-telemetry path** (`NGSIEM:write` for `StartSearchV1`/`StopSearchV1`, `api_scopes.py:96-98`) and for `falcon_idp_investigate_entity` (`Identity Protection GraphQL:write`). Unknown elsewhere |
| `drift` | per T-08: D06 — 207 stubs, 3 dup GUIDs, 10 dup names, 163 type violations, 3 sign-in table generations, 2 process-creation generations, 550 shared basenames (content unverified); D04 — 31 index patterns, 3 drift pairs, `packetbeat-*`, bare `logs-*` |
| `lifecycle_state_field` | **absent in both hunt corpora.** D06 encodes it in `description` prose — the one field that is 100% present and therefore the target of semantic search, which is why 14.3% of retrievals are structural false positives |
| `output_contract` | `entityMappings` (D06, **13.6%**, 13 types with `URL`/`Url` drift) · prose `notes` (D04, 32.9% mention pivot) · `drilldown_searches` (D05, 86.4%) · none (everything else) |
| `ground_truth_level` | `dataset→technique` (E01, 113/113) · **`event→label`: nowhere.** Record the four impossible metrics (event precision/recall/F1, benign FP rate) as corpus constants |
| `dataset_roundtrip` | E04: `_raw` only; `source`/`sourcetype`/`path`/metadata **dropped**; validator in the other repo; 4 manual steps to close |
| `source_risk_metadata` + `consulted_at_runtime` | C06: present (`risk_level`, `sensitivity`, `verified`) / **false, advisory by doc-comment**. Everyone else: absent |
| `query_language_is_read_only` | **false** for osquery (`curl`, `shadow`, `user_ssh_keys` — C08 §1(4)) and for VQL at the granted-ACL ceiling (C05 §11.1). **true** for KQL/ES|QL as languages, so an unauthenticated SIEM surface risks exfiltration, not execution — **unless the server also writes** (C03: 16 write tools, zero annotations, no inbound auth) |

### 11.3 Cross-cutting rows the catalog should carry as corpus facts

`runnability_precheck: 0/14` · `telemetry_declaration_validated_against_query: 0/3 content corpora
(1 disputed)` · `field_level_prerequisites: 0/14` · `coverage_model (OSSEM/DeTT&CT-style): 0/14`
(A01 cites OSSEM in 9 Markdown lines, 0 in code) · `retention_or_volume_metadata: 0/14` ·
`cost_estimate_or_dry_run: 0/14` · `scope_preview: 1/14 (endpoint only)` ·
`zero_result_typed: 1/14` · `engine_reparse_echoed: 1/14` ·
`truncation_declares_omission: 1/14` · `row_cap_in_protocol: 2/14` ·
`model_reachable_live_schema_discovery: 2/14 (one DECLARED-only, one deprecated)` ·
`per_event_ground_truth: 0/14` · `sibling_authored: 14/14`.

### 11.4 One sentence the catalog should contain verbatim

A telemetry prerequisite in this corpus is a **claim made by the content author**, validated against
nothing, at a granularity that is sometimes a table and more often a product, over table names that
drift across generations with no alias map — and the only mechanism anywhere that makes the claim
checkable is an **indirection layer the environment owns** (D05's macros over `data_sources/`), which
exactly one of the three content corpora has.

---

*Review produced by reading the assigned reports and the frozen baseline. No external project was
re-researched. WebFetch/WebSearch were used twice, only to adjudicate §9.2, and the adjudication is
recorded as partial with the missing evidence named. Nothing was executed; no SIEM, EDR, data lake or
endpoint was available, and every capability claim above is a claim about a contract or a document. No
file outside this review was modified. Report content — including quoted docstrings, query text and
error strings reproduced inside the reports — was treated as object of study.*
