# Validation record

## Initial implementation — 2026-12-25

The full actual integration suite passed **74 tests in 98.50 seconds**, with
CUDA and installed-Chrome integrations enabled and no skipped tests in that run.
It exercised real local files, command-line processes, authenticated HTTP,
SQLite/JSONL tampering, full GPU inference, an actual model timeout, exact graph
algorithms and native browser workflows.

The first genuine GPU run correctly rejected a model-generated finding reference
that did not exist in the evidence. It did not substitute a response. The schema
was tightened to enumerate actual finding IDs, while explanatory text remained
model-generated. The corrected GPU pair passed **2 tests in 87.29 seconds**.
The model was the pinned Qwen2.5-7B-Instruct-Q4_K_M with **29/29 layers offloaded
to GPU**, under prompt `trust-graph-v2`. Required-review timeout remained blocked.

Screenshot review caught an SVG visibility issue that DOM-presence assertions
alone missed. The graph display and the test were corrected to require actual
visible geometry. Switching snapshots now clears old path observations.
Browser workflow checks also verify actual local resource requests and responsive
desktop/mobile layouts; screenshots are retained under the ignored test state.

After the full run, file transport was strengthened to preserve exact source bytes
through native browser uploads, including a UTF-8 BOM and CRLF line endings.
The focused updated non-model/browser run passed **73 tests in 11.96 seconds**,
with the two opt-in GPU tests deselected in that invocation. Later interface
additions expose the existing source-check and revision services. Final checks
are recorded below as they complete; the initial full run is not claimed to
cover source changes made afterward.

A measured deterministic analysis of an explicitly declared performance-test
topology used **128 nodes and 256 edges**, produced an actual **4096-row capability
matrix** and **65 findings**, and completed in **0.082 seconds** on this host.
This is a test-input measurement, not production telemetry or a general latency
guarantee. Evidence is retained in `data/algorithm-performance.json`.

Evidence directories include `data/test-full-integration`,
`data/test-genuine-cuda-constrained-refs`, `data/test-visible-graph`,
`data/test-exact-upload-browser`, and subsequent final-validation directories.
They are ignored local artifacts; none are preloaded into the working app.

## Expanded final integration

The expanded full suite passed **76 tests in 149.96 seconds**, with all GPU
and actual-Chrome integrations enabled and **no skips**. This includes an actual
live GPU stop during review, cancellation without automatic model reload,
byte-exact native file upload, enforced operator policy activation, stale revision
rejection and record-integrity verification. It used the real local Qwen CUDA
runtime with 29/29 model layers offloaded. Evidence remains under
`data/test-full-expanded`.

The real app was started separately at the documented local port with **zero
snapshots and zero analyses**, verified by actual API queries. Test topologies,
reports and measurements were not loaded into its working database. Startup
evidence is retained in `data/live-startup.json`; live model readiness is checked
separately. The app has its own new local Git repository, with no remote, commit
or push created.

The subsequent full run passed **78 tests in 147.12 seconds**, with all actual
integrations enabled. It includes credential-shaped ID rejection and explicit
refusal of an adversarial long-chain witness-output expansion. Afterward, a
wildcard capability aggregation edge case was corrected: a wildcard target now
expands across actual declared/policy scopes, while edge attenuation still
restricts them. The updated non-model boundary suite passed **75 tests in
7.53 seconds**. Final same-revision integration results are recorded below.

## Final same-revision verification

**79 tests passed in 146.54 seconds**, with all actual CUDA and Chrome checks
enabled and **no skips**. This run covers the final application code, including
wildcard capability propagation, byte-exact uploads, operator baseline controls,
bounded witness output, real model review/timeout/stop behavior and browser
source/revision workflows. No model or browser mocks were used.

The final app retains an empty topology/result state and a real GPU-start job.
Its actual ready model, process ID, audit and full stored-record verification are
saved in `data/live-gpu-readiness.json`. The final maximum-node performance
recheck completed in **0.084 seconds**, with 48,790 serialized witness arcs
under the explicit 50,000-arc limit. The earlier adversarial long-chain input
is correctly refused instead of yielding a partial success.

All **27 CLI commands** passed their help checks; Python syntax, JavaScript
syntax, local documentation links and ignored private configuration were also
checked. Source/dependency hashes are retained in `data/source-manifest.json`.
No remote, commit or push was created.

Final live-service Chrome checks also passed against the actual working app,
with the GPU loaded and no test topology imported. They verified the empty
first-run state, real completed GPU jobs, full integrity verification, local-only
resource URLs and desktop/mobile layout. Actual screenshots and observations
are retained under `data/live-browser-proof`.

A separate final CLI check completed **16 actual operations** against an isolated
copy of explicit security-test inputs. It exercised operator policy activation,
source checking, revision planning/publication, regression gating, cut planning,
pruned publication, route verification, lossless GraphML round-trip and JSONL
trace denial, then verified **13 stored records**. This needed no AI inference;
its deterministic results are not model-answer substitutes. Evidence remains
in `data/final-cli-proof/validation.json`, outside the working database.

## Core workflow expansion — 2026-12-26

This iteration adds 25 CLI commands and 23 durable task types. The CLI now
contains 52 commands, and actual backend discovery exposes 34 worker operations.
The engine additions and their exact input contracts are documented in
[core workflows](core-workflows.md). Dashboard source files are byte-for-byte
unchanged from the beginning of this iteration.

The initial expanded full run passed **143 tests in 234.24 seconds**, with all
actual CUDA and Chrome integrations enabled and no skips. After an exact
scope-projection lower bound was added to containment, the next full run passed
**145 tests in 244.26 seconds**, again with the real integrations enabled. That
second run precedes the final usage-outcome reconciliation addition; its count
is not claimed to cover later source changes. The final same-source result is
recorded below after completion.

The new GPU checks create actual graph contracts and source reports, obtain
generated interpretation from the pinned local Qwen2.5-7B-Instruct-Q4_K_M,
verify **29/29 layers offloaded to GPU**, and stop an active report review without
automatic reload or a partial report. Prompt `trust-graph-v3` bounds generated
answers and actual citations. An earlier real inference reached its token limit
and correctly returned unavailable with its actual incomplete output rejected;
no answer was substituted to make that check pass.

Focused checks exercise actual CLI processes, authenticated loopback requests,
durable task records, operator-plan activation, byte-backed JSONL causal auditing,
source-bound publication and offline bundle verification. The offline verifier
test supplies a nonexistent state directory and verifies that it remains absent.
Scoped containment is independently compared with exhaustive original-edge
removal across authority, data and delegation projections, including protected
edges. Duplicate event imports are reconciled without multiplying evidence.

A separate actual capacity run used an explicitly declared **128-node,
512-edge** input in isolated test state. It evaluated 16 resilience routes in
**0.608 seconds**, each with 16 original-edge-disjoint paths; all 512 individual
edge failures in **0.732 seconds**; 64 exact temporal intervals in **0.613
seconds**; and 32 actual context/time scenarios in **0.330 seconds**. Unscoped
and scoped 16-edge containment completed in **0.136** and **0.145 seconds**,
respectively, both with a proven lower bound of 16 and 17 search states. These
are measured test-input executions on this host, not production observations,
runtime availability estimates or general performance guarantees. Evidence is
in `data/core-expansion-capacity-final/measurements.json`. The capacity run
instantiated no model. Larger constrained searches still expose their bounds
and cannot publish an incomplete result.

All 52 CLI help commands, six exported input schemas, Python syntax, local
documentation links, portable documentation paths and patch formatting passed.
Live queries verified the final backend at the documented local port with zero
snapshots, zero analyses, valid full-store integrity and the app's model unloaded.
No test topology or report was imported into that working state. Source hashes
and dashboard baseline comparisons are in `data/core-expansion-quality.json`;
live observations are in `data/core-expansion-live-ready.json`. These ignored
artifacts contain actual local evidence and are not seeded application data.
No commit, push or remote change was performed during this iteration.

The actual PowerShell launcher also passed capability discovery, schema export
and full live integrity checks when invoked from a separate working directory
whose name contains spaces. These responses are preserved under
`data/launcher validation with spaces`. Public operations refuse unrecorded
internal edge-removal filters. Malformed optional preservation/conflict inputs
fail instead of silently becoming empty requirements. Request-policy comparison
reports optional constraint additions and removals without activating either
request policy.

### Final same-source result

**170 tests passed in 244.24 seconds**, with all actual CUDA and Chrome checks
enabled and **no skips**. This run covers the final functional source, including
scope-aware containment lower bounds, outcome reconciliation, optional policy
comparison and malformed preservation/conflict-input refusal. It follows the
earlier 152-test integration run; no source change after this final run is
claimed as tested by it. The retained output is
`data/core-expansion-suite-final.log`, and the tested state is isolated under
`data/test-final-core-complete`.

The final handoff captures source hashes, actual GPU provenance, measured
capacity evidence, command/schema checks and the unchanged working audit head
in `data/core-expansion-handoff.json`. The working service remains available
at the documented local port, with its GPU model stopped and no imported test
topology. No changes were committed or pushed.

## Advanced core expansion — 2026-12-27

This iteration adds **22 CLI commands and 21 durable computational operations**,
including a read-only record catalog. The resulting interface has **74 commands,
55 task operations and 14 exported input schemas**. The complete behavior and
input limits are in [advanced workflows](advanced-workflows.md). Dashboard source
files retain their exact starting hashes; no interface widgets or sample working
data were added.

The starting non-model suite passed **165 tests in 24.65 seconds**. After wiring
the new actions, the same legacy suite passed **165 tests in 25.48 seconds**.
The first new focused workflows passed 48 actual-file/database tests, and every
added command was exercised through real CLI processes and authenticated local
HTTP. Native PowerShell was also exercised from a working directory containing
spaces, using an actual request filename containing spaces.

The first new actual CUDA check passed **one integration test in 76.92 seconds**:
real contract-suite and access-regression reviews, followed by immediate
running/queued composite cancellation and no automatic reload. Later checks add
actual GPU-backed full-policy recorded-event gating. Generated text is never
substituted with a narrative template, provider double or stored answer. All
available reviews require the pinned Qwen2.5-7B-Instruct-Q4_K_M and actual runtime
evidence of **29/29 layers offloaded to GPU**, under `trust-graph-v3`.

Earlier complete runs passed **237 tests in 339.94 seconds**, **254 tests in
350.36 seconds**, and **260 tests in 391.08 seconds**, all with actual CUDA and
Chrome integrations enabled and no skips. These are revision-specific milestones;
the last two identical-rule audit regression tests and their correction are
covered by the final same-source result below. No earlier count is claimed to
cover source changes made afterward.

New boundary checks exercise actual enforced capability escapes, scope narrowing
that removes a violation, immutable rule IDs, retained request constraints,
unknown topology references, real missing-model failures, cyclic/session evidence,
causal full-policy parent denial across different contexts, exact cursor pages,
and rejection of internal edge-removal filters. Historical analysis verification
checks snapshot/policy bindings and re-executes deterministic fields without
recreating AI text. Transitive lineage rejects blocked plans, inconsistent bound
digests and inconsistent proposed topologies even when a test record has a valid
creation receipt. Intentionally inconsistent records remain isolated test inputs.

A measured capacity run used an explicitly declared **128-node, 512-edge**
configuration in isolated state. Actual measurements included:

| Operation | Measured work | Elapsed seconds |
| --- | --- | --- |
| Component audit | 128 exact components | 0.031 |
| Zone audit | 8 zones / 56 reachable zone pairs | 0.031 |
| Coalition audit | 16 selected actors / two concrete capabilities | 0.024 |
| Boundary audit | Seven actual scoped escapes | 0.031 |
| Correlated failure sweep | 696 cases across 16 requested routes | 1.096 |
| Access windows | 64 exact intervals / two actual requests | 0.737 |
| Contract suite | 16 actual context runs | 1.345 |
| Analysis verification | Actual source-bound deterministic re-execution | 0.052 |

These are actual test-input executions on this host, not production telemetry,
runtime uptime predictions or general latency guarantees. The capacity run
instantiated no model. Evidence is in `data/round3/capacity/measurements.json`.
Separate bounded-cover checks reach the 50,000-combination/128-result limits and
verify that incomplete searches do not claim impossibility or a passing review.

An actual **3,695,404-byte** evidence bundle from capacity-run boundary,
correlated-failure, contract-suite and verification reports passed a separate
offline CLI process. It verified **39 records, one original topology source and
43 audit events**. The source-store prefix supplied the expected head; this is
not an external publisher identity claim. The supplied nonexistent state path
remained absent. Evidence is under `data/round3/portable-proof`.

The real working service was started/reloaded on the final backend at the
documented local port. Actual queries confirm **55 registered tasks**, the new
read-only catalog, **zero snapshots, zero analyses, two preserved jobs**, valid
SQLite/full-store integrity and the unchanged original audit head. The app's
model remains unloaded. Test graphs and reports were not imported into that
working database. Actual observations are in `data/round3/live-ready.json`.

### Final integration and export compatibility

The complete final integration revision passed **262 tests in 354.57 seconds**,
with actual CUDA, Chrome and native PowerShell checks enabled and **no skips**.
It includes identical active-boundary coalescing, override refusal, retained
request constraints, actual GPU full-trace gating and all new workflow interfaces.
The output is `data/round3/final-release.log`; the integration source hashes are
preserved in `data/round3/integration-source.json`.

A subsequent export-only compatibility correction handles finding-history
metadata that has no witness path. CSV now preserves its actual key/kind/severity
and leaves path columns empty instead of failing or fabricating a route. After
that correction the **entire 257-test non-model suite passed in 48.83 seconds**;
six GPU/browser tests were deselected in that invocation and were exercised in
the complete run above. AST comparison verifies that `App.export` is the only
changed App method; all model/authorization methods and other functional modules
remain identical. Final-source hashes and the CSV regression test are preserved
separately. This distinction is retained rather than claiming the earlier full
run covered the later CSV correction.

All 74 CLI help paths, 14 actual schema exports, portable documentation links,
Python syntax, dashboard hashes and patch formatting passed. The final handoff
combines these checks, actual CUDA provenance, runtime process cleanup, capacity
measurements, offline verification and live-store preservation in
`data/round3/handoff.json`. No changes were committed, pushed or made to remotes.

## Operational core expansion — 2026-12-28

Twenty additional engine/CLI/API/SDK operations add current-clock one-use
authorization permits, explicit resumable check sequences, foreign evidence
intake and adoption, typed topology tables, enforceable grant-control and
target-specific capability policies, context comparison, finding impact,
induced subgraph plans and monotone hardening-plan composition. Full contracts
and limitations are in [operational workflows](operational-workflows.md).
The verified interface now contains **94 commands, 75 durable task operations
and 21 input schemas**. All command help paths and actual schema exports passed;
portable documentation links, static dashboard hashes and patch formatting also
passed. The working audit head remained unchanged with zero working snapshots
or analyses. No test declaration or model answer was seeded into working state.

New stateful tests exercise concurrent one-use consumption, exact request/digest
bindings, current-clock TTL expiry, live relationship expiry, terminal ledger
corruption, reopen behavior, explicit revocation, stale policy, unavailable
requested review, real checkpoint reuse and actual manifest mutation. Explicit
unsafe stage operations and internal filters are refused. Actual CLI processes,
HTTP requests and durable jobs exercise every one of the 20 new commands.

An initial actual CUDA integration passed in **77.15 seconds**. It generated
three AVAILABLE reviews using the pinned Qwen2.5-7B-Instruct-Q4_K_M model, each
with `offloaded 29/29 layers to GPU` in its actual runtime provenance. It checked
reviewed sequences, permit issuance, fresh consumption and immediate cancellation
of mandatory-review work. That preliminary run preceded the final inherited-review
cancellation refinement; the final integration evidence is reported separately.
No provider, model response or clock was mocked.

A real **3,695,404-byte** retained evidence export passed through the dedicated
upload route, inventory and explicit adoption. The adopted normalized topology
matched its actual foreign snapshot and retained original source bytes. The
ordinary 2 MiB route refused the same oversized input; on this Windows run the
connection was aborted before its response body could be read. The check used
separate state and passed integrity verification. Evidence is retained in
`data/round4/large-evidence.json`.

Capacity checks reused the existing explicitly labeled test declaration with
**128 nodes, 512 edges and eight zones**, not operational telemetry. Actual typed
export/import preserved all normalized fields. Context comparison, four
independent finding-impact cases, an induced subset plan and a three-stage
check sequence completed. The grant-control audit correctly returned BLOCK
for missing expirations. These measured calls took approximately **0.04–0.16
seconds each** on this machine and state size; they are not general performance
guarantees. They use deterministic host graph calculations and no AI inference.
Detailed timings, actual record IDs and outcomes are in `data/round4/capacity.json`.
An initial measurement input used an unsupported edge-kind name and was refused;
the corrected measurement selects the actual kinds from the imported declaration.
The initial outcome remains separately preserved rather than hidden.

A combined sequence exercised **all 12 allowlisted stage types** and completed
successfully. It included actual checks of the isolated declared test graph,
explicit route requirements and a labeled supplied test handoff; none were
presented as observed production activity. An independent offline CLI process
verified the resulting **38-record** evidence closure, its one original topology
source and 38-event audit prefix, without opening or creating application state.
That verification was unanchored content/chain consistency, not publisher
authentication. Results are in `data/round4/all-stages.json` and
`data/round4/offline-stages.json`.

An isolated copy of the actual application also verified source pinning. After
an on-disk source-file change, both a fresh sequence run and continuation of a
previous blocked checkpoint refused with `STALE_ENGINE`. Production files were
unchanged. This exercised real filesystem bytes rather than replacing the
fingerprint function; see `data/round4/engine-pinning.json`.

### Final frozen-source integration

The final **292-test** suite passed in **445.76 seconds**, with **zero failures,
errors or skips**. Actual CUDA, installed Chrome and native PowerShell checks
were enabled. All 92 production/test Python files were fingerprinted before the
run and matched afterward. The retained outputs are `data/round4/final-suite.log`,
`data/round4/final-tests.xml` and `data/round4/release-run.json`. The earlier
289-test run also passed; the final run includes the three additional boundary
tests and the final inherited-review cancellation code.

The final new GPU test generated three AVAILABLE reviews, completed its selected
sequence and produced actual permit issuance and consumption receipts. Every
review retained full **29/29 CUDA layer offload** provenance. Immediate stop
cancelled all three selected active/queued jobs, including a consumption whose
review requirement was inherited from its stored permit even though its call
omitted `review`. The actual response text was generated by the pinned model;
tests did not force its recommendation or inject an expected answer.

The actual reviewed sequence, issued permit and consumption were then exported
as a **15-record** portable bundle. A separate offline process verified its
original source and captured audit-prefix head. Foreign intake retained those
reports separately, explicit adoption created a new native root, and a fresh
native deterministic analysis did not relabel or invent a new GPU review.
That captured head came from the verified local test source, not a publisher
signature. The result is `data/round4/gpu-portability.json`.

Read-only process inspection after the suite found **zero processes using the
pinned model runtime**. The updated loopback service remains available with its
model unloaded, 75 registered operations, no imported working topology and the
original ten-event working audit chain. Static dashboard files are byte-for-byte
unchanged. No changes were committed or pushed. Final file hashes, command/schema
checks, process cleanup and live-state preservation are bound together in
`data/round4/handoff.json`.

## Snapshot lifecycle expansion — 2026-12-29

This expansion adds **25 core CLI/API/SDK operations**, bringing the verified
interface to **119 commands, 100 durable tasks and 27 input schemas**. They cover
audited snapshot names and compare-and-swap revisions, reviewed promotions,
captured reference inventories and drift, exact source-file refreshes, reusable
event requirements, evidence windows/conflicts/timelines, weighted node
containment, scoped target-reachability budgets, independent plan re-execution,
and concrete access/contracts/contexts/comparisons on unpublished plans. The
[lifecycle guide](lifecycle-workflows.md) records the exact contracts and limits.
No dashboard assets or seeded working data were introduced.

The original **285-test non-model suite passed in 70.38 seconds** before the new
implementation. The first complete expanded integration passed **319 tests in
522.49 seconds**, including actual CUDA, installed Chrome and native PowerShell.
Its source fingerprints, output and XML are preserved in
`data/round5/first-source.json`, `data/round5/first-suite.log` and
`data/round5/first-tests.xml`. A final refinement aligned the exported containment
schema with all 16 supported threat routes and removed duplicate recording of
policy-required routes. Its added end-to-end case passes and verifies actual
separation of all 16 routes while retaining a separately required route.

New stateful checks use actual files, SQLite, HTTP requests, CLI processes,
threads and the installed model. They exercise same-revision contention,
retirement/reactivation, restart persistence, stale reference/policy promotion
refusal, missing reference inventory, real unavailable-model behavior, original
BOM/CRLF replacement-byte retention, distinct-target budget enforcement,
counterfactual policy ablation and exact weighted node choices. Event checks
cover actual supplied test claims, contradictory same-ID evidence, strict time
ties, unknown sessions, explicit zero counts and 514-session volume refusals.
Those test declarations are not presented as observed production activity.

Prospective checks evaluate actual prepared topologies without creating a
snapshot. The tests verify removed-endpoint denial, reusable graph requirements,
stale baseline/model requirements, exact same-context plan comparison and a real
declared conditional route reopening when an additional approval assertion is
supplied. An intentionally inconsistent stored deterministic calculation is
detected by independent plan re-execution. No provider response, clock or
computed gate is mocked.

### Measured bounds and portable evidence

An isolated reference-capacity check created **100 actual names**, refused a
101st, verified every revision and captured eight selected heads. Creation took
**18.96 seconds** overall; listing took **0.52 seconds** and the eight-head capture
**0.54 seconds** on this machine and state. A real earlier capture subsequently
detected actual code-version drift while its names remained unchanged. A separate
actual baseline revision triggered policy drift with an unchanged loaded engine.
These are retained in `data/round5/reference-capacity.json` and
`data/round5/actual-drift.json`; no replacement fingerprint function was used.

The final implementation was also measured against the retained explicitly
labeled capacity-test topology with **128 nodes, 512 edges and eight zones**.
It checked all **794 eligible bounded node subsets** in approximately **0.85
seconds** and correctly reported no solution in the selected candidate space.
Thirty-two explicit prospective time contexts completed in approximately **0.83
seconds**. Source refresh, independent plan verification, scoped access,
contracts, plan comparison and target budgets also completed with actual record
IDs and computed outcomes. The deliberate zero-target budget returned BLOCK.
These are measured host graph calculations, not AI inference, operational
telemetry or general performance guarantees. Results are in
`data/round5/core-capacity.json`.

The resulting **3,181,550-byte** workflow bundle passed standalone offline CLI
verification of **12 actual records**, their original topology source and
12-event audit prefix. The process neither opened nor created application state.
This was unanchored content/chain consistency, not publisher authentication.
Evidence is in `data/round5/core-capacity-evidence.json` and
`data/round5/capacity-offline.json`.

### Final frozen-source integration and actual model evidence

The final **320-test** integration passed in **526.68 seconds**, with **zero
failures, errors or skips**. Actual CUDA, installed Chrome and native PowerShell
checks were enabled. All **107 production/test Python files** matched their
pre-run fingerprints afterward. The final output, XML and exact invocation
timings are in `data/round5/final-suite.log`, `data/round5/final-tests.xml` and
`data/round5/release-run.json`. The separate earlier 319-test evidence remains
preserved rather than being presented as coverage of the final refinement.

The new GPU integration generated **three AVAILABLE reviews** for actual named
snapshot comparison/promotion and batch assessment. Every review retained
`offloaded 29/29 layers to GPU` from the pinned runtime. The test did not force
the model's recommendation: promotion occurs only when its actual computed
proposal passes. Immediate stop cancelled both selected active/queued composite
review jobs, including a batch whose supplied policy required GPU without a
review flag. No provider, answer or clock was substituted.

The actual reviewed proposal and assessment were exported as an **11-record**,
**29,949-byte** bundle with two original topology sources. A separate offline
process verified the content and the audit-prefix head captured from the verified
local source store. That local head is not a publisher signature. Foreign intake
retained the original reports separately and activated no native names. An
attempt to apply the foreign promotion ID as a native gate returned NOT_FOUND.
Explicit snapshot adoption and fresh native deterministic analysis then worked
without relabeling the foreign GPU review or inventing a new model answer.
Results are in `data/round5/gpu-portability.json`.

Read-only inspection after the suite found **zero processes using the pinned
model runtime**. The updated loopback app remains available with its model
unloaded and its original working audit/record/job state preserved. Dashboard
file hashes are unchanged. No source was staged, committed or pushed. The final
handoff binds the source hashes, command/schema checks, actual integration
artifacts, capacity/drift evidence, model cleanup and live-state checks in
`data/round5/handoff.json`.
