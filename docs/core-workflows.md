# Core workflows: temporal risk, containment, contracts and evidence

These additions are engine, CLI, SDK and authenticated local-API capabilities.
Dashboard assets are unchanged. They operate on actual imported snapshots,
explicit operator requirements and supplied event records. No topology, event,
AI answer, activity count or finding is seeded into working state.

## Common execution contract

Append `--port 8791` to use the running app. Direct mode uses the default closed
state or a separate global `--data` directory. Stateful assessments and planning
use named durable tasks with cancellation and restart interruption. Inspection uses
`show <record-id>`; JSON export uses `export <record-id> --output <new-file>`.

Use `capabilities --port 8791`, the SDK's `Client.capabilities()`, or authenticated
`GET /api/capabilities` to discover the actual registered task operations and
accepted inputs. Discovery reads the running backend's registrations and public
method signatures; it does not depend on a manually maintained feature list.
The CLI has 119 commands and the worker accepts 100 durable operation types.
The [snapshot lifecycle workflows](lifecycle-workflows.md) add versioned names,
reviewed promotions, source refreshes, event contracts and unpublished-plan checks.
The [operational workflows](operational-workflows.md) document one-use permits,
resumable checks, evidence intake, typed tables and additional enforced policies.
The later [advanced workflows](advanced-workflows.md) add 22 commands and 21
operations for merging, hardening, policy diagnostics, deeper evidence and report
discovery.

Plans bind the actual snapshot, its digest, complete effective policy, operator
baseline hash, evaluation context and exact result topology. Publication requires
the plan digest and rechecks every source, including composition dependencies.
An operator policy change invalidates prepared plans. Publication creates a new
local snapshot; it never rewrites an original file or changes a remote system.

Public evaluation inputs are limited to timestamp, approval IDs and context.
Internal edge-removal filters cannot be supplied to analysis, access checks or
workflow binding. What-if changes must use explicit plans with recorded inputs.
Scoped path enumeration and mandatory-node checks use the same scope projection
as the requested shortest route. Malformed boolean/time/approval inputs fail
instead of being silently converted into defaults.
Malformed preservation-route and composition-resolution inputs are also refused;
only an omitted/null value selects an empty optional list.

Control files are bounded UTF-8 JSON/YAML, generally 32 KiB. Actual JSONL uploads
are bounded at 1 MiB. Persisted workflow payloads are capped at 16 MiB. Oversized
or incomplete work fails explicitly rather than producing a truncated success.

Informational deterministic assessments record `review_status: NOT_PERFORMED`.
If the effective policy requires GPU review, their gate cannot pass without it.
They never invent an AI explanation. `contract-run --review`, `access-batch
--review`, and `review-report` use the actual pinned CUDA model. A separate review
cannot rewrite an earlier immutable result or override a deterministic failure.

## Choosing the right result

| Need | Operation | What its result establishes |
| --- | --- | --- |
| Gate a concrete requested scope | `authorize` or `access-batch` | Full effective graph/required-model gate plus actual scoped-route checks at the recorded context |
| Require an architectural invariant | `contract-run` | Actual assertions and the separate full graph/model gate; assertion success alone does not grant access |
| Investigate supplied handoff records | `trace`, `causal-trace`, `usage-inventory` | Local checks of recorded claims and observed coverage; no authenticated execution or full-graph authorization |
| Prepare a graph change | `containment-plan`, `attenuation-plan`, `quarantine-plan`, `composition-plan` | Bound proposed topology and preservation checks; publication creates a separate local snapshot |
| Compare potential capability exposure | `scope-diff` | Added/removed target-declared scope routes under one context; inspect full authorization separately |
| Replace the enforced operator baseline | `operator-plan`, then `operator-apply` | Preview followed by explicit digest/revision-bound activation; the model cannot activate policy |
| Share auditable local records | `evidence-bundle`, then `verify-bundle` | Dependency/content/chain consistency, optionally anchored by an independently supplied head |

An integrating broker must call the concrete authorization gate before each
actual action and obey its result. Historical checks, diagnostic reachability,
passing assertions and plan publication do not issue reusable execution grants.

## Exact time windows and context scenarios

```powershell
.\run.ps1 temporal-sweep <snapshot> <start-ISO8601> <end-ISO8601> --port 8791
.\run.ps1 scenario-matrix <snapshot> "<actual-scenarios.json>" --port 8791
.\run.ps1 schema scenarios
```

A temporal sweep evaluates every half-open interval induced by actual edge
activation/expiration boundaries. Approvals and context remain fixed. A start
boundary is included; an expiration/end boundary is excluded. It records exact
integer microsecond durations, active edge IDs, metrics, finding keys, transitions
and contiguous risk windows. The first transition describes the initial window
state, not a claim about a change before the selected start. Risk windows stop
at the requested end even if a risk continues afterward.

Up to 64 exact intervals are supported; a larger window is refused without
truncation. Temporal slicing does not predict runtime activity or future approvals.

A scenario file is an array of 1–32 objects with unique `id` and optional `at`,
`approvals`, `context`. Omitted fields inherit one captured base evaluation.
Every case runs the real graph algorithms; reports separate common findings
from context-dependent findings. Missing cases are not inferred or simulated.

## Reusable graph contracts

```powershell
.\run.ps1 schema graph-contract
.\run.ps1 contract-create <snapshot> "<actual-requirements.json>" --title "<operator-title>" --port 8791
.\run.ps1 contract-run <snapshot> <contract-id> --review --port 8791
```

A contract contains version 1 and 1–32 assertions. Each has `id`, `source`,
`target`, and boolean `reachable`. Optional fields are `mode` (authority/data/
delegation), `scope`, `max_hops`, and `via` (up to 16 distinct interior node IDs).

These are operator requirements, not predefined AI answers. The engine computes
actual reachability and witnesses. Unknown endpoints fail even when absence was
expected. `max_hops` bounds the actual shortest route, not every possible walk.
Every requested `via` node must dominate the route: removing it must destroy
reachability in the chosen projection/scope. This proves mandatory mediation,
not simply appearance in one convenient shortest path. Via nodes are conjunctive;
no ordering beyond the actual graph is invented.

Definitions are immutable and can be evaluated against explicitly selected
snapshots, including separately imported revisions using the same node IDs.
`passed` describes the assertions. `decision` also includes the full effective
graph/required-AI gate; passing assertions cannot turn a blocked topology into
an allowed one. Actual contract runs retain definition and analysis receipts.

## Shared-edge multi-route containment

```powershell
.\run.ps1 containment-plan <snapshot> "<actual-containment-request.json>" --port 8791
.\run.ps1 workflow-apply <plan-id> --expected-sha256 <actual-plan-digest> --port 8791
```

The request contains `routes` (1–16 distinct threat routes), optional `protected`
edge IDs and optional `required` routes. A threat has `source`, `target`, optional
`mode` and concrete `scope`. A required route has source/target and optional
concrete scope; policy-required authority routes are also preserved.

The solver separates **all** selected threats with one shared cost per original
edge, even across mixed authority, data and delegation projections. Reverse
data arcs share the original edge's revocation cost. Protected or irrevocable
relationships are excluded. Every candidate must preserve required connectivity.

Branch-and-bound is exact when complete and uses a valid per-pair lower bound.
Concrete-scope threats compute that bound in their exact scope projection,
including protected and irrevocable original edges. An out-of-scope protected
edge neither blocks a valid separation nor contributes a spurious bound.
Limits are 30,000 search states and five seconds. Infeasible or incomplete plans
cannot publish. A returned cut is independently checked against all actual
threat and preservation routes. Local graph publication is not execution approval.

## Scope narrowing and quarantine

```powershell
.\run.ps1 attenuation-plan <snapshot> "<actual-scope-restrictions.json>" --port 8791
.\run.ps1 quarantine-plan <snapshot> --node <actual-node-id> --port 8791
.\run.ps1 failure-impact <snapshot> --node <actual-node-id> --port 8791
```

An attenuation request has `changes`: 1–32 `{edge,scopes}` entries, plus optional
`required` concrete-scope routes. A wildcard grant may be narrowed; a concrete
grant cannot be expanded. Irrevocable relationships cannot be altered. Structural
paths may remain after scope narrowing, so reports distinguish graph topology
from scope-carrying authority. Required route checks are not a claim about live
tokens or global authorization.

Quarantine selects 1–16 actual nodes and removes every declared incident
revocable edge, including inactive/future relationships. An irrevocable incident
edge makes full isolation inapplicable. Required paths are checked before
publication. Node metadata remains inspectable; no OS process is stopped.

Failure impact computes actual authority reachability lost when all incident
edges disappear, regardless of permission revocability. It reports affected
actors, exact lost routes and broken policy-required connectivity. It is not a
claim that a runtime outage occurred or an estimate of compromise probability.

## Composition without guessed identities

```powershell
.\run.ps1 composition-plan <snapshot-1> <snapshot-2> --name "<actual-topology-name>" --resolutions-file "<actual-conflicts.json>" --port 8791
```

Composition joins 2–8 actual snapshots by exact zone/node/edge IDs. Identical
objects coalesce. Conflicting definitions must be resolved explicitly with
`{kind,id,snapshot}`, where kind is `zones`, `nodes` or `edges`. There is no
automatic winner, fabricated relationship, identity guessing or hidden renaming.
Unused conflict choices are refused. The complete result is schema-validated,
including endpoint types, reference integrity and total topology bounds.

The plan reports actual before/after risks and binds all input receipts. Apply
uses `workflow-apply`, and the first source is recorded as its parent. All other
source dependencies remain independently verified and exportable as evidence.

## Denial diagnostics, edge influence and resilience

```powershell
.\run.ps1 route-diagnose <snapshot> <source> <target> --scope <concrete-scope> --port 8791
.\run.ps1 edge-impact <snapshot> "<actual-route-list.json>" --port 8791
.\run.ps1 resilience-audit <snapshot> "<actual-route-list.json>" --minimum-paths 2 --port 8791
```

Route diagnosis separates active reachability, structural absence, scope
attenuation and activation conditions. It shows the exact reachable set and
blocking edge frontier with actual scopes, approval IDs, contexts and windows.
Declared-only paths ignore activation solely to explain structure; their
conditions may conflict. They are **not** a proposed approval grant, proof of
feasibility under another context, or authorization. Use `authorize` for the
full actual policy gate.

Edge influence independently removes each active relationship and measures loss
of supplied routes. It reports route indexes, actual revocability/cost and a
weight based on declared target sensitivity/impact, never a modeled probability.

Resilience computes exact original-edge-disjoint directed connectivity through
unit-cost min-cut. Reverse data arcs share their original edge gate. Even an
irrevocable permission can fail physically, so this projection deliberately
treats every edge as removable. It reports actual minimum failure-cut edges,
mandatory interior nodes and threshold checks. It is not a weighted permission
revocation plan, global security authorization or runtime availability metric.

## Scope-level regression

```powershell
.\run.ps1 scope-diff <baseline> <candidate> --scope <concrete-scope> --port 8791
```

This detects added/removed actor→target→scope routes, including target-scope
growth with no added edges. It captures exact witnesses, whether the source
declares the scope, denied-scope status and deterministic severity. These are
potential downstream capabilities, not global action authorization.

By default the vocabulary includes actual graph and policy scope names plus a
symbolic wildcard row where applicable. It does not enumerate an infinite scope
space. Select concrete scopes to focus large graphs. Bounds are 100,000 checks,
20,000 potential routes per side and 50,000 new witness arcs; excess work is
refused explicitly. Both snapshots use identical evaluation conditions.

## Enforced route and capability policies

Policies now accept optional `route_rules` and `scope_combinations` arrays,
up to 32 entries each. Existing policies without those fields keep their former
normalized shape and digest. Generate the current contract with `schema policy`.

A route rule has `id`, `source`, `target`, `mode`, `effect`, optional concrete
`scope`, and optional severity (default HIGH). `effect: deny` forbids an active
route. `effect: require_via` requires 1–16 distinct `via` interior nodes on
**every** active route. Unreachable routes do not violate mediation by themselves;
use required paths/contracts to require connectivity. Unknown IDs are errors.

A capability-combination rule has ID, 2–8 concrete scopes, optional severity and
optional `actors` (1–32 explicit actor IDs). Without a selector it applies to
all agents/identities/roles. Each match retains actual scope-carrying witnesses
for every capability. This is potential reachable authority, not a runtime token
claim. Names introduced by policy rules participate in wildcard-capability
analysis and scope regression.

Per-request rules cannot alter an enforced baseline rule ID. They may add
constraints, not remove or replace existing ones. Baseline replacement remains
an explicit trusted-operator operation with revision checking.

## Prospective operator policy replacement

```powershell
.\run.ps1 policy-compare <snapshot> "<request-policy-a.json>" "<request-policy-b.json>" --port 8791
.\run.ps1 operator-plan <snapshot> "<prospective-operator-policy.json>" --port 8791
.\run.ps1 operator-apply <plan-id> --expected-sha256 <actual-plan-digest> --port 8791
```

`policy-compare` evaluates two request policies after restrictive baseline merging.
It cannot preview removal of enforced constraints. `operator-plan` explicitly
previews a prospective baseline replacement, including actual findings, changed
rules and weakening indicators. Indicators are not a complete semantic ordering
proof. Planning activates nothing and performs no AI review.

Only `operator-apply` activates that exact policy, after checking the plan digest,
current operator-control hash, source snapshot and expected revision. This is the
same trusted authority as `policy-set`; neither is available to the model. A
separate topology publication command cannot accidentally activate a policy plan.

## Batched access and actual event evidence

```powershell
.\run.ps1 access-batch <snapshot> "<actual-access-requests.json>" --review --port 8791
.\run.ps1 schema causal-event
.\run.ps1 causal-trace <snapshot> "<actual-session-events.jsonl>" --port 8791
.\run.ps1 usage-inventory <snapshot> <trace-report-id> <causal-report-id> --port 8791
```

An access batch contains 1–64 unique `{id,source,target,scope}` requests. One
actual graph/optional GPU gate is shared across exact scope checks at one time
and context. Source/target scopes, every route edge and denied-scope policy still
apply. No action is executed or reusable permission token issued.

Causal JSONL adds required `session` and optional `caused_by` to ordinary trace
events. It independently checks actual local edge activation/scopes, parent
existence, session identity, endpoint continuity, chronological order, concrete
scope continuity, denied parents, cyclic causal references and policy hop depth.
Forward references and out-of-order log delivery are supported; timestamps and
causal claims, not line order alone, determine validity. Scope names are opaque:
a new scope is not silently treated as implied by a differently named parent
scope. The report supports 500 events in at most 1000 input lines. Each event
records zero-based parent depth and one-based `handoff_hops`; the policy hop
limit counts the root handoff as the first edge, not zero. Each event
preserves its own actual evaluation context; the base context describes report
collection, not a replacement timestamp for supplied evidence.

Usage inventory accepts 1–16 trace reports for the exact snapshot. It deduplicates
identical event IDs and rejects conflicting evidence, including conflicting
computed decisions. It reports actual observed/allowed scopes, counts, time
coverage and unobserved configured relationships. An absence of observations is
**not proof** that authority is unused or safe to revoke. No recommendation or
revocation is fabricated from missing logs. Logs themselves remain supplied
evidence, not independently authenticated execution.

Each edge also separates computed `allowed`/`denied` counts from the log's
`reported_outcomes` (`attempted`, `allowed`, `denied`). `observed_allowed_scopes`
means scopes accepted by the local recorded-event checks, not authenticated
successful execution. The inventory lists exact event IDs where a reported
allow/deny disagrees with that computed decision, and separately lists events
whose edge is absent from the topology. Duplicate imports do not multiply any
counts. A disagreement is investigation evidence; it does not by itself prove
a runtime enforcement bypass or an incorrect external denial.

## Portable evidence and real GPU interpretation

```powershell
.\run.ps1 evidence-bundle <actual-report-id> --port 8791
.\run.ps1 bundle-check <bundle-id> --expected-head <independently-trusted-source-head> --port 8791
.\run.ps1 export <bundle-id> --output "<new-bundle.json>" --port 8791
.\run.ps1 verify-bundle "<actual-bundle.json>" --expected-head <independently-trusted-source-head>
.\run.ps1 review-report <actual-report-id> --question "<your-question-about-this-evidence>" --port 8791
```

Evidence bundles collect up to 128 actual dependency records from 1–16 roots,
original topology source bytes, creation receipts and the audit prefix through the newest
selected creation event. That prefix head may precede the live store's current
head. Export uses compact JSON to preserve the bounded offline round-trip.
Trace reports retain their parsed event observations and input digests. Original
JSONL log bytes are not archived in bundles; preserve those files separately if
an investigation requires a byte-for-byte log archive.

Offline verification opens no app state, imports no topology and executes no
source. It checks hashes, original SHA-256/BLAKE3 bytes, normalized snapshots,
record identities, creation receipts, dependency closure and chain links. An
independently supplied head can anchor that prefix; without one, success means
internal consistency **only**, not authenticated publisher identity or resistance
to a complete coherent rewrite. No external signature or remote provenance is
claimed. Nested bundles and oversized bundles are refused.

`review-report` supplies the actual verified report and graph evidence to the
pinned CUDA model. It records source-report digest, operator question, generated
answer and actual model provenance. Input/output limits and explicit unavailable
results remain enforced. The model cannot relax a failed source report or graph
block. There are no narrative templates, prerecorded answers, provider doubles
or CPU inference fallback.
