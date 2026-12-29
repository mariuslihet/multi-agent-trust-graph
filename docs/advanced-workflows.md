# Advanced core workflows

These are engine, CLI, SDK and authenticated local-API capabilities. They use
actual imported snapshots, explicit operator inputs and stored event evidence.
They add no dashboard widgets, sample working data, prerecorded explanations or
model substitutes. Including the [operational workflows](operational-workflows.md),
the CLI has **119 commands**, the worker registers **100 task
operations**, and `schema` exposes **27 input contracts**. The
[lifecycle workflows](lifecycle-workflows.md) describe the newest core actions. Use `capabilities
--port 8791` for the running backend's actual names and accepted inputs.

All commands below use the running service. A separate closed state can instead
be selected with global `--data <directory>` before the command. Do not open the
running service's directory directly. Inspect records with `show <id>` and export
them with `export <id> --output <new-file>`. Inputs are bounded UTF-8 JSON/YAML;
advanced control files are limited to 32 KiB and result payloads to 16 MiB.

## Recover and inspect actual reports

```powershell
.\run.ps1 records --kind contract_run --snapshot <actual-snapshot> --limit 50 --port 8791
.\run.ps1 records --after <actual-cursor> --watermark <captured-watermark> --limit 50 --port 8791
```

The read-only catalog exposes verified stored record headers, including completed
subreports from interrupted or failed composite work. It returns actual IDs,
record types, creation receipts, digests and stored decisions/titles, without
generating summaries or implying that an incomplete parent job succeeded.
`show <id>` retrieves the full verified record.

Pagination uses increasing local creation cursors. Keep the returned `watermark`
when following `next_after` to scan a stable captured range while new records
are appended. Stop when `has_more` is false. Pages contain 1–100 requested
headers; an empty result page is valid. `--snapshot` matches the direct
`payload.snapshot` binding, not transitive ancestry. Empty, duplicate or unknown
HTTP filters are refused. The authenticated API is `GET /api/records`, and the
SDK call is `Client.records(...)`. Catalog reads create no durable job or report.

## Merge and harden actual configurations

```powershell
.\run.ps1 merge-plan <base-snapshot> <left-snapshot> <right-snapshot> --name "<operator-title>" --resolutions-file "<actual-conflicts.json>" --port 8791
.\run.ps1 lifetime-plan <snapshot> "<actual-lifetime-request.json>" --port 8791
.\run.ps1 control-plan <snapshot> "<actual-control-request.json>" --port 8791
.\run.ps1 workflow-apply <plan-id> --expected-sha256 <actual-plan-digest> --port 8791
```

`merge-plan` performs a three-way **whole-object** comparison of zones, nodes
and edges by exact ID. Identical branch results coalesce. A change made on only
one branch is retained. Divergent edits, differing concurrent additions and
delete/edit conflicts require explicit `{kind,id,take}` choices, with kind
`zones`, `nodes` or `edges` and take `base`, `left`, `right` or `delete`.
Unused choices are refused. No field-level merge or identity match is guessed.
The operator selects the base; common historical ancestry is not inferred.

The complete merged result is schema-validated, including reference integrity
and topology size limits. Deleting a node does not silently delete a conflicting
surviving edge. The first/base snapshot is the published parent, and every
base/left/right source receipt is bound and rechecked at publication.

A lifetime request contains `changes`: 1–32 objects with `edge` and at least one
of `not_before`/`expires_at`. Bounds must be timezone-bearing timestamps. A start
may only move later; an expiration may only move earlier. An unbounded interval
can acquire a bound, but a bound cannot be removed or widened. The resulting
interval must remain nonempty. Duplicate/unknown edges and changes to irrevocable
relationships are refused.

A control request contains `changes`: 1–32 `{edge,approval?,context?}` objects.
It can add an approval requirement, retain an identical existing requirement,
and add context conditions. It cannot remove/replace an existing approval or
change the value of an existing context condition. Omitted old conditions remain
enforced. Each result still has at most eight context conditions per edge.

Both request types accept optional `required` authority routes with source,
target and optional concrete scope. All plans also preserve operator-required
routes at the recorded evaluation context. New conditions can make a plan
inapplicable unless the trusted operator supplies matching evaluation assertions.
A plan does not grant those assertions, update runtime credentials or guarantee
future connectivity. Use permission windows/contracts for future checks.

All publication requires the exact plan digest and unchanged source/control
receipts. Publication creates a separate local snapshot. It does not activate
policy, edit original files or execute remote actions.

## Concrete permission regression and configured availability

```powershell
.\run.ps1 schema access-requests
.\run.ps1 access-diff <baseline> <candidate> "<actual-requests.json>" --review --port 8791
.\run.ps1 access-windows <snapshot> "<actual-requests.json>" <start-ISO8601> <end-ISO8601> --port 8791
```

An access file contains 1–64 unique `{id,source,target,scope}` requests with
concrete scopes. `access-diff` evaluates the actual full graph/model gate once
per snapshot under the same captured context and effective policy. It compares
concrete source/target declarations, active scoped routes and denied-scope policy.
Endpoints missing from the candidate deny instead of making a vanished grant
look unchanged. Newly allowed access blocks the regression gate. Newly denied
access is reported separately. Inspect both bound analysis records for graph or
model differences; the model's recommendation is not predefined.

`access-windows` computes every exact half-open interval induced by configured
edge activation/expiration boundaries. Approvals and context remain fixed. It
reports actual per-request decisions, transitions and integer microsecond totals.
Expiration is exclusive. Up to 64 intervals and 50,000 witness arcs are supported;
larger output is refused, not silently shortened. No runtime uptime, future
approval acquisition or action execution is predicted.

Windows never run AI. They record `NOT_PERFORMED`, and an effective policy that
requires model review blocks their gate. `access-diff --review` uses the real
pinned CUDA model; a policy requiring review also triggers it without that flag.
Neither result is a reusable action grant. Use `authorize` before each integrated
actual action and obey the complete gate.

## Contracts across explicit snapshots and contexts

```powershell
.\run.ps1 contract-suite <contract-id> "<actual-scenarios.json>" <snapshot-1> <snapshot-2> --review --port 8791
.\run.ps1 finding-history <snapshot-1> <snapshot-2> <snapshot-3> --port 8791
```

Contract suites accept 1–8 distinct snapshots and explicit scenario objects
`{id,at?,approvals?,context?}`. The product is limited to 16 actual runs. Omitted
scenario fields inherit one captured context; every supplied pair runs the
stored contract and full effective graph/AI gate. `passed` describes assertions;
`decision` also includes the full gate. Assertion success cannot override a
blocked topology or unavailable mandatory review.

The suite references each actual immutable subreport. Cancellation/restart does
not invent completion or roll back already committed subreports. Immediate GPU
stop cancels running/queued suites and access regressions that need AI and
prevents automatic model reload.

Finding history accepts 2–16 explicitly ordered snapshots. It runs the actual
deterministic analyzer at the same captured time/context and policy, reporting
introduced, resolved and recurring finding keys by supplied position. Order is
not inferred chronology. Required unperformed AI review remains blocked. It does
not seed trends, infer missing revisions or replay earlier generated answers.

## Enforced capability destination boundaries

```powershell
.\run.ps1 schema capability-boundaries
.\run.ps1 boundary-audit <snapshot> "<actual-boundaries.json>" --port 8791
.\run.ps1 policy-lint <snapshot> --policy "<actual-request-policy.json>" --port 8791
.\run.ps1 policy-ablation <snapshot> "<actual-constraint-selectors.json>" --port 8791
```

Policy may optionally contain `capability_boundaries`, with up to 32 rules.
Each rule has `id`, `actors` (1–32 actual agents/identities/roles), `targets`
(1–64 allowed tools/resources/sinks), `scopes` (1–8 concrete scopes) and optional
severity, default HIGH. For those actors/scopes, any potential scoped authority
route to a target-declared capability outside the allowed targets creates an
actual `CAPABILITY_BOUNDARY_ESCAPE` finding with its original-edge witness.
Other scopes/actors are unconstrained by that particular rule. Wildcard grants
are checked against the rule's actual named scopes; no infinite vocabulary is
fabricated. More than 4,096 violations fails explicitly.

These rules participate in full analysis/authorization, restrictive request
merging, scope vocabulary, prospective operator plans and evidence. A request
cannot replace an enforced rule ID with a weaker definition. Use the existing
revision/digest-bound operator policy workflow for actual baseline changes.

`boundary-audit` adds the selected constraints for one investigation and leaves
the baseline unchanged. Identical already-effective rule IDs coalesce; altered
definitions are refused, and other effective request constraints remain present.
Its `passed` requires no boundary escape; even a LOW
escape fails this explicit assertion gate. Full analysis still uses the selected
severity threshold for its overall policy gate. Missing mandatory AI review
cannot be converted into a passing boundary assessment.

Policy lint diagnoses actual unknown references, wrong node kinds, missing
required paths, absent capability targets and currently vacuous route rules.
Malformed policy syntax is still refused by strict parsing. A valid reference
set is not proof of complete protection; currently inactive rules can be useful
future constraints, so lint never removes them or authorizes actions.

Ablation selectors have `{collection,id}`, where collection is `route_rules`,
`scope_combinations`, `capability_boundaries` or `denied_scopes`. Up to 32 actual
constraints can be selected. Each calculation removes just that one constraint
from the captured effective policy inside a read-only counterfactual evaluation.
It deliberately does not remerge the operator baseline in that diagnostic
calculation, and exposes no activation/publication path. Fewer findings after
removing a rule do not mean the system became safer.

## Structural and multi-agent capability investigations

```powershell
.\run.ps1 scc-audit <snapshot> --mode delegation --scope <concrete-scope> --port 8791
.\run.ps1 zone-audit <snapshot> --mode data --scope <concrete-scope> --port 8791
.\run.ps1 coalition-audit <snapshot> --actor <actual-actor> --actor <actual-other-actor> --scope <actual-scope> --scope <actual-other-scope> --max-members 4 --port 8791
```

Component auditing computes exact strongly connected components, cyclic
membership, original internal edges, zones, declared entry flags, policy-threshold
sensitive nodes and
the actual condensation DAG in the active authority/data/delegation projection.
Scopes filter the same projection. It does not infer a runtime compromise.

Zone auditing separates actual direct projected boundary arcs from actual
node-to-node reachability grouped by zone. It never concatenates unrelated zone
crossings to invent a transitive path between disconnected nodes. Each reported
reachable zone pair retains a real end-to-end witness and node-pair count.

Coalition auditing selects 1–20 actual actors, 1–8 concrete capabilities and
optional terminal targets (up to 64 explicit targets). It computes each actor's
actual potential scoped capabilities, then searches increasing set cardinality
up to `max_members` (1–8) for unions covering all selected scopes. Actual witnesses
are retained. It does not assert collusion, live credential possession or runtime
sharing between those actors.

Search is bounded at 50,000 combinations and 128 returned coalitions. A found
first cardinality is minimal among selected actors because smaller cardinalities
were exhausted. `search_complete: false` means enumeration is incomplete. A null
minimum then does not prove impossibility. Even a complete negative result is
limited to the chosen actors, targets and maximum cardinality. A later model
review cannot turn an incomplete source investigation into a passing review gate.

## Assertions and correlated failures

```powershell
.\run.ps1 schema assertion-selectors
.\run.ps1 control-impact <snapshot> "<actual-assertion-selectors.json>" --approval <actual-id> --context <actual-key>=<actual-value> --port 8791
.\run.ps1 schema failure-sweep
.\run.ps1 failure-sweep <snapshot> "<actual-failure-request.json>" --max-failures 3 --port 8791
```

Control impact accepts 1–32 `{kind,id}` selectors for a currently asserted
`approval` or `context` key. It withdraws each assertion independently while
holding everything else fixed, then reports deactivated edges and actual policy
finding changes. It never guesses a new condition value or grants an approval.

A failure request contains `routes` (1–16 distinct source/target routes with
optional mode/concrete scope) and `failures` (1–16 unique `{kind,id}` node/edge
candidates). It exhaustively evaluates combinations up to the selected maximum
of one, two or three failures: at most 696 cases. Node failure removes all
incident relationships. Physical failures apply even to irrevocable grants.
The report distinguishes already missing routes from new loss and lists minimal
selected failure sets per route, excluding redundant supersets. This is an exact
declared-graph investigation, not a probability or runtime outage estimate.

## Recorded-event replay, comparison and session reuse

```powershell
.\run.ps1 trace-replay <actual-trace-report> <candidate-snapshot> --port 8791
.\run.ps1 trace-gate <actual-trace-report> --review --port 8791
.\run.ps1 trace-diff <actual-before-report> <actual-after-report> --port 8791
.\run.ps1 session-audit <snapshot> <actual-causal-report-1> <actual-causal-report-2> --port 8791
```

Replay re-evaluates verified stored trace/causal observations against the selected
snapshot and current effective baseline, retaining each event's actual recorded
time, approvals, context, endpoints, outcome and parent/session claims. It emits
a separate replayed trace plus source-bound comparison. Original observations
remain unchanged. Reconstructed JSONL is explicitly **derived data**, not the
original uploaded bytes; both canonical-event and actual derived-byte digests
are recorded. Policy-change indicators distinguish policy changes from topology
changes. No action is replayed against external systems and no tool is invoked.

`trace-gate` checks full graph/model policy and concrete scoped authorization at
each event's exact recorded timestamp/approvals/context, together with freshly
replayed local edge and causal checks. It evaluates identical contexts once and
binds each actual analysis receipt. Up to 16 distinct contexts and 50,000 output
witness arcs are supported; larger investigations are refused before claiming a
complete result. Full-policy denial of a causal parent propagates to descendants,
including when a later child's graph context would independently pass.

The gate requires an agent/identity/role as the acting source, following the
existing `authorize` contract. It does not infer a tool's acting identity from
unprovided credentials or a parent label. A recorded wildcard scope never becomes
an allowed concrete action. `--review` uses the real pinned CUDA model, and a
mandatory-review policy triggers it even without the flag. Missing/failed
mandatory inference blocks. Immediate model stop cancels this composite work
without automatically loading the model again. The result is a retrospective
modeled check, not a live interceptor, authenticated execution log or reusable
permission token.

Trace comparison requires two reports of the same trace type. It compares exact
event IDs and semantic fields, including computed decisions, reported outcomes,
contexts and causal references. Reordering lines or changing filenames alone
does not manufacture a change. Missing event IDs mean absent observations only.

Session auditing requires explicit session IDs from causal reports for the exact
snapshot. It deduplicates identical event observations and refuses conflicting
ones. It reports actual actor/resource reuse across supplied sessions, including
denied attempts. Counts retain the source reports' computed decisions, not a new
full-graph authorization. Shared actors/resources do not prove concurrent use,
retained memory, authenticated execution or cross-session leakage.

## Re-execution and transitive lineage verification

```powershell
.\run.ps1 analysis-verify <actual-analysis-id> --port 8791
.\run.ps1 lineage-audit <actual-snapshot-id> --port 8791
```

Analysis verification re-runs the current deterministic analyzer on the verified
original snapshot, exact stored effective policy and context. It compares every
deterministic result field while excluding generated finding UUIDs and measured
timings. Stored AI text is neither reconstructed nor treated as verified truth.
A report with intact hashes but inconsistent deterministic results fails. This
checks historical calculation consistency, not current authorization; an active
baseline change is not silently applied to the historical re-execution.

Lineage auditing traverses up to 128 actual snapshots, verifies publication
results and source receipts, checks every merge/composition dependency, detects
cycles and lists actual roots. It supports legacy removals/revisions and the new
plans. It does not infer publisher identity or historical relationships absent
from recorded plans. Large dependency closures may exceed the separate 128-record
portable-bundle limit and require a narrower evidence selection.

The 21 added computational operations are registered in the same authenticated
task API and have matching `Client` methods; the catalog is a separate read-only
route. Existing evidence bundles include the actual
snapshot/report dependencies. Use [core workflows](core-workflows.md) for the
shared integrity, publication and offline anchoring contract.
