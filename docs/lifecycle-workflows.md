# Snapshot lifecycle and recorded-evidence workflows

These are engine, CLI, authenticated local API and Python-client capabilities.
They use actual imported source bytes, immutable snapshots, stored reports and
explicit operator requirements. They add 25 commands and durable operations,
bringing the interface to **119 commands, 100 tasks and 27 input schemas**.
No dashboard assets, production examples or replacement model answers are added.

Use `python launch.py <command> --help` for exact arguments. Append `--port 8791`
to use the running service. Otherwise select a separate, closed state with global
`--data` before the command. Do not open the service's state with another owner.
`capabilities --port 8791` discovers actual task names and accepted arguments.

## Audited names for immutable snapshots

`reference-set <name> <snapshot> --expected-revision <n>` creates a name with
revision 0 as its expected initial state, or advances an existing name using
its exact current revision. Every change creates an immutable
`snapshot_reference` receipt containing the actual snapshot ID/hash and previous
reference ID/hash. Revision numbers never reset, including after retirement.
Concurrent updates cannot both win the same revision. A stale call fails and
must inspect the current head before retrying.

`reference-show <name>`, `reference-list [--include-retired]` and
`reference-history <name>` read actual verified name state. `reference-retire
<name> --expected-revision <n> --reason <text>` records retirement without deleting
snapshots or history. Explicit `reference-set` using that retired revision can
reactivate the name. There are at most 100 names and 2,048 retained revisions.
State leases, engine serialization and audited revision-chain verification
protect these transitions. Missing or contradictory reference inventory fails
closed instead of silently treating a deleted head as a new name.

Names are mutable labels, not execution grants or security certifications.
Trusted operators can assign them directly with `reference-set`, including to
a topology that needs remediation. Historical analyses retain immutable snapshot
IDs and do not silently follow a moved name. Existing graph commands continue
to take snapshot IDs; use `reference-show` to obtain the desired captured ID.

## Reviewed comparison and explicit promotion

`reference-diff <name> <candidate> [--review]` computes actual same-context graph
regression against the captured named head. PASS requires both the regression
gate and the candidate's complete policy gate to pass. A candidate with old,
unchanged blocking findings cannot become a passing promotion merely because it
introduces no new findings. Normal time, approval, context and restrictive policy
options apply.

`promotion-plan <name> <candidate> --expected-revision <n> [--review]` creates a
bound publication proposal. `promotion-apply <plan> --expected-sha256 <digest>`
advances the name only if that exact plan passed and its reference head, immutable
candidate, operator baseline and engine fingerprint remain unchanged. The new
reference keeps a structured link to the actual promotion plan. A changed head,
policy or engine requires a fresh comparison. A previously applied plan cannot
advance the name again.

Explicit `--review` requires real available CUDA inference for both captured
baseline and candidate analyses. An unavailable answer blocks the proposal;
no alternate text is substituted. A model BLOCK cannot relax deterministic
findings. The evaluation can be historical, so promotion is publication of a
named snapshot, not authorization to execute a tool now. Direct trusted name
assignment remains a separate labeling operation.

`reference-assess <name> [<name> ...] [--review]` analyzes 1–8 actual active heads
under one normalized evaluation context. Its report retains actual per-head
analysis IDs/hashes and the captured reference revisions. With explicit review,
all selected analyses require available real model output. Immediate GPU stop
cancels queued/running reference comparisons, promotion reviews and batch
assessments, including requests whose policy requires the model without a
`review` flag. Already committed receipts remain inspectable.

## Captured inventories and drift

`reference-capture <name> [<name> ...]` records an immutable manifest of 1–8
selected active names, exact head receipts, snapshot hashes, the baseline control
hash and loaded-engine fingerprint. It does not analyze or approve a release.
`reference-drift <manifest>` compares those captured names with their actual
current heads. It reports UNCHANGED, MOVED, RETIRED or MISSING, plus baseline and
loaded-engine changes. Any selected drift returns BLOCK. Unselected/new names
are outside that manifest's scope. A re-assignment to the same snapshot still
changes its name revision and is reported as movement.

Reference receipts, previous revisions, manifests and promotion dependencies
participate in native portable evidence closure. The normal 128-record bundle
bound still applies; a long history can require a narrower export or explicit
limit refusal. Hashes establish local recorded consistency, not publisher
authentication.

## Refresh from an actual source file

`source-refresh-plan <snapshot> <file> [--required-file <file>]` reads an actual
UTF-8 JSON, YAML or supported GraphML topology file (up to 1 MiB). It retains a
`topology_source_input` receipt with its original bytes, byte count, SHA-256,
BLAKE3 and normalized topology hash. The proposal reports actual added, removed
and changed zone/node/edge IDs, before/after graph findings and required-route
preservation. Normal evaluation and policy arguments apply.

Use `workflow-apply <plan> --expected-sha256 <digest>` to publish a separate child
snapshot. The app re-verifies the exact source receipt and normalized result,
preserves the original new source bytes and filename, and links the child to its
original snapshot and publication plan. BOM and CRLF bytes are retained. The
source file and original snapshot are never overwritten. Invalid source input
or a stale operator baseline cannot publish a child.

This operation records an explicitly supplied new configuration. It does not
infer missing relationships or claim a replacement is least privilege. Preview
applicability covers input validity and preservation requirements; inspect the
candidate's complete findings before deciding to publish.

## Reusable requirements over recorded event claims

`event-contract-create <file> --title <text>` stores version 1 with 1–32 uniquely
identified rules. Export `schema event-contract` and `schema event-selector` for
the input structures. Definitions contain requirements, not expected AI answers.
The contract file is bounded to 32 KiB.

Every selector explicitly declares its evidence basis:

| Basis | Actual input selected |
| --- | --- |
| `all` | Every matching supplied event claim |
| `modeled_allowed` | Events whose original stored local edge audit computed ALLOW |
| `reported_allowed` | Events whose supplied declared outcome says `allowed` |

Optional exact filters are `edge`, `source`, `target`, concrete `scope` and
`session`. Topology object filters must name actual objects in the selected
snapshot. A local edge-audit ALLOW is not the complete graph authorization gate;
a reported allowance is not verified execution. Existing reports retain their
original computed decisions and policy meaning, even after the current baseline
changes. No original observation is silently reclassified.

Supported rule kinds are:

| Kind | Requirement |
| --- | --- |
| `count` | At least one of integer `minimum`/`maximum`; optional `group_by` is `all`, `session`, `source`, `target` or `edge` |
| `require_approval` | Matching events retain the named `approval` assertion |
| `require_context` | Matching events retain every explicit `context` key/value (1–8) |
| `preceded_by` | A matching `prior` selector occurs strictly earlier; explicit boolean `same_session` and optional `max_age_seconds` (1–86,400) |

All rules support `min_matches` (0–8,000). Its default is zero for count rules and
one for other rules. A maximum-zero count can therefore assert no matching events
without an accidental presence requirement. Other rules do not vacuously pass
an empty selection unless `min_matches: 0` is explicit. Count bounds and
`min_matches` apply together. Per-group bounds cover observed groups, not an
invented universe of unlogged sessions. A session quota with unscoped matching
events fails with SESSION_UNKNOWN.

Precedence uses supplied timestamps, not array order or lexicographic IDs.
Same-time events never establish strict precedence. Session-restricted rules
cannot pass without actual session IDs. A nearest strictly earlier matching
event must also fit any specified maximum age. This is a timestamp assertion,
not proof that an earlier event caused or authorized the later one. Approval
and context checks inspect supplied assertions; they do not authenticate an
external approval system.

`event-contract-run <snapshot> <contract> <report> [<report> ...]` checks actual
trace, causal-trace or event-window records for that exact snapshot. It accepts
up to 16 distinct source reports and 8,000 unique event IDs. Duplicate identical
claims are counted once. Contradictory claims for the same ID are refused rather
than arbitrarily merged. Counts are exact; each rule retains at most 32 violation
examples and explicitly reports when examples are truncated. More than 512 count
groups is an explicit refusal. PASS covers only these supplied event assertions,
not current authorization, complete logging or authentic execution.

`event-contract-suite <contract> <cases-file>` runs 1–8 explicit cases containing
unique `id`, actual `snapshot` and source `reports`. It retains actual independent
run IDs/hashes and blocks if any case fails. Completed case receipts remain
available after cancellation or a later failure. `schema event-suite` describes
the case file.

## Evidence windows, conflicts and chronology

`trace-window <snapshot> <start> <end> <report> [<report> ...]` preserves the exact
inclusive-start/exclusive-end projection of selected stored claims, including
their original decisions and direct source-report origins. Windows are reusable
event evidence, not newly imported native trace files or observations. They may
omit causal predecessors outside their declared bounds.

`evidence-conflicts <snapshot> <report> [<report> ...]` inventories contradictory
same-ID semantic claims across selected reports. It preserves actual variants
and their report IDs and returns BLOCK on conflict. It never picks an
authoritative version. Unlike the strict merge used by contract runs, this
diagnostic lets operators inspect the contradictions themselves.

`event-timeline <snapshot> <report> [<report> ...] [--group-by <field>]` orders
the actual unique claims by timestamp and shows recorded gaps, ties and per-group
recorded spans. Grouping supports session/source/target/edge, with at most 256
groups. Unknown sessions remain null and explicitly marked unknown. ID ordering
only makes same-time display stable; it is not causal order. Recorded spans are
not inferred runtime session start/end measurements. Omitted events remain unknown.

## Exact bounded node containment

`node-containment-plan <snapshot> <file>` accepts up to 16 explicit `routes` and weighted
`candidates` (`node`, positive integer `cost`). Optional inputs are `max_nodes`
(1–4, default 4), `protected` and scoped `required` routes. Use `schema
node-containment` for the file structure. Normal policy/context options apply.

The planner enumerates every subset up to that cardinality from at most 12
supplied candidates: at most 794 subsets. It chooses the minimum supplied cost,
then cardinality, then stable ID order, while separating every selected threat
route and preserving every explicit or policy-required route. Threat endpoints,
protected nodes and candidates incident to any irrevocable relationship are
explicitly ineligible. Inactive/future incident grants are also removed from a
selected node's proposed isolation, preventing a merely temporary separation
from being presented as durable removal of those declared incident grants.

Publication uses the existing `workflow-apply` digest check and creates a child
with the selected incident relationships removed. Node metadata remains for
lineage; no host process is stopped or external permission revoked. The optimum
is exact only over eligible supplied candidates and the chosen cardinality.
No solution within that space does not prove that no wider intervention exists.
An already separated route can legitimately require no selected nodes/cost.
Infeasible proposals are explicitly inapplicable and cannot be published.

## Independent plan calculation verification

`plan-verify <plan>` re-executes native topology-result plan calculations under
the stored exact policy/evaluation, verifies source/result hashes, compares both
before/after analyses and rechecks every recorded required route. Source-refresh
plans also re-verify their original replacement bytes. It records actual
differences and the current baseline-change indicator. Older plans lacking
recorded required-route provenance must be regenerated for this verification.

A consistent blocked plan can verify successfully: this checks calculation
consistency, not current applicability, unrecorded solver assumptions, optimum
proof or authorization. The original plan's publication gate still applies.

## Test unpublished plans before applying them

These operations read a native topology-result plan, verify its source/result
digests and evaluate the proposed configuration without creating a snapshot.
They retain the actual proposed topology and exact source-plan receipts. The
stored plan's requested policy is restrictively combined with the current
baseline. A stale baseline or originally inapplicable plan keeps the prospective
gate blocked; a diagnostic cannot make that old plan publishable.

`plan-access <plan> <requests-file>` evaluates 1–64 explicit concrete requests on
the proposed result. It uses the existing `access-requests` schema. Requests can
name actual original or proposed nodes, so an endpoint removed by a subset plan
produces an actual DENY rather than an invented surviving route. It retains
scope, source-kind, reachability and complete graph-gate reasons.

`plan-contract <plan> <graph-contract>` runs an existing immutable reusable graph
contract against the unpublished topology. It uses the same assertion evaluator
as native contract runs: actual endpoint existence, scoped reachability, hop
bounds and mandatory mediation. A contract passing does not erase the complete
policy gate, a stale plan or an original publication block.

`plan-scenarios <plan> <cases-file>` evaluates 1–32 explicit contexts using the
existing `scenarios` schema. Omitted time/approvals/context inherit the plan's
captured values; explicit nulls are refused. Each case computes actual original
and proposed findings, required-route preservation, and any reopened threat route
recorded by a containment plan. This can reveal that a later approval or temporal
activation reopens a route that was separated in the original context. Only
supplied contexts are assessed; no universal temporal or policy guarantee is
inferred.

`plan-compare <left-plan> <right-plan>` compares exact normalized proposed
topologies and full-policy results for plans sharing one original snapshot,
effective policy and captured evaluation. It records actual additions, removals,
field changes and introduced/resolved findings. It does not invent a winner or
combine node-isolation weights with differently defined edge-removal costs.

These calculations explicitly mark model review NOT_PERFORMED. A required model
review therefore blocks the prospective policy gate; no narrative is fabricated
and no CPU model is used. They perform no publication or external execution.

## Enforced scoped reachability budgets

Optional policy `trust_budgets` contains at most 32 rules with `id`, nonempty
`actors` (up to 32), concrete `scopes` (up to eight), and `maximum_targets`
(0–128). Optional `target_kinds` selects tool/resource/sink; optional `severity`
defaults to HIGH. For each actor/scope, the engine counts distinct reachable
terminal targets that declare that scope, including through wildcard grants.
Parallel routes do not inflate the target count. This is potential scoped graph
reachability, not verified token possession or observed execution frequency.

`TRUST_BUDGET_EXCEEDED` findings participate in normal graph analysis,
authorization, restrictive baseline merging, policy-change diagnostics, lint and
ablation. A per-request definition cannot weaken or replace a baseline rule ID.
The original default policy representation/hash is preserved when the new field
is absent. Findings include actual target IDs/counts and do not fabricate attack
witnesses or risk probabilities. More than 4,096 budget violations is an explicit
limit error.

`trust-budget-audit <snapshot> <rules-file>` checks explicit rules without
activating them. Any budget assertion violation blocks that audit, including one
below the ordinary graph severity threshold. The report separately retains the
full effective graph-policy summary, so budget assertions passing does not erase
another policy block. Required but unperformed model review remains blocked.
Export `schema trust-budgets` for the rule array.

## Sequences, evidence and model behavior

`plan-verify`, `trust-budget-audit` and `event-contract-run` are also explicit
allowlisted resumable-sequence stages. Their source report/contract/plan hashes
are captured with the sequence; unsafe publication and name-changing operations
are not stage tools. The sequence's original maximum remains 16 stages.

All new native reports retain dependency IDs for offline evidence verification.
An exported bundle proves its recorded content/chain consistency, not external
publisher identity or the truth/completeness of supplied logs. AI interpretation
continues to use the pinned actual CUDA runtime, full layer offload and original
fail-closed unavailable behavior. Deterministic calculations do not fabricate
model narratives. See [operational workflows](operational-workflows.md),
[interfaces](interfaces.md) and [actual validation](validation.md).
