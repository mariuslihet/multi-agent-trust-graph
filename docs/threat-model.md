# Architecture and threat model

## Component map

| Component | Responsibility |
| --- | --- |
| [model.py](../trustgraph/model.py), [schemas.py](../trustgraph/schemas.py) | Strict imports, typed relationship validation and machine-readable contracts |
| [graph.py](../trustgraph/graph.py) | Active projections, exact reachability, cycle/depth checks, capability analysis and verified cuts |
| [store.py](../trustgraph/store.py) | SQLite snapshots/indexes, source bytes, durable job receipts and independent JSONL witnesses |
| [controls.py](../trustgraph/controls.py) | Enforced operator policy, revision checks and restrictive request-policy merging |
| [app.py](../trustgraph/app.py) | Serialized analysis, authorization, comparison, remediation and export services |
| [revisions.py](../trustgraph/revisions.py), [traces.py](../trustgraph/traces.py) | Atomic topology edits, source drift and actual supplied-event auditing |
| [assessments.py](../trustgraph/assessments.py), [investigation.py](../trustgraph/investigation.py) | Exact temporal/scenario checks, contracts, prospective policies, route diagnostics and capability regression |
| [containment.py](../trustgraph/containment.py), [resilience.py](../trustgraph/resilience.py) | Joint route containment, scope attenuation, quarantine, explicit composition and edge-failure connectivity |
| [route_rules.py](../trustgraph/route_rules.py), [access_workflows.py](../trustgraph/access_workflows.py), [causal.py](../trustgraph/causal.py) | Enforced route/capability rules, batched access decisions, observed usage and causal log validation |
| [evidence.py](../trustgraph/evidence.py), [workflow_support.py](../trustgraph/workflow_support.py), [extended.py](../trustgraph/extended.py) | Bound workflow records, guarded publication, portable dependency evidence and offline verification |
| [advanced.py](../trustgraph/advanced.py), [advanced_cli.py](../trustgraph/advanced_cli.py), [advanced_support.py](../trustgraph/advanced_support.py) | Explicit advanced task contracts, actual record selection and bounded shared evidence |
| [merge_workflows.py](../trustgraph/merge_workflows.py), [control_workflows.py](../trustgraph/control_workflows.py) | Three-way configuration merging, monotone restrictions, assertion withdrawal, correlated failures and calculation re-execution |
| [temporal_access.py](../trustgraph/temporal_access.py), [structural_workflows.py](../trustgraph/structural_workflows.py) | Concrete permission changes/windows, contract suites, history, exact components, zone reachability and bounded capability cover |
| [policy_workflows.py](../trustgraph/policy_workflows.py), [trace_investigation.py](../trustgraph/trace_investigation.py), [lineage.py](../trustgraph/lineage.py) | Enforced capability boundaries, explicit counterfactual diagnostics, recorded-event replay/session evidence and transitive provenance |
| [trace_authorization.py](../trustgraph/trace_authorization.py) | Full graph/model gating at exact recorded contexts and causal parent-denial propagation |
| [gpu.py](../trustgraph/gpu.py) | Pinned offline CUDA startup, bounded actual inference and validated generated explanations |
| [jobs.py](../trustgraph/jobs.py) | Bounded work queue, cancellation, immediate GPU stop and restart interruption |
| [web.py](../trustgraph/web.py), [client.py](../trustgraph/client.py) | Authenticated loopback API and standard-library client |
| [__main__.py](../trustgraph/__main__.py), [run.ps1](../run.ps1) | CLI workflows and portable local launcher |
| [static interface](../trustgraph/static/index.html) | Black-and-white file import, graph exploration, evidence inspection and publication previews |

```mermaid
flowchart LR
  F[Actual local files / recorded events] --> V[Bounded strict parser]
  V --> S[Immutable snapshots in SQLite]
  S --> G[Typed active graph]
  P[Enforced operator policy] --> G
  G --> A[Exact graph algorithms]
  A --> D[Deterministic gate]
  A --> R[Bounded actual evidence]
  R --> C[Pinned offline CUDA model]
  C --> D
  D --> H[Bound reports and decisions]
  H --> L[SQLite + mirrored JSONL audit]
  U[Loopback web UI / CLI / client] --> V
  U --> P
  U --> H
```

## Trusted boundary

The local operator, host OS, pinned GPU runtime/model and application installation
are trusted. Topology labels, imported files, graph descriptions, recorded events
and model output are untrusted data. Imported topology and source files are never
executed. AI cannot invoke tools, modify graph state, grant approval or change
policy. The only subprocess started by the app is the operator-pinned offline
CUDA server; tests also start actual CLI and Chrome processes.

The model must offload all layers to CUDA, as evidenced by the runtime log.
There is no alternate provider, remote API, CPU inference path, canned response
or mock runtime. Runtime/model hashes verify the operator's pins, not publisher
identity. A malicious operator-approved runtime remains outside the boundary.

## What this detects

The analyzer finds declared routes that hide privilege or data leakage across
multiple agents, roles, tools, resources and zones. It detects delegation loops,
long chains, widened downstream scopes, unguarded trust escalation, shared-memory
crossings, denied scope reachability and toxic combinations of input, read and
outbound relationships. Findings retain real graph witnesses with original edge
IDs and projected data directions.

The regression gate catches new relationships/risk paths under an identical
evaluation context. The authorization gate checks a concrete scope against
source/target declarations, every active route edge and full policy. The trace
auditor checks supplied event records against exact edge activation and policy.
Operators can verify a cut and its effect on required workflows before publishing
a new local snapshot. None of these operations silently updates a source system.

## Enforcement integration

An integrating trusted broker must call `authorize` with the correct pinned
snapshot, current evaluation time and trusted approval/context assertions
**before each actual action**, then obey `DENY`. An `ALLOW` report is an as-of
modeled result, not a signed reusable token or actual remote tool execution.
Historical `--at` checks are for investigation. This app does not automatically
intercept other processes, SDKs, agents or remote tools.

The baseline policy cannot be weakened by a per-request policy. The local
operator can explicitly replace it with revision checking. The loopback API
token authenticates this local application session, not individual agents or
organizations. Untrusted agents must not receive the operator's token or direct
filesystem access to application state. This is not a multi-tenant identity
provider, operating-system isolation boundary or network firewall.

## Storage and integrity

Each snapshot/report is canonicalized, uniquely identified and bound to its
creation hash in SQLite and an independently mirrored JSONL hash chain.
Actual ingested topology bytes retain SHA-256 and BLAKE3 digests. Normalized node
and edge indexes are checked against the snapshot. Job states/results are also
hash-bound. Full verification checks inventories, source bytes, indexed data,
job receipts, SQLite integrity and foreign-key consistency. Startup performs
this check before accepting work. A conflicting state lease is refused.

An interrupted audit write can leave a SQLite/JSONL disagreement. It fails
closed and is not automatically rewritten to make the chain look valid. Preserve
the directory for investigation. These receipts detect inconsistency, not an
administrator coherently rewriting the database, mirror and all hashes.
No public key signature or remote provenance is claimed.

One-use permits bind a concrete request, immutable snapshot, captured assertions,
current operator control and actual clock. Consumption freshly authorizes and
atomically records one terminal receipt; it performs no external action.
Integrating brokers must deduplicate that receipt and recheck its deadline.
Status PENDING is not an execution grant. Current context assertions are supplied
by the trusted caller, not authenticated by the graph. Explicitly requested model
review cannot be downgraded during consumption or replaced when unavailable.

Resumable check sequences execute only an allowlist of existing bounded checks.
Immutable checkpoints bind the definition, accepted results, policy, context and
source-code fingerprint; they never automatically replay after restart. Foreign
evidence stays separately identified until explicit snapshot adoption. Verifying
its hashes does not authenticate its publisher. Typed CSV cells use an explicit
JSON prefix; no expression or spreadsheet formula is executed. See the full
[operational limits](operational-workflows.md).

Audited snapshot names are trusted-operator labels with compare-and-swap
revisions, not authorization tokens. Optional reviewed promotion adds a bound
candidate/regression gate but cannot turn historical checks into current runtime
permission. Event requirements inspect supplied claims and original stored audit
decisions; neither reported allowance nor recorded timestamps prove execution,
causality or complete logging. Unpublished-plan checks evaluate the actual prepared
result under the current restrictive baseline without publishing it. They cannot
repair a stale or originally blocked publication plan. See the
[lifecycle contracts](lifecycle-workflows.md) for precise evidence and search bounds.

## Limits and honest uncertainty

The graph reflects declared configuration, not discovered runtime tokens,
semantic information flow or observed execution. A topology can omit a real
relationship. Supplied logs can be incomplete or untruthful. Tool output and
shared-memory behavior are conservative assumptions. No opaque sanitization
label is treated as proof that a leak is prevented.

Shortest reachability/cycles are exact within the input graph. Simple-path and
constrained-cut searches expose their bounds and incomplete status. Cut success
means separation in that projection, not universal security. Stable inputs yield
stable deterministic graph results; model text, UUIDs, measured timings and
wall-bounded constrained search completion are not deterministic claims.

AI output is schema-validated, bounded and restricted to actual finding IDs.
The model can still misunderstand evidence. A valid explanation is not proof
that it is factually complete. Required-review failure blocks; optional-review
failure preserves actual graph findings without inventing an AI explanation.

The local UI uses no external fonts, scripts, images, APIs or CDNs. Browser
requests are loopback-only, protected by Host/Origin checks and session tokens.
Graph text is inserted as text, never interpreted as HTML. Credential-shaped
metadata is rejected heuristically; do not put credentials in topology files,
labels or event logs. Protect the state directory using host permissions and
backups appropriate to the sensitivity of your architecture.
