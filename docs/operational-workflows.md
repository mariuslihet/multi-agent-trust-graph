# Operational core workflows

These additions operate on actual imported topology, stored evidence and explicit
operator inputs. They add 20 CLI commands and 20 durable tasks. The application
now exposes 119 commands, 100 task operations and 27 input schemas, including
the newer [lifecycle workflows](lifecycle-workflows.md). No dashboard
assets, generated production graphs or replacement model answers are involved.

Use `python launch.py <command> --help` for exact arguments and `capabilities
--port 8791` for the running service's accepted named inputs. Add `--port 8791`
to commands below to use its state. Without that option, select a separate state
with global `--data` before the command; never open a running service's state
from another process. File arguments refer to your actual JSON/YAML inputs.

## One-use authorization permits

`permit-issue <snapshot> <request-file> [--ttl-seconds 60] [--review]` checks an
exact request containing `id`, `source`, `target` and a concrete `scope` against
the effective graph policy. An actual ALLOW creates an immutable
`authorization_permit`; a denial remains an explicit `permit_denial`. TTL is
1–3,600 seconds. Permits always use the current clock; `--at` is refused.

`permit-consume <permit> <request-file> --expected-sha256 <permit-digest>`
requires the exact original request, exact permit hash, the same trusted
approval/context assertions, an unchanged operator baseline and an unexpired
permit. It performs another current graph/model authorization. A review requested
at issuance remains required at consumption even if its flag is omitted later.
An explicitly requested but unavailable review creates a denial, never a permit
or consumption receipt. A graph change
at a configured time boundary during review blocks settlement. The receipt
deadline is bounded by both permit expiry and the next configured graph time
boundary, including boundaries elsewhere in the graph because global policy
findings can affect authorization.

Successful consumption atomically appends the immutable receipt, the audit
event and the unique terminal ledger row in one SQLite transaction. Parallel
attempts cannot both consume it. A retry of a consumed permit fails; use
`permit-status <permit>` to recover its recorded receipt rather than executing
again. `permit-revoke <permit> --expected-sha256 <digest> --reason <text>`
terminates an unconsumed permit. `permit-audit <permit> [<permit> ...]` verifies
up to 32 actual lifecycle records and the store's complete integrity chain.

`PENDING` means eligible for a fresh recheck, not permission to act. These are
local broker receipts, not bearer tokens or signed publisher claims. The app
does not execute an external action. A trusted integrating broker must
deduplicate using the consumption receipt ID and check `valid_until` immediately
before acting. A database receipt cannot guarantee exactly-once execution in
another system. Caller-supplied approvals/context remain trusted assertions,
not evidence that an external approval process actually occurred.

## Resumable check sequences

`runbook-create <file> --title <text> [--policy <file>]` stores a version-1
definition with 1–16 explicit stages. Each stage contains a unique `id`, an
`operation` and an `input` object of that operation's named arguments. Export
`schema runbook` for its structure. Stage inputs refer to existing immutable
snapshot/report IDs; there are no output expressions, hidden substitutions,
expected AI answers or executable scripts.

Allowed checks are `analyze`, `contract-run`, `access-batch`, `access-diff`,
`trace-gate`, `scope-diff`, `resilience-audit`, `failure-sweep`, `boundary-audit`,
`policy-lint`, `analysis-verify`, `lineage-audit`, `plan-verify`,
`trust-budget-audit` and `event-contract-run`. Publication, policy
activation, permits, nested sequences and arbitrary tools are excluded. Stages
cannot override captured policy, review, time, approvals or context. Definitions
are bounded to the normal 32 KiB explicit-workflow input limit.

`runbook-run <book> [--review] [--at <time>]` captures one context, the effective
operator policy, immutable input hashes, the application source fingerprint and,
when review is involved, the model-manifest digest. Every attempted stage leaves
an immutable checkpoint. An actual negative result or typed input failure stops
at `BLOCKED`; successful earlier stages remain recorded. Unexpected errors or
cancellation preserve already committed checkpoints without inventing success.

`runbook-status <checkpoint>` reads recorded progress, not the state of a running
process. `runbook-resume <checkpoint> --expected-sha256 <digest>` explicitly
branches from a verified frontier and retries its first incomplete stage.
It reuses only the verified accepted prefix under the same definition, source,
engine, policy and captured evaluation. Completed checkpoints cannot resume.
A changed application or baseline requires a fresh run. Restart the service
after changing its production source. An existing pinned model configuration
cannot change during continuation; a previously missing manifest can be supplied
to retry an explicitly unavailable review. No sequence runs automatically on
restart. PASS covers only the selected checks; it is not an execution grant.

## Foreign evidence intake and explicit adoption

`bundle-intake <actual-bundle-file> [--expected-head <audit-hash>]` verifies an
exported native evidence bundle before retaining it as `external_evidence` in a
separate namespace. `bundle-snapshots <intake-id>` inventories its actual foreign
snapshot IDs. `bundle-adopt <intake-id> <foreign-snapshot-id>
--expected-sha256 <intake-digest>` creates an explicit new native root with a
link to the intake and original record digests. Foreign analyses are never
relabeled as native calculations. Run a fresh native analysis on the adopted
snapshot to evaluate it with current code and local policy.

When present, the original topology bytes and filename are retained. Otherwise
adoption explicitly materializes normalized JSON and marks it as derived. No
foreign parent is presented as local ancestry. Intake retains parsed evidence,
original topology bytes carried inside it, and the input file's byte count,
SHA-256 and BLAKE3; it does not archive original JSON whitespace. Integrity hashes
and an optional expected audit head are not publisher authentication.

Raw bundle files are limited to 20 MiB, with an additional 16 MiB stored-workflow
payload bound. The dedicated authenticated `POST /api/bundle-intake` accepts
up to 28 MiB of JSON carrying `filename`, `content_base64` and optional
`expected_head`, then submits the real durable task. `Client.bundle_intake`
and the CLI use this route. Ordinary HTTP POST routes retain their 2 MiB bound.
Intake accepts one native evidence layer. Nested `external_evidence` or
`evidence_bundle` records are explicitly refused before recursive verification.
Native export may include an intake for offline verification, but that nested
export is not eligible for another foreign intake.

## Typed topology tables

`tables-export <snapshot>` creates a `topology_tables` report containing complete
zones, nodes and edges CSV strings, their exact column order and the actual
topology name. Export that report as JSON with the ordinary `export` command.
`tables-import <file>` accepts the intact exported record or an explicitly edited
payload and creates a new native root with a retained `topology_table_input`
provenance record. The original source snapshot is never modified.

The format is `trustgraph-json-cell-csv-v1`. Every data cell is the literal
prefix `json:` followed by a strict JSON value. Arrays, booleans, nulls and
context objects retain their types; no spreadsheet type or formula inference
is used. Ordinary untyped CSV is refused. Headers and order must match exactly.
Editing a complete report invalidates its hash, so supply its edited payload
explicitly rather than pretending it is the unchanged original receipt.

Native topology bounds remain 32 zones, 128 nodes and 512 edges. Imported table
text has an 8 MiB engine bound and the materialized native source has a 1 MiB
bound. The current CLI JSON/YAML loader also imposes its 1 MiB parsed-input bound;
the ordinary HTTP task route is limited to 2 MiB. These limits are cumulative,
not a promise that every 8 MiB input fits every transport.

## Enforceable grant controls and separation of duties

Two optional policy families participate in normal analysis, authorization,
policy linting, restrictive baseline merging and policy-ablation diagnostics.
Absent fields preserve existing policy normalization. Each family permits at
most 32 rules. Per-request rules cannot weaken or replace a baseline rule ID.
Dedicated audits add checks for that call; they do not activate baseline policy.

`edge_requirements` rules contain `id`, nonempty `edge_kinds`, optional
`source_zones`/`target_zones`, and at least one of `require_approval`,
`require_expiry`, `max_lifetime_seconds` or `required_context`. A maximum
lifetime requires both finite start and expiry (1–31,536,000 seconds). Required
context has at most eight explicit key/value pairs. Optional `severity` defaults
to HIGH. These controls inspect all declared matching edges, including future
or currently inactive edges. `EDGE_REQUIREMENT_MISSING` identifies the actual
edge and missing conditions; it does not invent an active attack witness.

`capability_combinations` rules contain `id`, 2–8 distinct concrete
`{target, scope}` requirements, optional nonempty `actors`, and optional
`severity`. Targets must be actual terminal tool/resource/sink nodes. A
`PROHIBITED_CAPABILITY_SET` finding requires actual scoped paths from one
selected actor to every declared target capability. It retains each actual
witness. This expresses target-specific separation of duties and potential
authority, not observed token ownership or proof of execution.

`edge-requirements-audit <snapshot> <rules-file>` and
`capability-audit <snapshot> <rules-file>` accept explicit rule arrays and normal
evaluation/policy options. Any matching assertion violation fails that audit,
including LOW severity; normal authorization still uses its configured severity
threshold. More than 4,096 governance violations causes an explicit limit error.
Schemas: `edge-requirements` and `capability-combinations`.

## Context comparisons, finding impact and hardening composition

`context-diff <snapshot> <file> [--policy <file>]` accepts `baseline`, `candidate`
and optional concrete `requests`. Both partial contexts share one captured
default timestamp. It computes actual activated/deactivated edges, finding
changes and deterministic request-decision changes. Review is explicitly
NOT_PERFORMED; a model answer is not substituted.

`finding-impact <analysis> <changes-file>` accepts 1–32 individual
`{kind: node|edge, id: ...}` disappearance cases. It recomputes findings under
the original evaluation with the current restrictive baseline, reports actual
resolved/introduced findings and retains source provenance. Physical loss can
include irrevocable relationships. Fewer findings is not a claim that physical
failure is safe, and the command executes no change.

`subgraph-plan <snapshot> --node <id> [--node <id>] [--hops <n>]` computes a
bounded outgoing active neighborhood in authority/data/delegation mode and an
induced topology subset. Select 1–64 nodes and 0–8 hops. The induced subset
preserves every declared edge between retained nodes, including inactive/future
ones, and retains zone definitions. Policies referencing omitted nodes fail
closed. Optional required routes are verified. It is an explicit subset, not a
claim to preserve all original system behavior.

`hardening-compose <plan-id> <plan-id> [<plan-id> ...]` combines 2–8 compatible
attenuation, lifetime, control, quarantine or removal plans bound to exactly the
same source, policy, control revision and evaluation. It intersects scopes,
tightens time intervals, combines representable approval/context conditions and
preserves the union of explicitly required routes. It rejects broadening and
changes to irrevocable edges. Incompatible approval IDs or context values, too
many context conditions and an empty lifetime intersection produce an explicit
inapplicable plan rather than silently dropping a condition.

Both new plan kinds use `workflow-apply <plan> --expected-sha256 <digest>` to
publish a separate snapshot. Preview alone never publishes. Non-removal plans
created before required-route provenance was recorded must be regenerated for
composition; old immutable records are not rewritten.

New schemas also include `permit-request`, `typed-tables`, `disappearance-selectors`
and `context-comparison`. See [interfaces](interfaces.md),
[advanced workflows](advanced-workflows.md), and the [actual validation
record](validation.md) for shared transport, model and evidence limits.
