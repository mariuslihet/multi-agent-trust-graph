# Data contract and graph semantics

Generate machine-readable contracts with `schema topology`, `schema policy` or
`schema trace-event`. They describe required input, not example application data.
JSON rejects duplicate keys, non-finite numbers and overflow. YAML uses a bounded
safe loader, rejecting aliases, merge keys, duplicate keys and custom executable
tags. UTF-8 input is capped at 1 MiB. Credential-shaped text and deceptive control
characters are refused; this is heuristic metadata hygiene, not a secret detector
with complete coverage.

## Topology version 1

Required root fields: `version` (integer 1), `name`, `zones`, `nodes`, `edges`.
Unknown fields are refused. IDs use 1–96 ASCII letters, digits, dot, colon,
underscore or dash, beginning with a letter or digit. IDs must be unique within
each collection. Every reference must exist. Labels allow bounded visible text.

| Object | Required | Optional |
| --- | --- | --- |
| Zone | `id`, `tier` (0–3) | `label`, `external` (boolean) |
| Node | `id`, `kind`, `zone` | `label`, `scopes`, `sensitivity` (0–3), `impact` (0–3), `entry` (boolean) |
| Edge | `id`, `source`, `target`, `kind` | `scopes`, `cost`, `revocable`, `not_before`, `expires_at`, `approval`, `context` |

Tier 3 is most trusted. `external: true` identifies an outbound trust boundary.
Sensitivity classifies data and impact classifies authority; neither is guessed
from a node name. Node kinds: `agent`, `identity`, `role`, `tool`, `resource`,
`sink`. Actors are agents, identities and roles. Nodes default to no declared
scopes, sensitivity/impact 0, and no explicit entry flag.

| Relationship | Endpoints | Authority projection | Data-flow projection |
| --- | --- | --- | --- |
| `DELEGATES_TO` | actor → actor | Forward | Forward |
| `INVOKES` | actor → tool | Forward | Inputs forward, results reverse |
| `READS` | actor/tool → resource | Forward | Reverse: resource → reader |
| `WRITES` | actor/tool → resource/sink | Forward | Forward |
| `SHARES_MEMORY` | actor → resource | Forward | Both directions |
| `ASSUMES_ROLE` | agent → identity/role | Forward | Not a data edge |
| `GRANTS` | identity/role → actor/tool/resource | Forward | Not a data edge |
| `SHARES_WITH`, `ROUTES_TO` | declared node → node | Not authority | Forward |

These are conservative projections. A tool invocation may return data; a shared
memory reader/writer may communicate through the same resource. There is no
semantic proof that a particular tool returns a secret, and no opaque
`sanitized: true` switch that makes a flow safe.

An edge's scopes default to `['*']`: a declared unattenuated relationship.
An empty list carries no concrete scopes, though its structural relationship
still exists. For a scope query, **every** edge in the route must carry the
concrete scope or wildcard. Authorization also requires the scope in both the
source actor and target declarations. Wildcard authorization requests are refused.
Structural reachability is intentionally distinct from scope-carrying reachability.

Bounds: 32 zones, 128 nodes, 512 edges, 32 scopes per object, 128 distinct scope
names overall. Each edge has
a positive integer revocation cost up to 1,000,000 and defaults to cost 1 and
`revocable: true`. `revocable: false` is a hard cut constraint.

## Active graph

All timestamps require an explicit timezone. An edge is active when:

- Evaluation time is at or after `not_before`, if supplied.
- Time is strictly before `expires_at`, if supplied.
- Its required approval ID occurs in the local evaluation assertions.
- Every edge context label exactly matches the evaluation context.
- It has not been removed in the what-if projection.

Reports preserve the exact evaluation time, approval IDs and context. Inactive
edges retain explicit reasons. These approval IDs are assertions by the trusted
local operator, not signatures or externally authenticated grants.

## Findings and deterministic results

BFS computes exact reachability and shortest directed witnesses. Cached BFS
trees are per graph instance and bounded; eviction only recomputes exact results.
Tarjan components identify delegation cycles, with actual closed edge witnesses.
Depth checks search simple delegation chains beyond the policy bound even when
a shorter shortcut also exists. A 20,000-expansion bound per source produces an
explicit blocking `ANALYSIS_LIMIT` finding if exhausted.

Other findings cover direct and transitive sensitive capability access from
entry/low-tier actors, trust escalation and prohibited zone crossings,
delegation scope amplification, policy-denied scope reachability, sensitive
source-to-sink data routes, shared-memory boundaries, toxic input/read/outbound
combinations and missing required operational paths.

Stable finding keys describe the semantic risk; each stored finding also receives
a distinct UUID. Graph content, policy and evaluation inputs determine witnesses,
scores and finding keys. UUIDs, timestamps, measured latency and model wording
are not claimed to be deterministic.

Blast radius counts distinct reachable sensitive targets. Weighted score sums
their maximum declared sensitivity/impact. The capability matrix records exact
minimum hops and witnesses. Effective permissions are **potential downstream
declared scopes** along scope-carrying edges, not measurements of runtime tokens.
Directed chokepoints are interior nodes whose removal destroys the requested
source-to-target reachability.

Simple-path exploration is explicitly bounded: up to 16 hops, 500 paths and
20,000 expansions. Its completion flag refers only to the chosen hop limit.
It never implies enumeration of every possible graph path.

Serialized analysis witnesses have a shared 50,000-arc output budget across
findings and capability rows. Exceeding it refuses the analysis explicitly,
before publication or model review, rather than producing an apparently complete
truncated report. Use a smaller topology or narrower active evaluation context.

## Cuts, preservation and revisions

The unconstrained minimum-cut solver uses integer residual flow with one shared
cost gate per original edge. Reverse data arcs share that gate, so revoking a
bidirectional shared-memory relationship costs once. Protected and irrevocable
edges have effectively infinite capacity. Every returned cut is checked again
against the actual projection.

With required authority routes, branch-and-bound searches cuts that preserve
all of them. A complete search establishes the constrained minimum. It is bounded
by 20,000 states and three seconds. An interrupted search is explicit and is not
presented as an optimal cut; automatic publication from that cut is disabled.
An independent removal plan can still evaluate any operator-selected edge set.

Removal and revision plans bind the source snapshot, complete effective policy,
operator policy revision, evaluation context and exact proposed result. A policy
change makes the plan stale. Publication requires its digest and creates a new
snapshot. A revision is 1–32 explicit `add`, `replace` or `remove` operations on
`node`, `edge` or `zone`, with complete replacement values and matching IDs.
The final topology is validated atomically, including dangling references.
Original snapshots and source files remain unchanged.

## Diffs, logs and formats

A regression compares both snapshots under the **same** time and context.
It reports object additions/removals/changes, new or more severe risk keys,
resolved risks, and witness walks involving newly active or changed edges—even
when that source/sink pair was already reachable. Those walks may include a
cycle; this is not exhaustive simple-path enumeration. A passing regression
gate does not erase existing candidate risks; `candidate_decision` reports them.

JSONL traces contain actual supplied events with ID, timestamp, exact edge and
endpoints, concrete scope, optional context/approvals and declared outcome.
The auditor independently checks activation, endpoint consistency, source,
target and edge scopes, denied scopes and forbidden zone policy. It preserves
event context and separates supplied outcomes from computed decisions. A trace
does not attest that an action actually occurred or replace full graph analysis.

JSON exports preserve complete reports. CSV exports actual finding witnesses and
guards spreadsheet formula prefixes. GraphML preserves readable labels plus
complete typed JSON properties, including TTL, approvals, context and cost.
GraphML imports accept this lossless metadata contract, validate XML endpoints
against typed IDs and refuse entity/document declarations. Generic GraphML
properties are not guessed. A source check reports raw SHA-256/BLAKE3 drift and
semantic normalized-graph equality separately.
