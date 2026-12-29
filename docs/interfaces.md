# CLI and local API

The [extended core workflow reference](core-workflows.md) documents additional
named task operations, input contracts and their exact limits. They use the
same authenticated `/api/task`, report/export, cancellation and client interfaces
as the original engine. `verify-bundle` performs standalone offline verification.

Run `python launch.py --help` or `<command> --help` for exact arguments.
All live commands use `--port 8791`. Direct commands take global `--data` and
`--manifest` before the command. Do not mix direct state arguments with a live
port. `schema` prints the input contract without opening state.

| Command | Purpose |
| --- | --- |
| `serve --listen-port <port>` | Start the loopback web application |
| `schema topology\|policy\|trace-event` | Export a machine-readable input contract |
| `ingest <file>` | Import actual JSON/YAML/Trust Graph GraphML bytes |
| `list` | List the most recent 100 snapshots |
| `show <id>` | Read a verified snapshot or report |
| `analyze <snapshot> [--review] [--question <text>] [--finding-key <key>]` | Deterministic analysis and optional actual GPU answer |
| `path <snapshot> <from> <to> [--mode authority\|data\|delegation]` | Exact shortest route and directed chokepoints |
| `path … --all-paths [--hops <n>] [--limit <n>]` | Bounded simple-path exploration |
| `cut <snapshot> <from> <to> [--mode …] [--protect <edge>]` | Verified minimum-cost cut with operational-route constraints |
| `removal-plan <snapshot> --edge <id> [--edge <id>]` | Compute actual before/after risks and a bound publication plan |
| `apply-removal <plan> --expected-sha256 <digest>` | Publish a separate pruned snapshot |
| `revision-plan <snapshot> <operations-file>` | Validate and analyze atomic topology edits |
| `apply-revision <plan> --expected-sha256 <digest>` | Publish a separately versioned topology |
| `diff <baseline> <candidate>` / `gate <baseline> <candidate>` | Exact-context graph regression check |
| `authorize <snapshot> <from> <to> <scope> [--review]` | Fail-closed modeled scope authorization |
| `trace <snapshot> <jsonl-file>` | Independently audit supplied recorded handoffs |
| `source-check <snapshot> <file>` | Compare actual raw and semantic source digests |
| `operator-policy` | Inspect the enforced policy revision |
| `policy-set <file> --expected-revision <n>` | Explicitly replace the operator baseline |
| `export <id> --format json\|csv\|graphml [--output <new-file>]` | Export actual verified data; never overwrite an existing output |
| `verify` | Verify records, indexed graph/source data, jobs, SQLite and audit |
| `status` | Read actual state and GPU provenance |
| `capabilities` | Discover registered worker operations and accepted named inputs |
| `records [--kind <type>] [--snapshot <id>] [--after <cursor>] [--watermark <cursor>] [--limit <n>]` | Page through actual verified record headers, including completed composite subreports |
| `gpu-start` / `gpu-stop` | Load verified full CUDA layers / unload this app's model |
| `jobs` / `job <id>` / `cancel <id>` | Inspect or cancel actual work |

Temporal/query operations take `--at <ISO-8601>`, repeatable `--approval <id>`
and `--context key=value`. Policies use `--policy <actual-json-or-yaml-file>`.
Every reported analysis preserves normalized effective policy and evaluation
context. Expiration is exclusive. A historical authorization is an as-of check,
not permission to execute now.

## Policy and precedence

The operator baseline survives restarts and has a revision and hash. Per-request
policies combine by minimum delegation/sensitivity thresholds, maximum entry-tier
coverage, union of forbidden crossings/denied scopes/required paths, stricter
blocking severity and logical OR for required GPU review. Bounds still apply.
Baseline replacement is an explicit trusted-operator operation, not an action
available to the model. Plans become stale after any baseline revision change.

Policy fields: integer version 1; `max_delegation_hops` (1–16),
`min_entry_tier` (0–3), `sensitive_threshold` (1–3), `forbidden_crossings`
(zone-ID pairs), `denied_scopes`, `required_paths` (authority node-ID pairs),
`block_severity` and `require_gpu`. Unknown fields/zones are refused. Optional
request fields inherit the documented default policy before restrictive merging.

Optional `route_rules` enforce prohibited routes or mandatory mediation on every
scoped route. Optional `scope_combinations` prohibit selected actors from
reaching a declared combination of capabilities. Their IDs cannot be replaced
by weaker request-policy definitions. See the [complete rule contracts](core-workflows.md#enforced-route-and-capability-policies).

Optional `edge_requirements` enforce declared grant controls and lifetimes.
Optional `capability_combinations` prohibit target-specific capability sets.
These use the same restrictive ID merge and normal policy enforcement; see the
[operational contracts](operational-workflows.md).

Optional `trust_budgets` restrict distinct reachable target counts by actor and
concrete scope. These use the same restrictive baseline merge and normal graph
authorization gate. See the [lifecycle contracts](lifecycle-workflows.md).

Any deterministic finding at/above the effective severity threshold blocks.
A GPU `BLOCK` recommendation can add a block; a model recommendation cannot
remove a deterministic block. When GPU review is required, unavailable inference
blocks. When it is optional, graph results remain explicit and the missing AI
answer remains unavailable; no narrative substitute is returned.

Analysis, regression, authorization, trace and source-check commands exit 2 on a
negative gate. Invalid input also exits 2 with a code. Read-only inspection of a
previously blocked result exits normally. Regression `PASS` specifically means
no newly detected risk at the configured threshold; inspect `candidate_decision`
for the candidate's full policy evaluation.

## Local HTTP

The service binds only `127.0.0.1`. Start a session with `GET /api/session` and
use its token in `X-Trust-Token`. Exact Host and Origin checks apply. No CORS
permission is granted. POST requires `application/json`, a fixed content length
and no transfer encoding; request size is bounded. Files are uploaded by content,
not opened from a browser-supplied host filesystem path. Native file uploads use
`content_base64` to preserve exact bytes, including BOM and CRLF. Pasted input
can use `text`. Policy, trace and source-check routes accept the same byte form.

| Method / route | Data / result |
| --- | --- |
| `GET /api/status` | Actual GPU, counts, audit and recent job metadata |
| `GET /api/capabilities` | Actual registered task names, inputs and evaluation-context fields |
| `GET /api/records` | Verified record-header pages; optional kind/direct-snapshot/cursor/watermark/limit filters |
| `GET /api/snapshots` | Recent snapshots plus actual total/limit |
| `GET /api/snapshot?id=…` | Verified normalized topology/source receipt |
| `GET /api/report?id=…` | Verified immutable report |
| `GET /api/operator-policy` | Enforced policy and current revision |
| `GET /api/verify` | Full stored-record integrity result |
| `GET /api/jobs`, `/api/job?id=…` | Actual jobs/results |
| `GET /api/export?id=…&format=…` | Download actual JSON/CSV/GraphML |
| `POST /api/ingest` | `{filename,text}` or `{filename,content_base64}` actual topology |
| `POST /api/policy` | `{filename,text}` validate/store a policy for selection |
| `POST /api/policy-set` | `{policy,expected_revision}` activate a baseline |
| `POST /api/trace` | `{snapshot,filename,text,policy?}` actual JSONL events |
| `POST /api/source-check` | `{snapshot,filename,text}` actual file comparison |
| `POST /api/task` | `{operation,input}` submit real durable work |
| `POST /api/bundle-intake` | `{filename,content_base64,expected_head?}` submit verified foreign evidence intake; dedicated 28 MiB JSON limit |
| `POST /api/cancel` | `{id}` cancel a job |
| `POST /api/gpu-stop` | `{}` immediately stop this app's model and cancel pending model work |

Base task operations: `analyze`, `diff`, `authorize`, `path`, `cut`, `removal-plan`,
`apply-removal`, `revision-plan`, `apply-revision`, `gpu-start`, `gpu-stop`.
The [extended core workflows](core-workflows.md) add 23 task types for assessment,
containment, policies, access evidence and investigation. The [advanced workflows](advanced-workflows.md)
add another 21 for merging, hardening, policy diagnostics and deeper evidence.
The [operational workflows](operational-workflows.md) add 20 for permits,
resumable checks, evidence reuse, table interchange and additional policy/plan
analysis. The [lifecycle workflows](lifecycle-workflows.md) add 25 further tasks
for snapshot versioning, reviewed promotions, event requirements, node containment,
source refresh and unpublished-plan checks. Discover all 100 from
`GET /api/capabilities` or `Client.capabilities()`; discovery reflects the running
backend rather than a static list.
Inputs use the same named arguments as the application service, with `snapshot`,
`baseline`, `candidate`, `source`, `target`, `policy`, `at`, `approvals`,
`context` and operation-specific fields. Plan publication uses `plan` and
`expected_sha256`. Revision planning uses an `operations` list. GPU tasks take
an empty input object. Analysis supports `review`, `question` and `finding_key`.

One worker has an eight-slot waiting queue and a 240-second work budget. Model
inference has its own shorter timeout. Queued work stays queued while waiting
for the engine lock. Queued cancellation prevents dispatch; running cancellation
can stop inference and never implies rollback of already committed records.
Jobs left queued/running across restart become `INTERRUPTED`. No execution,
review or publication is automatically replayed.

The normal client/UI GPU stop uses the immediate `/api/gpu-stop` route. It cancels
pending/running model work, propagates cancellation through composite reviews
and unloads this app's GPU process without waiting behind the work queue.

The standard-library `trustgraph.client.Client` implements authenticated requests,
GET queries and actual task completion polling. It uses no proxy or external API.
After a wait timeout, inspect the existing job rather than blindly resubmitting.
