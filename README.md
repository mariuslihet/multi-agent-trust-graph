# Multi-Agent Trust Graph

A local application for finding dangerous delegation, transitive capability
access, shared-memory crossings and sensitive data routes in multi-agent systems.
It combines deterministic graph algorithms, an enforced policy baseline, durable
evidence and a real local CUDA model. The interface is black and white, with no
logos, external fonts, CDNs, seeded topologies or invented metrics.

## Start

Use Python 3.11. The supplied offline dependencies support Windows x64 CPython
3.11; another environment needs its compatible `blake3` and `PyYAML` packages.
No package installation or model download happens when the app runs.

```powershell
.\run.ps1 serve --listen-port 8791
```

Open [the local app](http://127.0.0.1:8791/). Import your actual JSON, YAML or
Trust Graph GraphML file. Explore its relationships, trace authority or data
flow, run analysis, inspect exact witnesses, and preview a minimum edge cut.
Removal creates a new snapshot; it never overwrites the original file.

The app starts with **no topology or results**. A topology is your declaration
of configured relationships, not automatically verified runtime access.
Use the JSONL trace auditor to check actual recorded handoffs separately.

If your Python command differs, create an ignored `local-settings.json`
containing a `python` field pointing to your actual Python executable. Or run:

```powershell
python launch.py --help
python launch.py serve --listen-port 8791
```

## Real GPU answers

Provide an ignored `local-gpu.json` pinning the local `llama-cuda` runtime,
all adjacent runtime DLLs and every model shard. The app verifies the actual
SHA-256 digests before loading. See [GPU setup](docs/gpu.md).

Every AI explanation comes from that actual model. Full layer offload must be
confirmed in the CUDA runtime log. There is no CPU model fallback or replacement
answer. Missing pins, invalid output, timeouts and insufficient model context
produce an explicit unavailable result. Deterministic graph blocks always win.
Graph algorithms, hashing, storage and the web server use ordinary host compute;
the GPU requirement applies to AI inference.

## Core workflows

Commands below use the running app. `--port` sends authenticated requests to its
single state owner. Do not combine it with global `--data` or `--manifest`.

```powershell
.\run.ps1 schema topology
.\run.ps1 capabilities --port 8791
.\run.ps1 ingest "<your-topology.json>" --port 8791
.\run.ps1 list --port 8791
.\run.ps1 analyze <snapshot-id> --review --port 8791
.\run.ps1 path <snapshot-id> <source-id> <target-id> --mode data --port 8791
.\run.ps1 cut <snapshot-id> <source-id> <target-id> --mode authority --port 8791
.\run.ps1 gate <baseline-id> <candidate-id> --port 8791
.\run.ps1 authorize <snapshot-id> <agent-id> <target-id> <concrete-scope> --port 8791
.\run.ps1 trace <snapshot-id> "<your-actual-events.jsonl>" --port 8791
.\run.ps1 source-check <snapshot-id> "<your-original-topology.json>" --port 8791
.\run.ps1 verify --port 8791
.\run.ps1 gpu-stop --port 8791
```

Blocked analysis, regression, access, source drift or trace checks exit **2**.
Inspection commands can read a blocked report without treating it as command
failure. `gate` checks regressions; its output separately reports the candidate's
full-policy result, which may remain blocked by existing risks.

Without `--port`, commands use the default local state or a separate directory
selected with `--data` **before the command**. Close the owning server before
opening that same state directly. State leases prevent two independent owners.

Additional capabilities include atomic topology revision plans, source digest
checks, explicit operator policy revisions, required-route-preserving cuts,
bounded simple-path exploration, directed chokepoints, blast radius, capability
matrices, scope amplification checks, temporal/context slicing, immutable
reports, cancellable jobs, and JSON/CSV/GraphML export.

The extended [core workflows](docs/core-workflows.md) add exact temporal sweeps,
scenario matrices, reusable graph contracts, multi-route containment, scope
attenuation, node quarantine, failure/resilience analysis, explicit snapshot
composition, mandatory-mediator and toxic-capability policies, prospective
operator-policy plans, batch authorization, scope-level regression, denial
frontiers, causal handoff auditing, evidence-derived usage inventories and
outcome reconciliation, portable offline-verifiable evidence bundles, and real
GPU interpretation of verified reports. These are CLI/API/engine
capabilities; dashboard assets remain unchanged.

The [advanced core workflows](docs/advanced-workflows.md) add three-way merges,
lifetime/control hardening, concrete access regression and permission windows,
contract suites, enforced capability destination boundaries, policy diagnostics,
coalition/component/zone analysis, correlated failures, assertion withdrawal,
recorded-event replay/comparison and full-policy gating, session reuse checks, finding history,
transitive lineage and deterministic analysis re-execution. A read-only catalog
also finds actual completed subreports after interrupted composite work. These
add 22 commands and 21 durable operations. The [operational core workflows](docs/operational-workflows.md)
add another 20 commands and tasks: one-use authorization permits, resumable check
sequences, foreign evidence intake/adoption, lossless typed topology tables,
enforced grant controls and target-specific separation of duties, context
comparisons, finding-impact analysis, graph subset plans and hardening-plan
composition. The [snapshot lifecycle workflows](docs/lifecycle-workflows.md)
add audited snapshot names, reviewed promotions, captured reference inventories,
drift checks, exact source-file refreshes, reusable event requirements, evidence
windows/conflict inspection, weighted node containment, scoped reachability
budgets, plan calculation verification, and access/contract/context/comparison
checks on unpublished plans. The totals are **119 commands, 100 durable task
types and 27 input schemas**. Previewed plans require explicit publication with
their actual digest.

## Verify the implementation

```powershell
python -m pytest -q -m "not gpu and not browser"
$env:TRUST_GPU_TESTS = '1'
$env:TRUST_BROWSER_TESTS = '1'
python -m pytest -q
```

Tests use real temporary files, SQLite, HTTP, command-line processes and installed
Chrome. GPU tests load the pinned model, receive a real answer, induce a real
timeout and reject an actual bad digest. Explicit adversarial test topologies
are test inputs, never production observations. No model or browser mocks are
used. The application does not load test data into the working dashboard.

Read the [data format and algorithms](docs/data-and-algorithms.md),
[interfaces](docs/interfaces.md), [threat model](docs/threat-model.md),
[reproducible verification and demo](docs/verification.md), and
[validation record](docs/validation.md).
