# Reproducible checks and short demo

There is no production sample database, canned result, generated default graph
or prerecorded AI answer. Tests construct explicit security-test topologies in
temporary directories and perform actual file, database, HTTP, CLI and browser
operations. Those declarations are not presented as observed production systems.

## Security scenario and mitigation

`tests/test_graph.py` and `tests/test_app.py` declare a low-trust entry agent
delegating to an internal worker. The worker can invoke a high-impact tool,
read a sensitive resource and write to an external sink. Two differently trusted
agents also reference the same shared memory resource.

The tests compute actual witnesses for the hidden entry→worker→tool authority
chain and the resource→worker→sink data route. They explicitly assert that READS
reverses for data flow. They ask the solver for an actual edge cut, evaluate
before/after findings, publish a pruned snapshot using its real plan digest,
and query the resulting graph to verify separation. The original source bytes
and snapshot remain unchanged.

The constrained-cut test makes the cheapest unconstrained cut break a required
operational route. The solver must find the more expensive preserving cut.
Other cases require it to report impossibility or an incomplete bounded search,
never claim an unverified optimum. Small directed graphs are checked against
exhaustive enumeration of actual edge-removal subsets, including reverse data
arcs and shared-memory gates.

## Run actual checks

```powershell
python -m pytest -q -m "not gpu and not browser"
$env:TRUST_GPU_TESTS = '1'
$env:TRUST_BROWSER_TESTS = '1'
python -m pytest -q
```

The GPU integration uses the actual configured CUDA runtime and local weights.
It asks about a concrete route, requires an available generated explanation and
checks full offload. It then changes the actual inference timeout to force a
real process interruption and verifies unavailable/blocked behavior. A separate
actual manifest mutation verifies pin failure before inference. No monkeypatch,
mock provider or injected model output is involved.

Chrome integration starts the actual installed browser in a disposable profile.
It verifies an empty initial state, imports an actual BOM/CRLF file through the
native file input, checks the file's actual digest, traces a route, runs graph
analysis, inspects a cut, previews/publishes removal, and examines real jobs.
It checks visible SVG geometry, snapshot evidence reset, local-only requests,
desktop/mobile overflow and actual screenshots. GPU compositing is disabled
for this browser test only; AI inference still uses the CUDA model separately.

SQLite/JSONL tests edit actual stored records, graph indexes, source bytes,
job results and chain entries. They verify mismatch detection, restart behavior,
source drift, policy inheritance and stale-plan rejection. Queued cancellation
is exercised while the actual engine lock is held, with no published effects.
No test bypasses an integrity refusal to make a positive result appear.

## Demo using your actual configuration

1. Start the app and import your real topology. Inspect its source digests and
   actual normalized graph. Expand a node to review its declared scopes.
2. Select a meaningful source and destination and trace authority and data flow.
   Compare the read-edge direction and exact witness IDs.
3. Analyze with the real GPU reviewer. Inspect deterministic findings, effective
   scopes, blast radius, inactive edges and the generated explanation/provenance.
4. Choose a real dangerous route. Inspect its verified cut and preservation of
   required workflows. Preview a removal plan and publish a separate snapshot.
5. Compare the original and pruned snapshots at the same context. Distinguish the
   regression result from any remaining candidate risks.
6. Check a concrete access scope and audit your actual recorded JSONL handoffs.
   Compare declared log outcomes against the app's computed decisions.
7. Verify all stored records. Export actual findings or the lossless GraphML.
   Stop the GPU when finished.

Measured counts, path distributions and latency are produced by actual runs,
not an estimator or seeded dashboard. Read the [validation record](validation.md)
for the checks actually completed in this workspace.
