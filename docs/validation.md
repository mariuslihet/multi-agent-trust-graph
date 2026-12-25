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
