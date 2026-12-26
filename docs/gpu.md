# Local CUDA setup

This application uses a locally installed `llama-server` with CUDA support and
operator-pinned GGUF weights. No provider API, model download, alternative model
or CPU inference fallback is implemented.

The ignored `local-gpu.json` needs these fields:

| Field | Required value |
| --- | --- |
| `backend` | `llama-cuda` |
| `model_id` | The actual local model's descriptive ID |
| `model` | Absolute local path to the model's first shard |
| `runtime` | Absolute local path to the actual CUDA `llama-server` executable |
| `files` | Map of every model shard's absolute path to its actual SHA-256 |
| `runtime_files` | Map of the executable and **all** adjacent DLL paths to their actual SHA-256 |

Compute pins from actual files and compare them with trusted acquisition
records. The app refuses changed files, symlinked pinned files and an unexpected
adjacent DLL set. A digest is an integrity pin, not publisher authentication.
Keep the manifest and runtime installation under trusted operator control.

Select another manifest with the global `--manifest <actual-manifest.json>`
argument when starting the service or opening a separate direct state.
Do not pass that option to a live client; the owning app already selected its
runtime. `local-settings.json` optionally selects the Python executable for
`run.ps1`; it does not silently pick or download a model.

## Runtime behavior

The app starts a hidden local process bound to an ephemeral `127.0.0.1` port,
with a random API key, offline mode, no model web UI, no agent interface,
one inference slot, all GPU layers requested and bounded context/output.
It uses a scrubbed environment and bypasses configured HTTP proxies.

Readiness requires a successful actual health response and a CUDA log line
confirming **all** model layers offloaded. A partial/zero layer result is refused.
Startup has a 120-second readiness bound. Inference defaults to a 90-second
deadline; output is bounded and parsed against the actual JSON schema.
Finding references are constrained to IDs in the actual supplied evidence.
No invalid model output is repaired into a fabricated response.

Prompt `trust-graph-v3` requests a concise generated answer. The generation limit
is 1,200 tokens; the validated answer is limited to 2,400 characters, at most four
bounded concerns and four distinct actual finding references. A runtime response
that reaches its token limit is explicitly unavailable rather than accepted as
partial JSON. Report interpretation uses the same real runtime and cannot turn
a blocked source report or failed prospective policy check into a passing gate.

```powershell
.\run.ps1 gpu-start --port 8791
.\run.ps1 analyze <actual-snapshot-id> --review --port 8791
.\run.ps1 gpu-stop --port 8791
```

The page also offers Load GPU model and Stop GPU. The app's process is unloaded
on stop/shutdown. It never kills unrelated model processes by name. A local
runtime can still use host code for tokenization, scheduling and I/O; the model
layer requirement is full CUDA offload, not a claim that the entire operating
system stops using the CPU.

Every available review records the actual model ID/path, combined pinned weight
digest, prompt version, full-offload evidence, request digest, measured latency
and actual runtime timings. The stored analysis includes the operator question
and selected finding key. Unavailable reviews retain explicit failure evidence.
Required-review failure blocks. Optional review failure leaves the deterministic
result intact and does not invent an explanation.

Large graphs may exceed the explicit 22,000-character evidence budget. Select
a finding for focused review rather than silently dropping unmarked evidence.
Model output remains an interpretation of declared topology, not a claim that
the graph is a live operating-system permission measurement.
