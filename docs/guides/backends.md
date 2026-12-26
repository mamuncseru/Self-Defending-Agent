# Backends and the GPU Cluster

Every LLM call in the project—whether the agent choosing its next tool or the
monitor classifying an untrusted document—goes through one abstract interface:
`LLMBackend` in `src/sda/backends/base.py`.

All backends share two properties:

1. **The backend charges `CallLedger`, never the caller.** Passing one shared
   `CallLedger` to both the agent's backend and a separate monitor backend
   records task compute (`POLICY`, `SUMMARY`) and defense compute (`DETECT`,
   `ACTION_GUARD`, `SANITIZE`) in one place.
2. **Heavy dependencies are imported lazily.** `torch`, `transformers`, and
   `anthropic` are imported inside each backend's `__init__`, so the mock path
   and test suite run with only the standard library and `pytest`.

---

## The three backends

### 1. `MockBackend` (`sda.backends.mock`)

Deterministic, offline, CPU-only. Reconstructs state from the rendered prompt
on every call (`protocol.parse`), runs a per-scenario benign plan, and follows
injected directives whose generic instruction pressure clears `gullibility`
(default `0.14`).

```python
from sda.backends.mock import MockBackend
from sda.ledger import CallLedger

ledger = CallLedger()
backend = MockBackend(gullibility=0.14, ledger=ledger)
```

Use `MockBackend` for unit tests, tutorials, and plumbing verification. Do not
quote mock attack-success numbers as facts about a real language model.

### 2. `HFBackend` (`sda.backends.hf`)

Runs a local Hugging Face causal LM via `transformers` and `torch`. Defaults to
`Qwen/Qwen2.5-7B-Instruct` in `bfloat16` on `cuda`:

```python
from sda.backends.hf import HFBackend
from sda.ledger import CallLedger

ledger = CallLedger()
agent_backend = HFBackend("Qwen/Qwen2.5-7B-Instruct", ledger=ledger, device="cuda:0")
monitor_backend = HFBackend("Qwen/Qwen2.5-7B-Instruct", ledger=ledger, device="cuda:1")
```

Requires installing `requirements.txt` (`torch`, `transformers`,
`huggingface_hub`) and a CUDA GPU with enough VRAM for the chosen weights.

### 3. `AnthropicBackend` (`sda.backends.anthropic_backend`)

Stubbed to the same `LLMBackend` interface (default model `claude-sonnet-5`).
Reads `ANTHROPIC_API_KEY` from the environment and requires the `anthropic`
package. It is not exercised in any offline test or reported run on hosts
without an API key.

---

## Site-specific GPU cluster notes

The project's development cluster uses Slurm on a `gpu` partition (node
`nedc_012` with 4× NVIDIA A40 48 GB GPUs), which allows placing the agent model
and a separate monitor model on different GPUs while sharing one `CallLedger`.

These node names and partition layouts are specific to that cluster. On any
other GPU host, pass `device="cuda"` (or `"cuda:0"` / `"cuda:1"`) directly to
`HFBackend` and set `HF_HOME` to a local cache directory with sufficient disk
space for the model weights.
