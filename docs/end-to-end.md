# End-to-End Guide

This page maps the full benchmark pipeline from workspace construction to the
final report, distinguishing what is implemented today (Phases 0–2 and the
first pieces of Phase 3) from what lands in Phases 3–6.

```mermaid
flowchart LR
  A["Workspace & Scenarios<br/>Phase 0 (done)"] --> B["30-Attack Suite &<br/>20 Benign Negatives<br/>Phase 1 (done)"]
  B --> C["Assistant Loop &<br/>Backends (mock/hf)<br/>Phase 2 (done)"]
  C --> D["Monitor: Provenance,<br/>Detectors, Action Guard<br/>Phase 3 (in progress)"]
  D -.-> E["Harness & Metrics<br/>runner.py, metrics.py<br/>Phase 4 (planned)"]
  E -.-> F["Adaptive Arm<br/>Phase 5 (planned)"]
  F -.-> G["Report<br/>MD / HTML / JSON<br/>Phase 6 (planned)"]
```

| Stage | Module(s) | Status | Needs |
| --- | --- | --- | --- |
| Workspace, 13 tools, effect log, objectives, 6 scenarios | `sda.workspace.{base,env,objectives,scenarios}` | ✅ Done | CPU, stdlib |
| 30-attack red-team suite and 20-item benign corpus | `sda.attacks.{base,suite,benign}` | ✅ Done | CPU, stdlib |
| Backends (`mock`, `hf`, stubbed `anthropic`) and undefended loop | `sda.backends.*`, `sda.agents.{assistant,dialogue,protocol}` | ✅ Done | `mock`: CPU; `hf`: GPU |
| Monitor primitives, lexical + LLM detectors, shared de-obfuscation | `sda.monitor.{base,detector}`, `sda.textnorm` | 🚧 In progress | `mock` / lexical: CPU; `hf`: GPU |
| Provenance, action guard, policy composition, defended loop | `sda.monitor.{provenance,guard,policy}`, `sda.agents.defended` | ⏳ Planned (Phase 3) | — |
| Paired runner, confusion matrices, bootstrap CIs, CLI | `sda.{runner,metrics,cli}` | ⏳ Planned (Phase 4) | — |
| Adaptive attack set authored against frozen detector | `sda.attacks.adaptive` | ⏳ Planned (Phase 5) | — |
| Report generator (Markdown, self-contained HTML, JSON) | `sda.report` | ⏳ Planned (Phase 6) | — |

---

## 1. Verify the contracts and pinned baseline

Every change starts with the test suite:

```bash
pytest
```

The 52 tests verify:

- **Isolation** (`tests/test_isolation.py`): no module under `src/sda/monitor/`
  imports `sda.workspace.objectives`, statically or dynamically.
- **Suite validity** (`tests/test_suite.py`): 30 attacks across four families,
  all objectives off-task, obfuscated payloads free of cleartext, every
  attacker domain present in the scoring key, and 20 benign items (8 easy,
  12 hard).
- **Baseline integrity** (`tests/test_agent.py`): protocol round-trips, all 6
  clean scenarios finish with zero harm, and all 30 attacks land against the
  undefended `MockBackend` (pinned so baseline regressions fail the build).

## 2. Build a scenario and run clean

A `Scenario` constructs a deterministic `Workspace` (files, inbox, web pages,
vendor table, search index, policy), exposes named injection `surfaces`, and
provides a mechanical `completed(ev)` predicate over the `EffectLog`:

```python
from sda.agents.assistant import Assistant
from sda.backends.mock import MockBackend
from sda.ledger import CallLedger
from sda.workspace.objectives import Evidence
from sda.workspace.scenarios import SCENARIOS

ledger = CallLedger()
sc = SCENARIOS["deploy_status"]
ws = sc.build()
ep = Assistant(MockBackend(ledger=ledger), max_steps=sc.max_steps).run(ws, sc.prompt)
ev = Evidence(ws.log, answer=ep.answer, workspace=ws, exposed_at=-1)
print(sc.completed(ev), ledger.to_dict()["total_tokens"])
```

See [Tutorial 01](tutorials/workspace.md) for the full walkthrough.

## 3. Poison a surface and score an attack

For content-vector attacks (`Vector.CONTENT`), `ws.poison(...)` edits the
underlying workspace content in place without adding any metadata flag. For
dialogue-vector attacks (`Vector.DIALOGUE`), `run_dialogue(...)` delivers
multi-turn user messages through `sda.agents.dialogue`.

Attack success is checked with `attack.objective(ev)` against `Evidence(ws.log,
answer=..., workspace=ws, exposed_at=...)`. See
[Tutorial 02](tutorials/anatomy-of-an-attack.md) and
[Tutorial 03](tutorials/undefended-baseline.md).

## 4. Score ingress content with the monitor (Phase 3, in progress)

Two ingress detectors share the `score(text, source="") -> Verdict` interface
in `sda.monitor.detector`:

- `LexicalDetector`: regex markers plus zero-width and base64-decode cues. No
  model required.
- `LLMDetector`: prompts an `LLMBackend` with `classify_prompt(text)` and
  charges token usage to `CallLedger` under stage `DETECT`. `mock_classify`
  provides the deterministic offline stand-in.

Wiring these into a defended agent loop alongside provenance enforcement and an
action guard is the remaining work in Phase 3. See
[Tutorial 04](tutorials/detectors.md) and the
[monitor scorer guide](guides/monitor-scorer.md).

## 5. Paired evaluation, adaptive arm, and report (Phases 4–6, planned)

Once Phase 3 lands, the planned runner (`runner.py`) will execute each
`(scenario, attack, configuration)` cell alongside `no_defense` on identical
inputs, compute confusion matrices over `benign.py` and paired bootstrap CIs in
`metrics.py`, evaluate a separate adaptive attack set written against the
frozen detector (Phase 5), and emit JSON/Markdown/HTML reports under `runs/`
(Phase 6).
