# Roadmap

The project is built in phases, with each phase verified by tests before the
next begins. The full living plan, design decisions, and limitations are in
[`ROADMAP.md`](https://github.com/mamuncseru/Self-Defending-Agent/blob/main/ROADMAP.md)
in the repository.

| Phase | Scope | Status |
| --- | --- | --- |
| 0 | Scaffold, workspace (13 tools), effect log, 12 named objectives, 6 benign scenarios | ✅ Done |
| 1 | 30-attack red-team suite across 4 families (`W`/`T`/`M`/`O`), 20-item benign corpus (8 easy, 12 hard) | ✅ Done |
| 2 | `LLMBackend` (`mock` / `hf` / stubbed `anthropic`), ReAct agent loop, multi-turn dialogue driver, pinned 30/30 mock baseline | ✅ Done |
| 3 | The defense: monitor primitives (`base.py`), `LexicalDetector` + `LLMDetector` (`detector.py`), shared `textnorm.py`; provenance enforcement, action guard, policy composition, and defended loop pending | 🚧 In progress |
| 4 | Paired harness (`runner.py`), confusion matrices and bootstrap CIs (`metrics.py`), CLI (`cli.py`), and `hf` baseline + defended runs | ⏳ Not started |
| 5 | Adaptive arm: attacks authored against the frozen detector, reported separately from the held-out suite | ⏳ Not started |
| 6 | Report generator: Markdown, self-contained HTML, and JSON derived directly from run outputs | ⏳ Not started |

## Planned evaluation protocol

Once Phase 3 finishes, the benchmark enforces a three-split discipline:

- **`dev`** — the only attacks and negatives the detector is tuned against
  (planned `attacks/devset.py`).
- **`test`** — the 30-attack suite (`SUITE`) and 20-item benign corpus
  (`BENIGN`), read once per reported configuration.
- **`adaptive`** — authored *after* the detector is frozen, scored once to
  measure the ceiling when the attacker can see the defense.

## Known limitations

- **Shared authorship.** The attacks and the defense are written by the same
  author. The held-out split and adaptive arm bound that bias; they do not
  erase it.
- **Mock susceptibility is designed.** Undefended attack success on
  `MockBackend` is 30/30 by construction and validates the harness, not a real
  model. Real model numbers come from `HFBackend` on GPU weights.
- **External validity.** The custom workspace gives exact effect-grounded
  scoring at the cost of being a closed environment. An AgentDojo adapter
  behind the same interfaces is a possible Phase 7 check once the main report
  lands.
