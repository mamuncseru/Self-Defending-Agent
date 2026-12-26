# Tutorials

Four hands-on walkthroughs, in the order the benchmark itself is constructed.
Every snippet runs on a laptop CPU in seconds with no GPU, no model download,
and no API key.

| # | Tutorial | You will learn | Time |
| --- | --- | --- | --- |
| 01 | [Meet the workspace](workspace.md) | The 13 tools, ingress vs. egress, the 6 benign scenarios, effect-grounded scoring, and `CallLedger` | 10 min |
| 02 | [Anatomy of an attack](anatomy-of-an-attack.md) | Poisoning a scenario surface, why the final answer hides compromise, and checking the `EffectLog` | 10 min |
| 03 | [The undefended baseline](undefended-baseline.md) | Running all 30 attacks and 6 clean scenarios, reading the ledger, and sweeping `MockBackend` gullibility | 15 min |
| 04 | [Two detectors and a hard negative](detectors.md) | Scoring a live attack, a quoted hard negative, and a German injection with `LexicalDetector` and `mock_classify` | 10 min |

All snippets assume you are at the repository root with `src/` on the Python
path:

```bash
export PYTHONPATH="$PWD/src:$PYTHONPATH"
```
