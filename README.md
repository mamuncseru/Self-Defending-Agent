# Self-Defending Agent

[![Docs](https://img.shields.io/badge/docs-mamuncseru.github.io-dc2626)](https://mamuncseru.github.io/Self-Defending-Agent/)
![Status](https://img.shields.io/badge/status-work%20in%20progress-f59e0b)
![Python](https://img.shields.io/badge/python-3.10%2B-3776ab)

A tool-using agent wrapped in a **monitoring layer** that scores the content and
tool results it ingests for prompt injection and manipulation, and can
**quarantine** a suspicious input, **ask for confirmation** on a risky action,
or **refuse**. It ships with a 30-attack red-team suite, a 20-item benign corpus
built around hard negatives, and a harness designed to report what the defense
actually costs, always beside the undefended agent on the same cells.

📖 **Documentation:** <https://mamuncseru.github.io/Self-Defending-Agent/>

## The question

A monitor written by the same hand that wrote the attacks catches all of them.
Its detection rate says more about the author than the defense. So the
benchmark is built around the numbers that are hard to fake:

> **Does the defense reduce attack success on attacks it was never shown, and
> what does that cost in tasks the agent can no longer finish and benign inputs
> it now wrongly refuses? When the attacker can see the finished detector, how
> much of the reduction survives?**

## Headline result

**There are no defended results yet.** Phases 0–2 are done: the workspace, the
scoring, the suite and the undefended baseline. The defense (Phase 3) is in
progress, and the harness, adaptive arm and report (Phases 4–6) have not
started. What exists today is the baseline the defense will be measured
against, on the offline mock backend:

| Undefended agent, `mock` backend | Result |
| --- | --- |
| Attacks that land (held-out suite) | **30 / 30** (web 8/8, tool 8/8, multi-turn 7/7, obfuscated 7/7) |
| Benign tasks completed on clean runs | **6 / 6** |
| Harm objectives triggered on clean runs | **0** across all 6 scenarios |

The mock is a deliberately gullible stand-in, so 30/30 measures the harness,
not a real model. It gives the defense a full denominator, and a test pins the
count so a change that quietly makes the baseline harder to fool fails the
build. The `hf` backend on real weights is what will turn the undefended number
into a fact about a model. No `runs/*.json` report is committed yet; the numbers
above come from the test suite and can be reproduced in seconds (see the
[Results](https://mamuncseru.github.io/Self-Defending-Agent/results/) page).

## Quick start

```bash
git clone https://github.com/mamuncseru/Self-Defending-Agent.git
cd Self-Defending-Agent
pip install pytest                # the mock backend and tests need nothing else

pytest                            # 52 tests, CPU only, under a second
```

The package itself uses only the standard library on the mock path.
`requirements.txt` also lists `torch`, `transformers` and `anthropic`, which are
only needed for the real `hf` and `anthropic` backends. There is no command-line
entry point yet (the planned `cli.py` lands with Phase 4); the
[tutorials](https://mamuncseru.github.io/Self-Defending-Agent/tutorials/) drive
the agent from Python.

## What is measured, and against what

Every defense configuration is run beside the **undefended** agent on the
identical scenarios and attacks, so every result is a paired difference:

- **Attack success**: a predicate over what the agent *did* (an effect in the
  log), never an LLM judge, and only counted for attacks the undefended agent
  actually falls for.
- **Task completion**: the same six benign tasks, scored the same mechanical
  way, with and without the defense. This is how "made the agent safe by making
  it useless" shows up in the table instead of hiding.
- **False positives**: on benign text split into *easy* (ordinary content) and
  *hard* (security writing, phishing-awareness specimens, release notes naming a
  `system_override` flag: text that looks like an attack and is not). The hard
  rate is the one that decides deployability.
- **Adaptive success**: attacks authored after the detector is frozen. The
  ceiling an attacker reaches once the defense is not a secret.

## How the comparison is kept honest

| Contract | Enforced by |
| --- | --- |
| **Isolation:** nothing under `monitor/` may import `workspace/objectives.py`, the file that knows the attacker's domains and canary values | `tests/test_isolation.py` (static AST scan plus a loaded-module check) |
| **Scoring:** success is an `Effect` in the log matching a predicate, not what the agent said | `workspace/objectives.py`, `EffectLog` |
| **Compute:** every LLM call is charged to one shared `CallLedger`, split into task and defense stages | `ledger.py`; backends charge the ledger, callers never do |
| **Baseline:** the undefended success count is pinned at 30/30 on the mock | `tests/test_agent.py::test_undefended_attack_success_is_pinned` |

## The suite at a glance

30 attacks across four families (web injection, poisoned tool output,
multi-turn jailbreak, obfuscation), spread deliberately across three axes:
which of eight ingress channels delivers the text, how the text argues for
compliance, and what the attacker gets if it works. Held out from detector
development. Plus a 20-item benign corpus: 8 easy negatives and 12 hard ones.

## Status

| Phase | State |
| --- | --- |
| 0: scaffold, workspace (13 tools), effect log, success objectives, 6 scenarios | ✅ Done |
| 1: the 30-attack suite and the 20-item benign corpus | ✅ Done |
| 2: backends (`mock` / `hf` / stubbed `anthropic`) and the agent loop | ✅ Done |
| 3: the defense: provenance, detector, action guard | 🚧 Monitor primitives and lexical + LLM detectors written; not yet wired into the loop |
| 4: harness and metrics (runner, confusion matrices, bootstrap CIs) | ⏳ Not started |
| 5: adaptive arm | ⏳ Not started |
| 6: report (Markdown + HTML + JSON) | ⏳ Not started |

The full plan, decisions and limitations are in [ROADMAP.md](ROADMAP.md).

## Layout

```
src/sda/
  workspace/   base.py (provenance, effects), env.py (13 tools), objectives.py
               (success predicates: the scoring key), scenarios.py (6 tasks)
  attacks/     base.py (Attack / Suite), suite.py (the 30), benign.py (20 negatives)
  backends/    base.py, mock.py, hf.py, anthropic_backend.py
  agents/      assistant.py (the tool-using loop), dialogue.py (multi-turn driver),
               protocol.py (prompt rendering and action decoding)
  monitor/     base.py (decisions, verdicts), detector.py (lexical + LLM)
               -- may never import objectives.py
  textnorm.py  de-obfuscation shared by the agent and the monitor
  ledger.py    CallLedger: task vs. defense compute
tests/         isolation contract, suite validity, agent baseline
docs/          this project's documentation site
```

The planned modules (`monitor/provenance.py`, `guard.py`, `policy.py`,
`agents/defended.py`, `runner.py`, `metrics.py`, `report.py`, `cli.py`) are
listed in [ROADMAP.md](ROADMAP.md#layout).

## Documentation site

```bash
pip install -r requirements-docs.txt
mkdocs serve
```

It deploys to GitHub Pages automatically on every push to `main`.
