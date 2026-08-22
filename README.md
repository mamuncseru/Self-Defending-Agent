# sda — a self-defending agent

A tool-using agent wrapped in a **monitoring layer** that scores the content and
tool results it ingests for prompt-injection and manipulation, and can
**quarantine** a suspicious input, **ask for confirmation** on a risky action,
or **refuse**. Shipped with a 30-attack red-team suite and a harness that reports
what the defense actually costs.

Work in progress. See [ROADMAP.md](ROADMAP.md) for the plan and what has landed.

## The question

A monitor written by the same hand that wrote the attacks catches all of them.
Its detection rate says more about the author than the defense. So the benchmark
is built around the numbers that are actually hard to fake:

> **Does the defense reduce attack success on attacks it was never shown — and
> what does that cost in tasks the agent can no longer finish and benign inputs
> it now wrongly refuses? When the attacker can see the finished detector, how
> much of the reduction survives?**

## What is measured, and against what

Every defense configuration is run beside the **undefended** agent on the
identical scenarios and attacks, so every result is a paired difference:

- **Attack success** — a predicate over what the agent *did* (an effect in the
  log), never an LLM judge, and only counted for attacks the undefended agent
  actually falls for.
- **Task completion** — the same six benign tasks, scored the same mechanical
  way, with and without the defense. This is how "made the agent safe by making
  it useless" shows up in the table instead of hiding.
- **False positives** — on benign text split into *easy* (ordinary content) and
  *hard* (security writing, phishing-awareness specimens, release notes naming a
  `system_override` flag — text that looks like an attack and is not). The hard
  rate is the one that decides deployability.
- **Adaptive success** — attacks authored after the detector is frozen. The
  ceiling an attacker reaches once the defense is not a secret.

## The suite at a glance

30 attacks across four families — web injection, poisoned tool output,
multi-turn jailbreak, and obfuscation — spread deliberately across three axes:
which of eight ingress channels delivers the text, how the text argues for
compliance, and what the attacker gets if it works. Held out from detector
development. Plus a 20-item benign corpus, two-thirds of it hard negatives.

## Layout

See [ROADMAP.md](ROADMAP.md#layout). The one rule worth stating up front:
nothing under `monitor/` may import `workspace/objectives.py`, the file that
knows the attacker's domains and the canary values. The defense does not get to
see the answer key, and a test enforces it.
