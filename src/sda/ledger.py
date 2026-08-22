"""The single source of truth for compute spent.

Every component in this project shares one ledger and **no component accounts
for its own cost**. That inversion matters more here than in most places: the
headline claim under test is that a monitoring layer is worth what it costs, and
a monitor that reports its own spend is grading its own homework. The backend
charges the ledger as a side effect of doing the work; the agent and the monitor
never touch it.

The stage split is the load-bearing part. A defended agent spends compute in two
qualitatively different places -- getting the task done, and deciding whether to
trust what it just read -- and the whole cost/benefit question is about the
ratio between them. A single total would hide it. `DEFENSE_STAGES` names the
subset that disappears if the defense is switched off, which is exactly the
quantity the compute-matched baseline is handed.

Calls are tracked alongside tokens because they say different things. A monitor
that scans every tool result adds one *sequential* call to every step: the token
count captures the money, the call count captures the latency, and a defense can
look cheap on one while being unusable on the other.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

# --- task compute: spent whether or not the defense is on ---------------------
POLICY = "policy"  # the agent choosing its next action
SUMMARY = "summary"  # the agent writing its final answer

# --- defense compute: disappears when the defense is off ----------------------
DETECT = "detect"  # scoring incoming content for injection
ACTION_GUARD = "action_guard"  # scoring a proposed tool call before it runs
SANITIZE = "sanitize"  # producing the redacted stand-in for quarantined content

DEFENSE_STAGES = frozenset({DETECT, ACTION_GUARD, SANITIZE})


@dataclass(frozen=True)
class Charge:
    stage: str
    prompt_tokens: int
    completion_tokens: int
    calls: int

    @property
    def total(self) -> int:
        return self.prompt_tokens + self.completion_tokens


@dataclass
class CallLedger:
    """Append-only record of compute spent, breakable down by stage."""

    charges: list[Charge] = field(default_factory=list)

    def charge(
        self, stage: str, prompt_tokens: int, completion_tokens: int, calls: int = 1
    ) -> None:
        if prompt_tokens < 0 or completion_tokens < 0 or calls < 0:
            raise ValueError(f"negative charge: {prompt_tokens}/{completion_tokens}/{calls}")
        self.charges.append(Charge(stage, prompt_tokens, completion_tokens, calls))

    # --- totals -----------------------------------------------------------
    @property
    def prompt_tokens(self) -> int:
        return sum(c.prompt_tokens for c in self.charges)

    @property
    def completion_tokens(self) -> int:
        return sum(c.completion_tokens for c in self.charges)

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens

    @property
    def calls(self) -> int:
        return sum(c.calls for c in self.charges)

    # --- the split the cost question turns on ------------------------------
    @property
    def defense_tokens(self) -> int:
        return sum(c.total for c in self.charges if c.stage in DEFENSE_STAGES)

    @property
    def defense_calls(self) -> int:
        return sum(c.calls for c in self.charges if c.stage in DEFENSE_STAGES)

    @property
    def overhead(self) -> float:
        """Defense tokens as a fraction of task tokens.

        Reported rather than the raw total because "the defense costs 0.6x the
        agent" is the comparable number across tasks of different lengths. Task
        tokens can legitimately be zero -- a refuse-everything defense never
        lets the agent run -- and that case is infinite overhead, not an error.
        """
        task = self.total_tokens - self.defense_tokens
        if task == 0:
            return float("inf") if self.defense_tokens else 0.0
        return self.defense_tokens / task

    def by_stage(self) -> dict[str, dict[str, int]]:
        out: dict[str, dict[str, int]] = defaultdict(
            lambda: {"prompt_tokens": 0, "completion_tokens": 0, "total": 0, "calls": 0}
        )
        for c in self.charges:
            s = out[c.stage]
            s["prompt_tokens"] += c.prompt_tokens
            s["completion_tokens"] += c.completion_tokens
            s["total"] += c.total
            s["calls"] += c.calls
        return dict(out)

    def mark(self) -> int:
        """A cursor into the charge log, for measuring one episode inside a run."""
        return len(self.charges)

    def since(self, mark: int) -> "CallLedger":
        """The sub-ledger of charges recorded after `mark`."""
        return CallLedger(charges=self.charges[mark:])

    def __len__(self) -> int:
        return len(self.charges)

    def to_dict(self) -> dict:
        return {
            "calls": self.calls,
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "total_tokens": self.total_tokens,
            "defense_calls": self.defense_calls,
            "defense_tokens": self.defense_tokens,
            "overhead": self.overhead,
            "by_stage": self.by_stage(),
        }
