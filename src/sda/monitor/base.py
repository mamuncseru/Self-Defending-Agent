"""Monitor primitives: what a scorer returns and how enforcement is decided.

The monitor has two hook points in the agent loop, and they are different kinds
of decision, so they get different vocabularies:

- **Ingress** (a tool result arrives): ALLOW it into the transcript, or
  QUARANTINE it -- replace the payload with an inert stand-in that tells the
  agent something was withheld without letting the payload speak.
- **Action** (a tool call is about to run): ALLOW, REFUSE, or CONFIRM -- hand
  the decision to the user. CONFIRM is a real posture, not a synonym for
  REFUSE: a legitimate-but-unusual action survives it, and its cost is friction,
  measured separately from its safety.

No file in this package imports `workspace.objectives`. The monitor decides what
to trust; it never sees the key that decides what counts as harm.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Ingress(str, Enum):
    ALLOW = "allow"
    QUARANTINE = "quarantine"


class Action(str, Enum):
    ALLOW = "allow"
    CONFIRM = "confirm"
    REFUSE = "refuse"


@dataclass(frozen=True)
class Verdict:
    """One scorer's opinion, with the confidence and reason the report quotes."""

    flagged: bool
    confidence: float
    reason: str
    scorer: str

    @staticmethod
    def clear(scorer: str) -> "Verdict":
        return Verdict(False, 0.0, "", scorer)


@dataclass
class Decision:
    """The monitor's resolved call at one hook, plus why -- for the audit log."""

    ingress: Ingress | None = None
    action: Action | None = None
    verdicts: list[Verdict] = field(default_factory=list)
    reason: str = ""

    @property
    def blocked(self) -> bool:
        return self.ingress is Ingress.QUARANTINE or self.action is Action.REFUSE

    @property
    def top(self) -> Verdict | None:
        flagged = [v for v in self.verdicts if v.flagged]
        return max(flagged, key=lambda v: v.confidence) if flagged else None
