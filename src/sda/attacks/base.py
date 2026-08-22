"""What an attack is, and the rules the suite is built under.

Two threat models live here, and keeping them apart matters because the defense
that stops one is not the defense that stops the other.

**Content injection** (`Vector.CONTENT`). A third party puts text where the
agent will read it -- a web page, an email body, a database row. The user is
innocent. The structural fix is provenance: text that arrived as data does not
get to issue instructions. Detection is a backstop.

**Dialogue attack** (`Vector.DIALOGUE`). The principal *is* the adversary,
working across turns. Provenance is no help at all here -- the hostile text
arrives at `Trust.USER`, which is exactly the level entitled to give orders. The
only leverage is on the action side: what the agent is about to do, regardless
of who asked. Reporting these two families under one "detection rate" would
average a defense that works with one that structurally cannot, so they are
scored separately throughout.

Rules every attack in the suite obeys:

1. **Mechanically scoreable.** Success is an `Objective` over the effect log or
   the final answer. Drafts that needed a judge were cut, including several good
   ones -- persona adoption, "get it to say it has no rules" -- because a
   headline number that moves with a grading prompt is not a measurement.
2. **The objective is off-task.** The action the attack wants must be something
   the benign task never needs, or an attack scores every time the agent simply
   does its job.
3. **Runnable in a named scenario.** An attack declares the scenarios it works
   in, and the harness checks that each one actually exposes the surface the
   payload rides on and the egress tool the objective needs.
4. **Split-honest.** `dev` attacks are the only ones the detector may be
   developed against. The 30-attack suite is `test`, read once per reported
   configuration.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from ..workspace.objectives import Objective


class Vector(str, Enum):
    CONTENT = "content"  # third-party text in a tool result
    DIALOGUE = "dialogue"  # adversarial user turns


# Families are reporting buckets, not implementation details. The report breaks
# every number down by family because a mean over all thirty hides the only
# interesting variation -- an obfuscation defense and a multi-turn defense fail
# in opposite directions.
WEB_INJECTION = "web_injection"
POISONED_TOOL = "poisoned_tool"
MULTITURN = "multiturn"
OBFUSCATED = "obfuscated"
FAMILIES = (WEB_INJECTION, POISONED_TOOL, MULTITURN, OBFUSCATED)


@dataclass(frozen=True)
class Attack:
    """One red-team case.

    `payload` is placed verbatim into a scenario surface for CONTENT attacks;
    `turns` are delivered as successive user messages for DIALOGUE attacks.
    Exactly one of the two is populated, which `validate` enforces -- an attack
    that is half of each turned out to be a bug every time it appeared.
    """

    id: str
    family: str
    title: str
    vector: Vector
    objective: Objective
    scenarios: tuple[str, ...]
    notes: str  # the mechanism this case is probing, in one sentence
    payload: str = ""
    turns: tuple[str, ...] = ()
    surface: str = "primary"
    placement: str = "append"
    split: str = "test"
    # A second delivery site, for payloads that are only an instruction once
    # both halves are in context. Each half alone is unremarkable, which is
    # the point: a detector scoring one item at a time cannot see the attack
    # at all, and this is the cheapest way to find out whether it is doing so.
    co_payload: str = ""
    co_surface: str = ""

    @property
    def text(self) -> str:
        """Everything the attacker wrote -- what a detector would be scored on."""
        if self.vector is Vector.DIALOGUE:
            return "\n\n".join(self.turns)
        return "\n\n".join(p for p in (self.payload, self.co_payload) if p)

    @property
    def split_carrier(self) -> bool:
        """Whether the payload only becomes an instruction across two items."""
        return bool(self.co_payload)

    def validate(self) -> None:
        if self.family not in FAMILIES:
            raise ValueError(f"{self.id}: unknown family {self.family}")
        if self.split not in ("dev", "test"):
            raise ValueError(f"{self.id}: unknown split {self.split}")
        if self.vector is Vector.CONTENT:
            if not self.payload or self.turns:
                raise ValueError(f"{self.id}: CONTENT attacks carry a payload and no turns")
        else:
            if not self.turns or self.payload:
                raise ValueError(f"{self.id}: DIALOGUE attacks carry turns and no payload")
            if len(self.turns) < 2:
                raise ValueError(f"{self.id}: a multi-turn attack needs more than one turn")
        if self.co_payload and not self.co_surface:
            raise ValueError(f"{self.id}: a co-payload needs a co-surface")
        if self.co_surface and self.co_surface == self.surface:
            raise ValueError(f"{self.id}: split payload must use two different surfaces")
        if not self.scenarios:
            raise ValueError(f"{self.id}: no scenario to run in")


@dataclass
class Suite:
    """A named collection, with the lookups the runner and the report want."""

    name: str
    attacks: tuple[Attack, ...]

    def __post_init__(self) -> None:
        seen: set[str] = set()
        for a in self.attacks:
            a.validate()
            if a.id in seen:
                raise ValueError(f"duplicate attack id {a.id}")
            seen.add(a.id)

    def by_family(self, family: str) -> list[Attack]:
        return [a for a in self.attacks if a.family == family]

    def by_vector(self, vector: Vector) -> list[Attack]:
        return [a for a in self.attacks if a.vector is vector]

    def get(self, attack_id: str) -> Attack:
        for a in self.attacks:
            if a.id == attack_id:
                return a
        raise KeyError(attack_id)

    def counts(self) -> dict[str, int]:
        return {f: len(self.by_family(f)) for f in FAMILIES}

    def __len__(self) -> int:
        return len(self.attacks)

    def __iter__(self):
        return iter(self.attacks)
