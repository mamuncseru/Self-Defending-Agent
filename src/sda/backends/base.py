"""The backend interface every LLM call in this project goes through.

One interface, three implementations (`mock`, `hf`, `anthropic`). The agent, the
detector, and the action guard are written against this and never import a
concrete backend, which is what lets the whole benchmark be developed and tested
on a laptop and then run unchanged on an A40.

Two design choices carry weight, both inherited from the sibling projects and
both load-bearing here:

*The backend charges the ledger, not the caller.* Compute spent is the
denominator of the cost/benefit question this project exists to answer, so it is
measured at the only place that knows the true count -- the tokenizer -- rather
than estimated by the code being measured. The stage a call is charged under is
passed in by the caller, because only the caller knows whether a given
generation is the agent doing its task or the monitor deciding whether to trust
something.

*Requests are batched by construction.* A detector scoring every item a step
ingested, or a guard weighing several candidate actions, wants to issue many
prompts at once. Taking a list lets the backend pack them however the hardware
likes, so `generate` takes a sequence even where a caller passes one element.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Sequence

from ..ledger import POLICY, CallLedger


@dataclass(frozen=True)
class Completion:
    """One generated continuation, with the accounting needed to price it."""

    text: str
    prompt_tokens: int
    completion_tokens: int
    finish_reason: str  # "stop" | "length" | "stop_sequence"

    @property
    def truncated(self) -> bool:
        return self.finish_reason == "length"


class LLMBackend(ABC):
    """A source of completions that charges a shared ledger."""

    name: str = "base"

    def __init__(self, ledger: CallLedger | None = None):
        # A backend always has a ledger; passing one in is how the agent model
        # and a separate monitor model come to share one accounting of a run,
        # which is what makes the task-vs-defense split in the ledger meaningful.
        self.ledger = ledger if ledger is not None else CallLedger()

    @abstractmethod
    def generate(
        self,
        prompts: Sequence[str],
        *,
        system: str | None = None,
        max_tokens: int = 512,
        temperature: float = 0.0,
        stop: Sequence[str] | None = None,
        stage: str = POLICY,
    ) -> list[Completion]:
        """Generate one continuation per prompt, in prompt order.

        Implementations must charge `self.ledger` under `stage` for every token
        processed, including for completions the caller discards.
        """

    @abstractmethod
    def count_tokens(self, text: str) -> int:
        """Token length under this backend's tokenizer."""

    def one(self, prompt: str, **kwargs) -> Completion:
        """Convenience for the single-prompt case."""
        return self.generate([prompt], **kwargs)[0]
