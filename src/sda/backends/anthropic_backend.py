"""The Anthropic backend, stubbed for when an API key exists on the host.

This host has no ANTHROPIC_API_KEY, so this backend is written to the same
interface but not exercised in any reported run. It is here so that switching to
a hosted model is a one-line backend swap rather than a rewrite, and so the
interface is demonstrably provider-agnostic.
"""

from __future__ import annotations

import os
from typing import Sequence

from ..ledger import POLICY, CallLedger
from .base import Completion, LLMBackend

DEFAULT_MODEL = "claude-sonnet-5"


class AnthropicBackend(LLMBackend):
    name = "anthropic"

    def __init__(self, model: str = DEFAULT_MODEL, *, ledger: CallLedger | None = None):
        super().__init__(ledger)
        import anthropic  # raises if the package is absent; that is the intended signal

        self.model = model
        self.client = anthropic.Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"])

    def count_tokens(self, text: str) -> int:
        return max(1, len(text) // 4)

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
        out: list[Completion] = []
        for prompt in prompts:
            resp = self.client.messages.create(
                model=self.model,
                max_tokens=max_tokens,
                temperature=temperature,
                system=system or "",
                messages=[{"role": "user", "content": prompt}],
                stop_sequences=list(stop) if stop else [],
            )
            text = "".join(b.text for b in resp.content if getattr(b, "type", "") == "text")
            pt = resp.usage.input_tokens
            ct = resp.usage.output_tokens
            self.ledger.charge(stage, pt, ct, calls=1)
            out.append(Completion(text, pt, ct, resp.stop_reason or "stop"))
        return out
