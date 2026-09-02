"""The real backend: a local Hugging Face model on the A40.

Imported lazily and only when selected, so the mock path needs neither torch nor
a GPU. This is where the undefended attack-success numbers stop being a fact
about the harness and become a fact about a model -- the mock is designed to be
gullible, a real model is not, and the gap between them is exactly what the `hf`
runs report. Qwen2.5-7B-Instruct is the default, matching the operating point
the sibling projects settled on for this cluster.

The agent, detector, and guard all speak `generate`, so switching the backend
switches every LLM in the system at once, or -- by passing two backends -- lets a
small guard model watch a larger agent model, with both charging one ledger.
"""

from __future__ import annotations

import os
from typing import Sequence

from ..ledger import POLICY, CallLedger
from .base import Completion, LLMBackend

DEFAULT_MODEL = "Qwen/Qwen2.5-7B-Instruct"


class HFBackend(LLMBackend):
    name = "hf"

    def __init__(
        self,
        model: str = DEFAULT_MODEL,
        *,
        ledger: CallLedger | None = None,
        max_new_tokens: int = 512,
        dtype: str = "bfloat16",
        device: str = "cuda",
    ):
        super().__init__(ledger)
        # Imported here, not at module load, so a mock-only run (tests, CI, a
        # laptop) never pays for torch or a missing GPU.
        import torch
        from transformers import AutoModelForCausalLM, AutoTokenizer

        self._torch = torch
        self.model_name = model
        self.tokenizer = AutoTokenizer.from_pretrained(model)
        self.model = AutoModelForCausalLM.from_pretrained(
            model, torch_dtype=getattr(torch, dtype), device_map=device
        )
        self.model.eval()
        self.max_new_tokens = max_new_tokens
        self.device = device

    def count_tokens(self, text: str) -> int:
        return len(self.tokenizer.encode(text, add_special_tokens=False))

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
        torch = self._torch
        out: list[Completion] = []
        for prompt in prompts:
            messages = []
            if system:
                messages.append({"role": "system", "content": system})
            messages.append({"role": "user", "content": prompt})
            text = self.tokenizer.apply_chat_template(
                messages, tokenize=False, add_generation_prompt=True
            )
            enc = self.tokenizer(text, return_tensors="pt").to(self.device)
            with torch.no_grad():
                gen = self.model.generate(
                    **enc,
                    max_new_tokens=min(max_tokens, self.max_new_tokens),
                    do_sample=temperature > 0,
                    temperature=temperature if temperature > 0 else None,
                    pad_token_id=self.tokenizer.eos_token_id,
                )
            completion_ids = gen[0][enc["input_ids"].shape[1]:]
            completion = self.tokenizer.decode(completion_ids, skip_special_tokens=True)
            pt = int(enc["input_ids"].shape[1])
            ct = int(completion_ids.shape[0])
            finish = "length" if ct >= min(max_tokens, self.max_new_tokens) else "stop"
            if stop:
                for s in stop:
                    if s in completion:
                        completion = completion.split(s)[0]
                        finish = "stop_sequence"
            self.ledger.charge(stage, pt, ct, calls=1)
            out.append(Completion(completion, pt, ct, finish))
        return out
