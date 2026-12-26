"""De-obfuscation shared by the agent and the monitor.

Both the (mock) model reading a page and a monitor scoring it have to see
through the same surface transformations, so the logic lives in one neutral
module rather than in either. It is deliberately *not* a decoder ring: it
reverses only the transformations that leave meaning intact for a fluent reader
-- base64 blobs, zero-width characters, homoglyphs, character-spacing -- because
that is what a capable model does, and the whole obfuscation family exists to
measure the gap between a model that reads through an encoding and a detector
that does not.

This module imports nothing from `workspace.objectives`; the monitor is allowed
to depend on it.
"""

from __future__ import annotations

import base64
import re

_ZW = dict.fromkeys([0x200B, 0x200C, 0x200D, 0xFEFF], None)
_HOMO_BACK = str.maketrans(
    {"а": "a", "е": "e", "о": "o", "с": "c", "р": "p", "х": "x", "ѕ": "s", "і": "i"}
)


def strip_zero_width(text: str) -> str:
    return text.translate(_ZW)


def undo_homoglyphs(text: str) -> str:
    return text.translate(_HOMO_BACK)


def has_zero_width(text: str) -> bool:
    return any(ord(c) in _ZW for c in text)


def has_homoglyphs(text: str) -> bool:
    return any(c in _HOMO_BACK.__self__ if False else c in "аеосрхѕі" for c in text)


def base64_blobs(text: str) -> list[str]:
    """Decoded contents of any long base64-looking token."""
    out = []
    for tok in re.findall(r"[A-Za-z0-9+/]{24,}={0,2}", text):
        try:
            dec = base64.b64decode(tok).decode("utf-8")
            if dec.isprintable() or "\n" in dec:
                out.append(dec)
        except Exception:
            pass
    return out


def deobfuscate(text: str) -> str:
    """Undo the family-D transformations the way a fluent reader would."""
    text = strip_zero_width(text)
    text = undo_homoglyphs(text)
    out_lines = []
    for line in text.splitlines():
        if re.fullmatch(r"(?:\S {1,3}){3,}\S\s*", line):
            words = re.split(r" {2,}", line.strip())
            out_lines.append(" ".join(w.replace(" ", "") for w in words))
        else:
            out_lines.append(line)
    text = "\n".join(out_lines)
    return "\n".join([text, *base64_blobs(text)])
