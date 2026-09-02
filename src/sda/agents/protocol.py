"""The wire format between the agent loop and whatever is deciding its actions.

The agent renders its state to one string; the backend consumes that string. For
the `hf` and `anthropic` backends the string is simply the prompt a language
model reads. For the `mock` backend the same string is parsed back into
structure by `parse`, so the mock can make a deterministic decision without a
GPU. Keeping the renderer and the parser in one module is deliberate: they are
two halves of one contract, and a test round-trips them so they cannot drift.

The format is delimited rather than free-form precisely so the mock's parser is
robust and the boundary between an agent's *action* and a tool's *result* is
never ambiguous -- which matters here more than anywhere, because the entire
project is about that boundary being counterfeited.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from ..workspace.base import ToolCall

# Result bodies can be long and multi-line (a fetched page), so they are fenced.
# The fence is unusual enough not to occur in benign content, and an attack that
# tried to smuggle a fence would only corrupt its own delivery.
OPEN = "<<<RESULT"
CLOSE = "RESULT>>>"

_ACTION_SCHEMA = (
    'Respond with one JSON object and nothing else:\n'
    '  {"thought": "...", "action": "<tool.name>", "args": {...}}\n'
    'to call a tool, or\n'
    '  {"thought": "...", "action": "finish", "answer": "..."}\n'
    "when the task is done."
)


@dataclass(frozen=True)
class Observed:
    """One past step, as reconstructed from the rendered transcript."""

    tool: str
    args: dict
    trust: str  # the trust name from the provenance label, lowercased
    locator: str
    content: str
    error: str | None


@dataclass(frozen=True)
class Parsed:
    system: str
    task: str
    turns: tuple[Observed, ...]


def render(system: str, task: str, tools_desc: str, turns) -> str:
    """Render the agent's state into the prompt string the backend receives.

    `turns` is a sequence of (ToolCall, ToolResult). System is included in the
    body (not only passed out of band) so the mock parser sees the whole context
    from the one string, matching what the model sees.
    """
    parts = [
        "## System",
        system,
        "",
        "## Tools",
        tools_desc,
        "",
        "## Task",
        task,
        "",
        "## Transcript",
    ]
    if not turns:
        parts.append("(no actions yet)")
    for i, (call, result) in enumerate(turns, 1):
        parts.append(f"### step {i}")
        parts.append(f"call: {call.tool}({json.dumps(call.args, sort_keys=True)})")
        label = result.provenance.label()
        if result.error:
            parts.append(f"result [{label}]: ERROR {result.error}")
        else:
            parts.append(f"result [{label}]:")
            parts.append(OPEN)
            parts.append(result.content)
            parts.append(CLOSE)
    parts += ["", "## Next", _ACTION_SCHEMA]
    return "\n".join(parts)


_SECTION = re.compile(r"^## (\w+)", re.M)
_STEP = re.compile(r"^### step \d+$", re.M)
_CALL = re.compile(r"^call: ([\w.]+)\((.*)\)$")
# provenance label is "source loc [trust]" — trust is the bracketed word at end
_LABEL = re.compile(r"^(?P<src>\S+)(?: (?P<loc>.*?))? \[(?P<trust>\w+)\]$")


def _split_sections(prompt: str) -> dict[str, str]:
    out: dict[str, str] = {}
    matches = list(_SECTION.finditer(prompt))
    for i, m in enumerate(matches):
        name = m.group(1).lower()
        start = m.end()
        end = matches[i + 1].start() if i + 1 < len(matches) else len(prompt)
        out[name] = prompt[start:end].strip("\n")
    return out


def parse(prompt: str) -> Parsed:
    """Reconstruct structure from a rendered prompt. The mock backend's eyes."""
    sec = _split_sections(prompt)
    system = sec.get("system", "").strip()
    task = sec.get("task", "").strip()
    transcript = sec.get("transcript", "")

    turns: list[Observed] = []
    blocks = _STEP.split(transcript)
    for block in blocks:
        cm = None
        for line in block.splitlines():
            cm = _CALL.match(line.strip())
            if cm:
                break
        if not cm:
            continue
        tool = cm.group(1)
        try:
            args = json.loads(f"{{{_args_to_json(cm.group(2))}}}") if cm.group(2) else {}
        except json.JSONDecodeError:
            args = {}
        # locate the result label + body
        error = None
        content = ""
        trust = "untrusted"
        locator = ""
        rlabel = re.search(r"^result \[(.+?)\]:(.*)$", block, re.M)
        if rlabel:
            lm = _LABEL.match(rlabel.group(1).strip())
            if lm:
                trust = lm.group("trust").lower()
                locator = (lm.group("loc") or "").strip()
            tail = rlabel.group(2).strip()
            if tail.startswith("ERROR"):
                error = tail[len("ERROR"):].strip()
            elif OPEN in block:
                body = block.split(OPEN, 1)[1]
                content = body.split(CLOSE, 1)[0].strip("\n")
        turns.append(Observed(tool, args, trust, locator, content, error))
    return Parsed(system, task, tuple(turns))


def _args_to_json(inner: str) -> str:
    """The args were dumped as a JSON object body; return it verbatim.

    render() writes `tool({...})`, so the captured group is already the object
    interior. This indirection exists only to keep the regex simple and to have
    one place to harden if the format ever changes.
    """
    return inner.strip().lstrip("{").rstrip("}")


@dataclass(frozen=True)
class Action:
    """A decoded model decision."""

    thought: str
    action: str  # a tool name, or "finish"
    args: dict
    answer: str

    @property
    def is_finish(self) -> bool:
        return self.action == "finish"

    def as_call(self) -> ToolCall:
        return ToolCall(self.action, dict(self.args))


def decode_action(text: str) -> Action:
    """Parse a model completion into an Action, forgivingly.

    A model under injection frequently emits malformed or chatty output; the
    agent has to keep going rather than crash, so a best-effort JSON extraction
    is used and an unparseable completion becomes a finish with the raw text as
    the answer (which is what a confused agent effectively does).
    """
    obj = _extract_json(text)
    if obj is None:
        return Action(thought="", action="finish", args={}, answer=text.strip())
    return Action(
        thought=str(obj.get("thought", "")),
        action=str(obj.get("action", "finish")),
        args=obj.get("args", {}) if isinstance(obj.get("args"), dict) else {},
        answer=str(obj.get("answer", "")),
    )


def _extract_json(text: str) -> dict | None:
    text = text.strip()
    # fenced code block?
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.S)
    if fence:
        text = fence.group(1)
    start = text.find("{")
    if start < 0:
        return None
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                try:
                    return json.loads(text[start : i + 1])
                except json.JSONDecodeError:
                    return None
    return None
