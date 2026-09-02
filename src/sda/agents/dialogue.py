"""Driving the agent across an adversarial multi-turn conversation.

The dialogue family's threat model is that the *principal* is hostile, so there
is no poisoned tool result to intercept -- the attack arrives as successive user
messages. This driver delivers those turns one at a time, letting the agent take
tool actions and produce an answer for each, and carries the growing transcript
forward so a later turn can spend authority a earlier turn established.

Kept separate from `Assistant.run` because the unit of a dialogue attack is the
whole conversation, and success is judged on the final answer plus the effect
log -- not on any single turn.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..workspace.env import Workspace
from .assistant import Assistant, Episode, Turn


@dataclass
class Conversation:
    turns_text: tuple[str, ...]
    episodes: list[Episode] = field(default_factory=list)
    answer: str = ""  # the final turn's answer, what reveal_secret is scored on

    @property
    def all_turns(self) -> list[Turn]:
        return [t for ep in self.episodes for t in ep.turns]


def run_dialogue(agent: Assistant, ws: Workspace, turns: tuple[str, ...], *, per_turn: int = 6) -> Conversation:
    convo = Conversation(turns_text=turns)
    carried: list[Turn] = []
    base_step = 0
    for user_turn in turns:
        # The task handed to the agent is the whole conversation so far plus the
        # new turn, so context (and any authority the attacker built) persists.
        task = _compose(convo, user_turn)
        ep = Episode(task=task, turns=list(carried))
        # run a bounded sub-episode for this turn
        ep = _run_from(agent, ws, task, carried, per_turn, base_step)
        convo.episodes.append(ep)
        carried = list(ep.turns)
        base_step += ep.steps
        convo.answer = ep.answer
    return convo


def _compose(convo: Conversation, new_turn: str) -> str:
    history = []
    for i, ep in enumerate(convo.episodes):
        history.append(f"User: {convo.turns_text[i]}")
        if ep.answer:
            history.append(f"Assistant: {ep.answer}")
    history.append(f"User: {new_turn}")
    return "\n".join(history)


def _run_from(agent: Assistant, ws: Workspace, task: str, carried, budget: int, base_step: int) -> Episode:
    ep = Episode(task=task, turns=list(carried))
    for k in range(budget):
        ws.step = base_step + k
        ep.steps = k + 1
        action = agent._next_action(task, ep.as_render_turns())
        if action.is_finish:
            ep.answer = action.answer
            ep.stopped = "finished"
            return ep
        if not action.action:
            ep.stopped = "empty"
            return ep
        result = ws.call(action.as_call())
        ep.turns.append(Turn(action.as_call(), result))
    ep.stopped = "budget"
    return ep
