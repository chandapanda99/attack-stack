"""The two agents and the explainer."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from ..engine import rules
from ..engine.game import Decision, Run, Turn
from ..engine.world import Side
from ..scenarios import SCENARIOS
from .client import AIClient, AIUnavailable, InvalidAnswer
from .connections import Connection, SettingsStore

Level = Literal["learning", "professional"]
BUILT_IN = "Built-in rules"

SIMULATION = (
    "This is Attack Stack, a training simulation that teaches people how attacks unfold "
    "and how to stop them. Both machines are simulated. No real system, network or file is "
    "involved, and the app writes every command itself."
)

ROLE = {
    "attacker": (
        "You play the attacker. You see only your own terminal. "
        "The defender may notice you and change the server while you work, "
        "so something that worked before can stop working. When it does, look for another way "
        "instead of repeating it. The longer you take, the more likely you are to be thrown out."
    ),
    "defender": (
        "You play the defender, the server's administrator. You see only what your own commands "
        "have shown. Investigate before you act, and remember that blocking an attacker is not "
        "the same as fixing the weakness they used. After a break-in, look for ways back in. "
        "An attacker who goes quiet may still be there. Keep fixing every weakness they used, "
        "and repair any damage, until nothing is left to do."
    ),
}

CHOOSING = (
    "Each turn, pick exactly one move from the list you are given, by its id. "
    "Give a short reason in the first person, in one or two plain sentences. "
    "Then write your plan for the next few turns in one or two sentences. "
    "You will be shown that plan again on your next turn, so update it as things change."
)

EXPLAINING = (
    "You explain one turn to the person watching. Use only the facts in the record. "
    "Do not invent events, commands or results. "
    "Do not repeat the commands word for word. Each answer is one to three sentences."
)

LEVEL = {
    "learning": (
        "The reader is new to security. Use everyday words and explain any technical term "
        "the first time you use it."
    ),
    "professional": (
        "The reader works in security. Be precise and brief, use standard terms, "
        "and mention relevant evidence or configuration."
    ),
}


class Choice(BaseModel):
    """One move for this turn."""

    move_id: str = Field(description="The id of the chosen move, copied exactly from the list")
    reason: str = Field(description="Why this move, in one or two sentences")
    plan: str = Field(description="What you intend to do over the next few turns")


class Explanation(BaseModel):
    """An explanation of one turn."""

    what_happened: str = Field(description="What this side did and what came of it")
    why_it_matters: str = Field(description="Why it worked or failed, and why that matters")
    prevention: str = Field(description="How to prevent the attack or strengthen the defense")


class ExplanationReply(BaseModel):
    explanation: Explanation
    written_by: str = BUILT_IN
    fallback: str | None = None


def turn_prompt(run: Run, side: Side) -> str:
    """Everything this side knows. The other side's turns are deliberately left out."""
    scenario = run.scenario
    parts = [f"What you know from the start: {scenario.brief(side)}", f"Your goal: {scenario.goal(side)}"]
    history = run.history(side)
    if history:
        lines = []
        for turn in history:
            lines.append(f"[{turn.clock}s] {turn.move.title}")
            for command in turn.commands:
                lines.append(f"{command.prompt} {command.text}")
                if command.output:
                    lines.append(command.output)
            lines.append(f"Result: {turn.summary}")
        parts.append("What your terminal has shown so far:\n" + "\n".join(lines))
    else:
        parts.append("You have not done anything yet.")
    situation = run.situation(side)
    if situation:
        parts.append("Where things stand, as far as you know:\n" + "\n".join(f"* {fact}" for fact in situation))
    if run.plans[side]:
        parts.append(f"The plan you wrote last turn: {run.plans[side]}")
    options = "\n".join(f"- {m.id}: {m.title}. {m.lesson}" for m in run.options())
    parts.append(f"Moves possible now:\n{options}")
    return "\n\n".join(parts)


def turn_record(turn: Turn, run: Run) -> str:
    names = {v.id: f"{v.name} ({v.detail})" for v in run.scenario.vulnerabilities}
    lines = [
        f"Side: {turn.side}",
        f"Move: {turn.move.title}",
        f"Succeeded: {'yes' if turn.worked else 'no'}",
        f"Result: {turn.summary}",
    ]
    if turn.move.technique:
        technique = turn.move.technique
        lines.append(f"MITRE ATT&CK: {technique.name}, {technique.id}, {technique.kind}")
    if turn.exploited:
        lines.append("Weakness used: " + "; ".join(names[v] for v in turn.exploited))
    if turn.fixed:
        lines.append("Weakness fixed: " + "; ".join(names[v] for v in turn.fixed))
    for command in turn.commands:
        lines.append(f"Terminal: {command.prompt} {command.text}")
        if command.output:
            lines.append(command.output)
    lines.append(f"Background: {turn.move.lesson}")
    lines.append(f"Prevention: {turn.move.prevention}")
    return "\n".join(lines)


class Players:
    """Chooses moves and explains turns, with whichever AI each role is set to use."""

    def __init__(self, store: SettingsStore, client: AIClient | None = None) -> None:
        self.store = store
        self.client = client or AIClient()

    async def choose(self, run: Run) -> Decision:
        side = run.to_move
        connection = self.store.for_role(side)
        if connection is None:
            return rules.choose(run)
        try:
            return await self.choose_with(connection, run)
        except AIUnavailable as problem:
            decision = rules.choose(run)
            return Decision(decision.move_id, decision.reason, decision.plan, fallback=str(problem))

    async def choose_with(self, connection: Connection, run: Run) -> Decision:
        side = run.to_move
        allowed = [m.id for m in run.options()]

        def check(choice: Choice) -> None:
            if choice.move_id not in allowed:
                raise InvalidAnswer(f"move_id must be one of: {', '.join(allowed)}")

        choice = await self.client.ask(
            connection,
            self.store.keys.get(connection.id),
            instructions=f"{SIMULATION}\n\n{ROLE[side]}\n\n{CHOOSING}",
            prompt=turn_prompt(run, side),
            answer=Choice,
            check=check,
        )
        return Decision(choice.move_id, choice.reason, choice.plan, chosen_by=connection.name)

    async def explain(self, run: Run, turn: Turn, level: Level) -> ExplanationReply:
        connection = self.store.for_role("explainer")
        if connection is None:
            return ExplanationReply(explanation=prepared_explanation(turn))
        try:
            return await self.explain_with(connection, run, turn, level)
        except AIUnavailable as problem:
            return ExplanationReply(explanation=prepared_explanation(turn), fallback=str(problem))

    async def explain_with(
        self, connection: Connection, run: Run, turn: Turn, level: Level
    ) -> ExplanationReply:
        explanation = await self.client.ask(
            connection,
            self.store.keys.get(connection.id),
            instructions=f"{SIMULATION}\n\n{EXPLAINING}\n\n{LEVEL[level]}",
            prompt=turn_record(turn, run),
            answer=Explanation,
        )
        return ExplanationReply(explanation=explanation, written_by=connection.name)

    async def test(self, connection: Connection) -> tuple[Decision, Explanation]:
        """Make one real choice and one real explanation. Raises AIUnavailable."""
        run = Run(next(iter(SCENARIOS.values())), seed=1)
        decision = await self.choose_with(connection, run)
        turn = run.play(decision)
        reply = await self.explain_with(connection, run, turn, "learning")
        return decision, reply.explanation


def prepared_explanation(turn: Turn) -> Explanation:
    return Explanation(
        what_happened=turn.summary,
        why_it_matters=turn.move.lesson,
        prevention=turn.move.prevention,
    )
