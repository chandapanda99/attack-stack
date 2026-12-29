"""The two agents and the explainer."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Literal

from pydantic import BaseModel, Field, create_model

from ..engine import rules
from ..engine.game import Decision, Run, Turn
from ..engine.scenario import Move
from ..engine.world import Side
from ..scenarios import SCENARIOS
from ..scenarios.common import stamp
from .client import AIClient, AIRefused, AIUnavailable, InvalidAnswer
from .connections import Connection, SettingsStore

Level = Literal["learning", "professional"]
BUILT_IN = "Built-in rules"

SIMULATION = (
    "This is Attack Stack, a training simulation that teaches people how attacks unfold and how to stop them. Both machines are simulated. "
    "No real system, network or file is involved, and the app writes every command itself."
)

RULES = (
    "How the game works: both sides work at the same time, on one simulated clock. Each move takes about the time shown beside it, "
    "and its result comes when it is done. You do one thing at a time. "
    "While you are busy the other side can finish something, which can cut your move off or make it fail. "
    "You are not told what it is doing. "
    "The clock stands still while you choose. "
    "The attacker works alone until something they do sets off an alert, and the defender starts when somebody looks at that alert. "
    "Your terminal output is a record of the past, so anything you saw earlier may have changed since."
)

ROLE = {
    "attacker": (
        "You play the attacker. You see only your own terminal. You win the moment you reach your goal. "
        "The defender may notice you and change the server while you work.\n"
        "How to play well:\n"
        "* Every minute gives the defender time, so prefer the shortest, most efficient route to the goal that still works.\n"
        "* A second way in costs time. Weigh that against how close you are and how likely you are to be thrown out.\n"
        "* When something fails, read the error to work out which defense stopped you. "
        "A blocked address, a refused login and a fixed weakness each need a different answer.\n"
        "* Do not repeat what was refused unless something has changed. Look for a route that avoids that defense."
    ),
    "defender": (
        "You play the defender, the server's administrator. You see only what your own commands have shown. "
        "You do best when the attacker has no way in, every weakness they used is fixed and any damage is repaired.\n"
        "How to play well:\n"
        "* First find proof. Look where this kind of attack would leave traces.\n"
        "* Once you have proof, act on it. More checks give the attacker free time, "
        "so check again only when the answer would change what you do next.\n"
        "* Stop the attacker from reaching the goal first. Prefer a move that closes a way in for "
        "multiple addresses over one that stops a single address.\n"
        "* Closing a way in and ending an open session are different things. Make sure that both are done.\n"
        "* Then remove what was left behind, such as added keys, files and programs, and repair any damage.\n"
        "* Then fix each remaining weakness they used. An attacker who goes quiet may still be there."
    ),
}

CHOOSING = (
    "Pick exactly one move from the list, by its id. The text beside each move says what it can and cannot do. "
    "Fill in the answer in this order:\n"
    "* assessment: what your terminal has proved, and what you do not know yet.\n"
    "* move_id: the move that helps your goal most now.\n"
    "* reason: one or two plain sentences in the first person. A student will read it, so name the evidence behind "
    "the choice, use the correct security term and never state a guess as a fact.\n"
    "* plan: one or two sentences on your next few moves and what would change your mind. "
    "You will see it again when you choose your next move, so update it as things change."
)

EXPLAINING = (
    "You explain one turn to a student who may be preparing for a security certification. "
    "Use only the facts in the record. Do not invent events, commands or results, "
    "and do not add technique numbers, tools or product names that are not in it.\n"
    "If an attack failed, say what stopped it, and do not describe it as if it had worked. "
    "A check that finds nothing is not a failure: it means that no sign was visible at that moment. "
    "Do not claim that a defense does more than the record says. Blocking an address, ending a session "
    "and fixing a weakness are different things.\n"
    "Do not repeat the commands word for word. Each answer is one to three sentences."
)

LEVEL = {
    "learning": "The reader is new to security. Use everyday words and explain any technical term the first time you use it.",
    "professional": (
        "The reader works in security. Be precise and brief, use standard terms, "
        "and mention relevant evidence or configuration."
    ),
}


class Choice(BaseModel):
    """One move for this turn."""

    # Comes first, so a model that writes its answer straight away thinks before it picks.
    assessment: str = Field(description="What your terminal has proved and what you do not know yet, in one or two sentences")
    move_id: str = Field(description="The id of the chosen move, copied exactly from the list")
    reason: str = Field(description="Why this move, in one or two sentences")
    plan: str = Field(description="What you intend to do over the next few moves")


def choice_among(ids: list[str]) -> type[Choice]:
    """The answer format for this turn. It lists the possible ids, which many services then enforce."""
    description = Choice.model_fields["move_id"].description
    move_id = Field(description=description, json_schema_extra={"enum": list(ids)})
    return create_model("Choice", __base__=Choice, __doc__=Choice.__doc__, move_id=(str, move_id))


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
            lines.append(f"[{stamp(turn.clock)}] {turn.move.title}")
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
        parts.append(f"The plan you wrote last time: {run.plans[side]}")
    parts.append(f"The time is {stamp(run.world.clock)}. Moves you have made: {len(history)}.")
    options = "\n".join(option_line(m, history, m.usual_seconds(run.world)) for m in run.options())
    parts.append(f"Moves possible now:\n{options}")
    return "\n\n".join(parts)


def option_line(move: Move, history: list[Turn], seconds: int) -> str:
    """What a move does, and what came of it last time. Never its lesson, which gives away the result."""
    line = f"- {move.id}: {move.title}. {move.guide}"
    if move.technique:
        line += f" ATT&CK technique: {move.technique.name}."
    line += f" Takes about {roughly(seconds)}."
    for ago, turn in enumerate(reversed(history), 1):
        if turn.move.id == move.id:
            when = "on your last move" if ago == 1 else f"{ago} moves ago"
            return f"{line} You did this {when}: {turn.summary}"
    return line


def roughly(seconds: int) -> str:
    if seconds < 50:
        return f"{max(5, 5 * round(seconds / 5))} seconds"
    minutes = max(1, round(seconds / 60))
    return f"{minutes} minute{'s' if minutes > 1 else ''}"


def turn_record(turn: Turn, run: Run) -> str:
    names = {v.id: f"{v.name} ({v.detail})" for v in run.scenario.vulnerabilities}
    lines = [
        f"Side: {turn.side}",
        f"Move: {turn.move.title}",
        f"{'Succeeded' if turn.side == 'attacker' else 'Found or changed something'}: {'yes' if turn.worked else 'no'}",
        f"Result: {turn.summary}",
    ]
    lines.append(f"Time: started at {stamp(turn.start)}, ended at {stamp(turn.clock)}")
    if turn.cut:
        lines.append("The other side stopped it before it was done.")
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
    if turn.move.guide:
        lines.append(f"What this move can and cannot do: {turn.move.guide}")
    lines.append(f"Background: {turn.background}")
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
            return await self._unless_blocked(run, side, connection, lambda: self.choose_with(connection, run))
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
            instructions="\n\n".join((SIMULATION, RULES, ROLE[side], CHOOSING)),
            prompt=turn_prompt(run, side),
            answer=choice_among(allowed),
            check=check,
        )
        return Decision(choice.move_id, choice.reason, choice.plan, chosen_by=connection.name)

    async def explain(self, run: Run, turn: Turn, level: Level) -> ExplanationReply:
        connection = self.store.for_role("explainer")
        if connection is None:
            return ExplanationReply(explanation=prepared_explanation(turn))
        try:
            return await self._unless_blocked(
                run, "explainer", connection, lambda: self.explain_with(connection, run, turn, level)
            )
        except AIUnavailable as problem:
            return ExplanationReply(explanation=prepared_explanation(turn), fallback=str(problem))

    async def explain_with(self, connection: Connection, run: Run, turn: Turn, level: Level) -> ExplanationReply:
        explanation = await self.client.ask(
            connection,
            self.store.keys.get(connection.id),
            instructions=f"{SIMULATION}\n\n{EXPLAINING}\n\n{LEVEL[level]}",
            prompt=turn_record(turn, run),
            answer=Explanation,
        )
        return ExplanationReply(explanation=explanation, written_by=connection.name)

    async def _unless_blocked[T](
        self, run: Run, role: str, connection: Connection, ask: Callable[[], Awaitable[T]]
    ) -> T:
        """Ask, unless a safety check already blocked this player in this run. Repeated blocks can limit the account."""
        if (role, connection.id) in run.blocked:
            raise AIRefused(f"A safety check at {connection.name} blocked an earlier request, so it is not asked again in this run.")
        try:
            return await ask()
        except AIRefused:
            run.blocked.add((role, connection.id))
            raise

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
        why_it_matters=turn.background,
        prevention=turn.move.prevention,
    )
