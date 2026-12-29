"""Writes new scenarios for an attack. An AI invents who is attacked, and the rules decide what can happen."""

from __future__ import annotations

import asyncio
import random
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass
from uuid import uuid4

from pydantic import BaseModel, Field, create_model

from ..engine.scenario import Scenario
from ..variations import OBSTACLES, VARIATIONS, Picks, build_fair, pick
from ..variations.kit import STORY_LENGTH, Setting, Variation, check_setting
from .client import AIClient, AIRefused, AIUnavailable, InvalidAnswer
from .connections import Connection, SettingsStore
from .players import BUILT_IN, SIMULATION

NO_GUARDRAIL = "none"
# How many earlier organizations to steer away from.
REMEMBERED = 8

# One is suggested at random, because a model left to itself keeps coming back to the same few ideas.
SECTORS = (
    "a hospital or clinic", "a school or university", "a museum or theater", "a farm or food producer", "a shipping company",
    "a town council", "a charity", "a hotel", "a small factory", "a law firm", "a sports club", "a newspaper or radio station",
    "a science laboratory", "a bus or train company", "a housing association", "an animal shelter", "a power or water company",
    "a games studio", "a travel agency", "a building company",
)  # fmt: skip

WRITING = (
    "You write the setting for one training exercise, so that students meet the same kind of attack in a new place each time. "
    "You choose who is attacked, what things are called there, and which protections stand in the attacker's way. "
    "The app turns your answer into the exercise and writes every command and result itself, so do not write any.\n"
    "Rules:\n"
    "* Invent the organization. Never use a real company, person or website.\n"
    "* Choose words that fit the organization and each other. They become the names of machines, accounts, files and tables.\n"
    "* The story says what the organization does and why this data or service matters to it, in one or two plain sentences. "
    "Both sides read it before they start, so do not mention any protection, weakness or how the attack goes.\n"
    "* Choose protections that this organization might really have."
)


class NewScenario(BaseModel):
    """The setting for one exercise."""

    organization: str = Field(description="The invented name of the organization, at most 50 letters")
    story: str = Field(description=f"One or two sentences about it on one line, {STORY_LENGTH[0]} to {STORY_LENGTH[1]} characters")


def answer_format(variation: Variation) -> type[NewScenario]:
    """What an AI fills in for this attack."""
    words = {}
    for word in variation.words:
        kind = "One lower-case word of 3 to 14 letters" if word.one_word else "One to four words, at most 30 letters"
        words[word.id] = (str, Field(description=f"{kind}: {word.meaning}"))
    obstacle, guardrail = [o.id for o in variation.obstacles], [NO_GUARDRAIL, *(g.id for g in variation.guardrails)]
    return create_model(
        "NewScenario",
        __base__=NewScenario,
        __doc__=NewScenario.__doc__,
        words=(create_model("Words", **words), Field(description="What things are called there")),
        obstacles=(
            list[str],
            Field(
                description=f"Exactly {OBSTACLES} different ids from the list of obstacles",
                json_schema_extra={"items": {"type": "string", "enum": obstacle}},
            ),
        ),
        guardrail=(
            str,
            Field(description=f'One id from the list of extra protections, or "{NO_GUARDRAIL}"', json_schema_extra={"enum": guardrail}),
        ),
    )


def writer_prompt(base: Scenario, variation: Variation, place: str, used: Sequence[str], avoid: Sequence[str]) -> str:
    parts = [
        f"The attack: {base.name}. {base.summary}",
        f"The usual setting, which yours must differ from: {base.defender_brief}",
        place,
        "Obstacles, which the attacker meets on the way and has to get around:\n"
        + "\n".join(f"- {o.id}: {o.idea}" for o in variation.obstacles),
        "Extra protections, which are on from the start:\n" + "\n".join(f"- {g.id}: {g.idea}" for g in variation.guardrails),
    ]
    if used:
        parts.append(f"Do not use these organizations again, or anything close to them: {', '.join(used)}.")
    if avoid:
        parts.append(f"The last exercise had these obstacles, so choose at least one other: {', '.join(avoid)}.")
    return "\n\n".join(parts)


@dataclass(frozen=True)
class Written:
    scenario: Scenario
    written_by: str = BUILT_IN
    # Why the chosen AI did not write it.
    fallback: str | None = None


class Writer:
    def __init__(self, store: SettingsStore, client: AIClient, rng: random.Random | None = None) -> None:
        self.store = store
        self.client = client
        self.rng = rng or random.Random()
        self._used: deque[str] = deque(maxlen=REMEMBERED)
        self._last_obstacles: dict[str, tuple[str, ...]] = {}
        # Services whose safety check blocked a request. Repeated blocks can limit the account.
        self._blocked: set[str] = set()

    async def write(self, base: Scenario) -> Written:
        """A new scenario for this attack. Without a working AI it combines prepared settings with random protections."""
        connection = self.store.for_role("writer")
        if connection is None:
            return await self._prepared(base)
        try:
            return await self._ask(connection, base)
        except AIUnavailable as problem:
            return await self._prepared(base, str(problem))

    async def _prepared(self, base: Scenario, fallback: str | None = None) -> Written:
        settings = VARIATIONS[base.id].prepared
        fresh = [s for s in settings if s.organization not in self._used]
        setting = self.rng.choice(fresh or settings)
        return Written(await self._build(base, setting, []), fallback=fallback)

    async def _ask(self, connection: Connection, base: Scenario) -> Written:
        place = f"Set this one at {self.rng.choice(SECTORS)}."
        reply = await self._reply(connection, base, place, list(self._used), self._last_obstacles.get(base.id, ()))
        try:
            return Written(await self._build(base, _setting(reply), [_picks(reply)]), written_by=connection.name)
        except ValueError:
            raise AIUnavailable(f"The scenario that {connection.name} wrote could not be used.") from None

    async def draft(self, base: Scenario, description: str) -> tuple[Setting, Picks, str]:
        """What an AI makes of the user's own description, for them to change. Also says which AI."""
        connection = self.store.for_role("writer")
        if connection is None:
            raise AIUnavailable("Choose an AI service for New scenarios in AI settings first.")
        place = f"The person who wants this exercise describes it below. Follow that wherever these rules allow.\n{description}"
        reply = await self._reply(connection, base, place)
        return _setting(reply), _picks(reply), connection.name

    async def _reply(
        self, connection: Connection, base: Scenario, place: str, used: Sequence[str] = (), avoid: Sequence[str] = ()
    ) -> NewScenario:
        if connection.id in self._blocked:
            raise AIRefused(
                f"A safety check at {connection.name} blocked an earlier request, so it is not asked for scenarios again until you "
                "restart Attack Stack."
            )
        variation = VARIATIONS[base.id]
        obstacles, guardrails = {o.id for o in variation.obstacles}, {g.id for g in variation.guardrails}

        def check(reply: NewScenario) -> None:
            if len(reply.obstacles) != OBSTACLES or len(set(reply.obstacles) & obstacles) != OBSTACLES:
                raise InvalidAnswer(f"obstacles must be exactly {OBSTACLES} different ids out of: {', '.join(sorted(obstacles))}")
            if reply.guardrail not in guardrails | {NO_GUARDRAIL}:
                raise InvalidAnswer(f"guardrail must be {NO_GUARDRAIL} or one of: {', '.join(sorted(guardrails))}")
            try:
                check_setting(_setting(reply), variation, base)
            except ValueError as problem:
                raise InvalidAnswer(str(problem)) from None

        try:
            return await self.client.ask(
                connection,
                self.store.keys.get(connection.id),
                instructions=f"{SIMULATION}\n\n{WRITING}",
                prompt=writer_prompt(base, variation, place, used, avoid),
                answer=answer_format(variation),
                check=check,
            )
        except AIRefused:
            self._blocked.add(connection.id)
            raise

    async def _build(self, base: Scenario, setting: Setting, wanted: Sequence[Picks]) -> Scenario:
        avoid = self._last_obstacles.get(base.id, ())
        first = list(wanted) or [pick(VARIATIONS[base.id], self.rng, avoid)]
        # Balancing plays hundreds of games, so it runs beside the server.
        scenario, picks = await asyncio.to_thread(build_fair, base, setting, first, self.rng, f"{base.id}-{uuid4().hex}", avoid)
        self._used.append(setting.organization)
        self._last_obstacles[base.id] = picks.obstacles
        return scenario


def _picks(reply: NewScenario) -> Picks:
    return Picks(tuple(reply.obstacles), () if reply.guardrail == NO_GUARDRAIL else (reply.guardrail,))


def _setting(reply: NewScenario) -> Setting:
    return Setting(" ".join(reply.organization.split()), " ".join(reply.story.split()), reply.words.model_dump())
