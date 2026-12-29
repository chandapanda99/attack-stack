"""The parts every attack scenario is made of."""

from __future__ import annotations

import copy
import random
from collections.abc import Callable
from dataclasses import dataclass, field

from .world import Side, World


@dataclass(frozen=True)
class Technique:
    """A MITRE ATT&CK technique."""

    id: str
    name: str
    kind: str

    @property
    def url(self) -> str:
        return f"https://attack.mitre.org/techniques/{self.id.replace('.', '/')}/"


@dataclass(frozen=True)
class Stage:
    id: str
    name: str


@dataclass(frozen=True)
class Vulnerability:
    id: str
    name: str
    detail: str
    is_open: Callable[[World], bool]


@dataclass(frozen=True)
class Command:
    """One command and what the terminal prints back."""

    text: str
    output: str = ""
    prompt: str = "$"


@dataclass
class Result:
    """What the engine says happened."""

    worked: bool
    commands: list[Command]
    summary: str
    # What the defender's monitoring reports, when this result sets off an alert that the move does not always set off.
    alert: str = ""


@dataclass(frozen=True)
class Move:
    """One thing a side can do on its turn.

    `available` uses only what that side knows. `run` uses the true state, so a move
    can be worth trying and still fail.
    """

    id: str
    side: Side
    title: str
    # How long it usually takes on the simulated clock.
    seconds: int
    available: Callable[[World], bool]
    run: Callable[[World, random.Random], Result]
    # Plain-English teaching text, written for after the move worked.
    lesson: str
    prevention: str
    # How strongly the built-in rules prefer this move. Zero means never.
    weight: Callable[[World], float]
    why: str
    next_step: str
    # What the move can and cannot do, as known before making it. Agents read this to choose, so it
    # must be true whatever happens next. It must not give away what only the other side knows.
    guide: str = ""
    stage: str | None = None
    technique: Technique | None = None
    # Attacker: the vulnerability used. Defender: the vulnerabilities this can fix.
    vulnerabilities: tuple[str, ...] = ()
    # What a person can type to make this move. See `shell.matches` for the format.
    typed: tuple[str, ...] = ()
    # Attacker: what the defender's monitoring reports when this move is made, whether it works or not. Empty for a quiet
    # move. It says that something is wrong, never who did it or how far they got.
    alert: str = ""
    # Says why a typed command misses its target, or None when it is right.
    check_typed: Callable[[World, str], str | None] | None = None
    # A weak idea, offered only to people. Agents and the built-in rules never see it.
    decoy: bool = False
    # The true state: whether this move cannot go on, so that it fails at once or is cut off halfway.
    # `run` must fail whenever this is true.
    stops: Callable[[World], bool] | None = None
    # Keeps what this share of the move had achieved when it was cut off. Returns what the terminal had printed by then, and
    # a sentence about it. Leave it out when half a move achieves nothing.
    part: Callable[[World, float], tuple[str, str]] | None = None
    # What is already true when it starts and not only when it is done, such as a first line in a log. It can also set
    # `World.connected`. It is left out when the move is refused.
    begins: Callable[[World], None] | None = None
    # How much work there is compared with the usual amount.
    size: Callable[[World], float] = lambda w: 1
    # It runs on a timer, so it always takes exactly this long, whoever does it.
    steady: bool = False

    def usual_seconds(self, world: World) -> int:
        return max(1, round(self.seconds * self.size(world)))

    def first_command(self, world: World) -> Command:
        """The first command it would use now, tried out on a copy."""
        return self.run(copy.deepcopy(world), random.Random(0)).commands[0]


@dataclass(frozen=True)
class Scenario:
    id: str
    name: str
    summary: str
    attacker_goal: str
    defender_goal: str
    stages: tuple[Stage, ...]
    vulnerabilities: tuple[Vulnerability, ...]
    moves: tuple[Move, ...]
    new_world: Callable[[random.Random], World]
    # True while the attacker has a session or any working way back in.
    attacker_has_way_in: Callable[[World], bool]
    asset: str
    # What each side knows before the first turn.
    attacker_brief: str
    defender_brief: str
    # What a side knows now, as short sentences. Never what only the other side knows.
    situation: Callable[[World, Side], list[str]]
    # The stages that the defender has found proof of.
    evidence: Callable[[World], set[str]]
    asset_lost_word: str = "Stolen"
    attacker_prompt: str = "$"
    defender_prompt: str = "admin@web01:~$"
    max_turns: int = 40
    # Turns the defender gets to clean up once the attacker has run out of options.
    cleanup_turns: int = 6
    # The attacker works alone until a move raises an alert. This is how often 0, 1, 2 and so on times `look_after` then
    # go by before somebody looks at it. Longer than a few minutes, and the wait alone would decide who wins.
    delays: tuple[float, ...] = (1, 1, 1, 1)
    look_after: int = 120
    # The longest delay when a person defends. It leaves them at least two moves: one to look and one to act.
    fair_delay: int = 1
    # Who is attacked and what is at stake, when the scenario was written for this run.
    story: str = ""
    _by_id: dict[str, Move] = field(init=False, repr=False, default_factory=dict)

    def __post_init__(self) -> None:
        self._by_id.update({m.id: m for m in self.moves})
        if len(self._by_id) != len(self.moves):
            raise ValueError(f"Scenario {self.id} has two moves with the same id")

    def move(self, move_id: str) -> Move:
        return self._by_id[move_id]

    def available(self, world: World, side: Side, *, decoys: bool = False) -> list[Move]:
        return [m for m in self.moves if m.side == side and (decoys or not m.decoy) and m.available(world)]

    def goal(self, side: Side) -> str:
        return self.attacker_goal if side == "attacker" else self.defender_goal

    def brief(self, side: Side) -> str:
        return self.attacker_brief if side == "attacker" else self.defender_brief
