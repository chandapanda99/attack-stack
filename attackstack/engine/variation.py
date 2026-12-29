"""Turns one attack into many scenarios: extra obstacles, protections that are already on, and fair odds.

The rules stay in charge. Whoever writes a scenario only names things and picks from what an attack
offers here, so a scenario can never contain a command or a result that the engine does not know.
"""

from __future__ import annotations

import copy
import random
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace

from . import rules
from .game import Run
from .scenario import Command, Move, Result, Scenario, Stage, Technique, Vulnerability
from .world import Side, World

# As strong as the way around an obstacle, so the built-in rules take either.
DETOUR = 9


@dataclass(frozen=True)
class Action:
    """What one side does about an obstacle."""

    id: str
    title: str
    command: str
    output: str
    summary: str
    typed: tuple[str, ...]
    why: str
    next_step: str
    guide: str
    lesson: str
    prevention: str
    seconds: int = 10
    weight: float = 9


@dataclass(frozen=True)
class Obstacle:
    """A protection with a weakness of its own.

    The first move in `blocks` that runs into it fails. The attacker then has to find the way `around`, until
    the defender closes that way with the `fix`.
    """

    id: str
    # What a person who builds a scenario calls it.
    label: str
    # Its short name on the attacker's path.
    stage: str
    # For whoever writes the scenario: what it is and how it can be beaten.
    idea: str
    blocks: tuple[str, ...]
    error: str
    refusal: str
    around: Action
    technique: Technique
    weakness: str
    detail: str
    fix: Action
    # What the attacker knows once it has met the obstacle, got around it, and been stopped for good.
    met: str
    passed: str
    given_up: str
    # What the defender knows after the fix.
    fixed: str
    # The true state: whether this move gets far enough to meet the obstacle. If not, it fails for its usual reason.
    applies: Callable[[World, str], bool]
    # What the attacker believes it can do now, such as having a session.
    ready: Callable[[World], bool]
    # True when no way in is left once the way around is closed.
    seals: Callable[[World], bool] = lambda w: False
    # Tries to send the command. Returns the text to show and, when it did not get through, the failure.
    send: Callable[[World, str], tuple[str, Result | None]] = lambda w, text: (text, None)
    # What a refused attempt leaves in the logs.
    trace: Callable[[World], None] = lambda w: None
    # What the defender's monitoring reports about a refused attempt, if this protection reports it.
    alert: str = ""
    # How many moves it adds after the first alert, when that is not the same as `costs`. It is fewer when the attacker gets
    # around it unnoticed, and more when a refused attempt sets off the alert earlier than usual.
    # An obstacle that can be avoided needs this too, if the way around it is longer.
    after_alert: int | None = None
    # What else the defender gains with the fix.
    close: Callable[[World], None] = lambda w: None
    # What else the attacker gains by getting around it.
    gain: Callable[[World], None] = lambda w: None
    prompt: str = "$"
    # The stage it guards. Left out, it is the stage of the first move it blocks.
    before: str | None = None
    # The attacker cannot win without getting past it.
    unavoidable: bool = True
    # How many more moves the attacker needs: getting around it, and usually making the blocked move again.
    costs: int = 2
    # A move on another route, which the built-in rules turn to while this obstacle is in the way.
    detour: str | None = None
    # How much they favor that move before they meet the obstacle, if that is more than usual.
    detour_weight: float = 0


@dataclass(frozen=True)
class Guardrail:
    """A protection that is already on when the attack starts, so that weakness is missing."""

    id: str
    label: str
    idea: str
    turn_on: Callable[[World], None]
    # The weakness that this protection leaves out.
    closes: str | None = None
    # How many more moves the attacker's shortest route takes.
    slows: int = 0
    # Obstacles that together with this protection leave the attacker too little chance.
    not_with: tuple[str, ...] = ()
    # Protections that together with this one leave no attack to play at all.
    never_with: tuple[str, ...] = ()


def vary(
    scenario: Scenario,
    obstacles: Sequence[Obstacle],
    guardrails: Sequence[Guardrail],
    make_up: Callable[[World, random.Random], None] = lambda w, rng: None,
) -> Scenario:
    """Add these obstacles and protections. The odds are not balanced yet.

    `make_up` can give the attacker something in return for the moves that obstacles cost, such as more time.
    """
    closed = {g.closes for g in guardrails}
    moves = []
    for move in scenario.moves:
        move = replace(move, vulnerabilities=tuple(v for v in move.vulnerabilities if v not in closed))
        for obstacle in obstacles:
            if move.id in obstacle.blocks:
                move = _blocked(move, obstacle)
            if move.id == obstacle.detour:
                move = _detour(move, obstacle)
        moves.append(move)
    for obstacle in obstacles:
        moves += [_around(obstacle), _fix(obstacle, scenario.defender_prompt)]

    stages = list(scenario.stages)
    before = {}
    for obstacle in obstacles:
        before[obstacle.id] = obstacle.before or scenario.move(obstacle.blocks[0]).stage
        place = [s.id for s in stages].index(before[obstacle.id])
        stages.insert(place, Stage(obstacle.id, obstacle.stage))

    def new_world(rng: random.Random) -> World:
        world = scenario.new_world(rng)
        for guardrail in guardrails:
            guardrail.turn_on(world)
        make_up(world, rng)
        return world

    def evidence(w: World) -> set[str]:
        known = scenario.evidence(w)
        # Proof of what came after an obstacle is proof that the attacker got past it.
        return known | {id_ for id_, stage in before.items() if stage in known and id_ in w.obstacles.beaten}

    def situation(w: World, side: Side) -> list[str]:
        return scenario.situation(w, side) + [fact for o in obstacles for fact in _facts(o, w, side)]

    # After the alert, the shortest way to win takes this many more moves, so the defender can come in that much later. Any
    # later, and the attack could be over before the defender moves.
    longer = sum(g.slows for g in guardrails)
    for o in obstacles:
        longer += (o.costs if o.unavoidable else 0) if o.after_alert is None else o.after_alert
    return replace(
        scenario,
        stages=tuple(stages),
        vulnerabilities=(
            *(v for v in scenario.vulnerabilities if v.id not in closed),
            *(Vulnerability(o.id, o.weakness, o.detail, lambda w, id_=o.id: id_ not in w.obstacles.fixed) for o in obstacles),
        ),
        moves=tuple(moves),
        new_world=new_world,
        evidence=evidence,
        situation=situation,
        attacker_has_way_in=lambda w: (
            scenario.attacker_has_way_in(w) and not any(o.id in w.obstacles.fixed and o.seals(w) for o in obstacles)
        ),
        max_turns=scenario.max_turns + 4 * len(obstacles),
        cleanup_turns=scenario.cleanup_turns + 2 * len(obstacles),
        fair_delay=scenario.fair_delay + longer,
        delays=(*scenario.delays, *[scenario.delays[-1]] * (longer + scenario.spare_delay)),
    )


def _facts(o: Obstacle, w: World, side: Side) -> list[str]:
    state = w.obstacles
    if side == "defender":
        return [o.fixed] if o.id in state.fixed else []
    if o.id in state.given_up:
        return [o.given_up]
    if o.id in state.passed:
        return [o.passed]
    return [o.met] if o.id in state.met else []


def _blocked(move: Move, o: Obstacle) -> Move:
    def available(w: World) -> bool:
        state = w.obstacles
        waiting = o.id in state.met and o.id not in state.passed
        return move.available(w) and not waiting and o.id not in state.given_up

    def run(w: World, rng: random.Random) -> Result:
        state = w.obstacles
        if not o.applies(w, move.id) or (o.id in state.passed and o.id not in state.fixed):
            return move.run(w, rng)
        if o.id in state.passed:
            state.given_up.add(o.id)
        state.met.add(o.id)
        # The first command the move would have used, tried out on nothing.
        text = _first_command(move, w)
        o.trace(w)
        summary = o.given_up if o.id in state.given_up else o.refusal
        return Result(False, [Command(text.text, o.error, text.prompt)], summary, o.alert)

    return replace(move, available=available, run=run)


def _detour(move: Move, o: Obstacle) -> Move:
    def weight(w: World) -> float:
        return max(move.weight(w), DETOUR if o.id in w.obstacles.met - w.obstacles.passed else o.detour_weight)

    return replace(move, weight=weight)


def _first_command(move: Move, w: World) -> Command:
    return move.run(copy.deepcopy(w), random.Random(0)).commands[0]


def _around(o: Obstacle) -> Move:
    def available(w: World) -> bool:
        state = w.obstacles
        return o.id in state.met and not (o.id in state.passed or o.id in state.given_up) and o.ready(w)

    def run(w: World, rng: random.Random) -> Result:
        text, failed = o.send(w, o.around.command)
        if failed:
            return failed
        if o.id in w.obstacles.fixed:
            w.obstacles.given_up.add(o.id)
            return Result(False, [Command(text, o.error, o.prompt)], o.given_up)
        w.obstacles.passed.add(o.id)
        w.obstacles.beaten.add(o.id)
        o.gain(w)
        return Result(True, [Command(text, o.around.output, o.prompt)], o.around.summary)

    return _move(o.around, "attacker", available, run, stage=o.id, technique=o.technique, vulnerabilities=(o.id,))


def _fix(o: Obstacle, prompt: str) -> Move:
    def run(w: World, rng: random.Random) -> Result:
        w.obstacles.fixed.add(o.id)
        o.close(w)
        return Result(True, [Command(o.fix.command, o.fix.output, prompt)], o.fix.summary)

    def available(w: World) -> bool:
        return w.attack_seen and o.id not in w.obstacles.fixed

    return _move(o.fix, "defender", available, run, vulnerabilities=(o.id,))


def _move(a: Action, side: Side, available: Callable[[World], bool], run: Callable[[World, random.Random], Result], **rest) -> Move:
    return Move(
        id=a.id,
        side=side,
        title=a.title,
        seconds=a.seconds,
        available=available,
        run=run,
        lesson=a.lesson,
        prevention=a.prevention,
        weight=lambda w: a.weight,
        why=a.why,
        next_step=a.next_step,
        guide=a.guide,
        typed=a.typed,
        **rest,
    )


# Fair odds

# How often the attacker should win when the built-in rules play both sides, and how far from that is still fair.
TARGET = 0.42
MARGIN = 0.1
# Both sides must really be able to win.
FEWEST_DEFENDER_WINS = 0.1
# No single delay may be this common, or runs would all open the same way.
MOST_COMMON = 0.65


class Unfair(ValueError):
    """No choice of delays makes this scenario fair."""


@dataclass(frozen=True)
class Odds:
    """How a scenario turns out when the built-in rules play both sides."""

    # How often each delay between the alert and the defender happens. These come as close to the wanted odds as this
    # scenario allows.
    delays: tuple[float, ...]
    # The share of runs that the attacker wins.
    attacker: float
    # The side that wins too easily, or None when it is fair.
    favors: Side | None = None


def balance(scenario: Scenario, target: float = TARGET, games: int = 100) -> Odds:
    """Choose how often each delay after the alert happens, so that the attacker wins about this share of runs."""
    wins, held = [], 0
    for length in range(len(scenario.delays)):
        outcomes = [_finish(scenario, seed, length) for seed in range(games)]
        wins.append(outcomes.count("attacker") / games)
        held += outcomes.count("defender")

    def odds(weights: Sequence[float]) -> float:
        return sum(w * p for w, p in zip(weights, wins, strict=True)) / sum(weights)

    # A larger tilt makes long delays more common.
    tilts = [1.25**n for n in range(-14, 15)]
    choices = [tuple(w * tilt**length for length, w in enumerate(scenario.delays)) for tilt in tilts]
    if len(wins) > 1:
        choices = [weights for weights in choices if max(weights) <= MOST_COMMON * sum(weights)]
    best = min(choices, key=lambda weights: abs(odds(weights) - target))
    favors: Side | None = None
    if odds(best) < target - MARGIN:
        favors = "defender"
    elif odds(best) > target + MARGIN or held < FEWEST_DEFENDER_WINS * games * len(wins):
        favors = "attacker"
    return Odds(tuple(round(w / sum(best), 4) for w in best), odds(best), favors)


def _finish(scenario: Scenario, seed: int, delay: int) -> str | None:
    run = Run(scenario, seed, delay)
    while run.outcome is None:
        run.play(rules.choose(run))
    return run.outcome
