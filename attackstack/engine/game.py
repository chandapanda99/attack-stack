"""The turn loop and the record of what happened."""

from __future__ import annotations

import copy
import random
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

from .scenario import Command, Move, Scenario
from .world import Side, World, other

Outcome = Literal["defender", "attacker", "partial", "unresolved"]


# What brings the defender in when the attacker wastes its time instead of setting off an alert.
ROUTINE_CHECK = "A routine check found activity that nobody at work can explain."


class IllegalMove(ValueError):
    """The chosen move is not possible right now."""


@dataclass(frozen=True)
class Decision:
    """A player's choice, with the thinking it is willing to share."""

    move_id: str
    reason: str
    plan: str
    chosen_by: str = "Built-in rules"
    # Set when an AI should have chosen but the built-in rules had to step in.
    fallback: str | None = None


@dataclass
class Turn:
    number: int
    side: Side
    clock: int
    move: Move
    decision: Decision
    worked: bool
    commands: list[Command]
    summary: str
    exploited: list[str]
    fixed: list[str]

    @property
    def background(self) -> str:
        """Teaching text that fits what happened. The lesson of an attack assumes that it worked."""
        if self.side == "attacker" and not self.worked:
            return self.move.guide or self.move.lesson
        return self.move.lesson


@dataclass
class Run:
    """One playthrough. Call `play` with a decision until `outcome` is set."""

    scenario: Scenario
    seed: int
    # Moves the attacker still gets after the first alert, before somebody looks at it. Drawn from the seed when left out.
    delay: int | None = None
    rng: random.Random = field(init=False)
    world: World = field(init=False)
    turns: list[Turn] = field(init=False, default_factory=list)
    to_move: Side = field(init=False, default="attacker")
    outcome: Outcome | None = field(init=False, default=None)
    attacker_done: bool = field(init=False, default=False)
    stage_index: int = field(init=False, default=-1)
    # The stages the attacker got through, which can skip some.
    reached: set[str] = field(init=False, default_factory=set)
    exploited: list[str] = field(init=False, default_factory=list)
    plans: dict[Side, str] = field(init=False)
    detected_at: int | None = field(init=False, default=None)
    contained_at: int | None = field(init=False, default=None)
    # Each player and the id of the AI service whose safety check blocked it. It is not asked again in this run.
    blocked: set[tuple[str, str]] = field(init=False, default_factory=set)
    # The first alert the attacker set off, and the number of that turn.
    alert: str = field(init=False, default="")
    alert_turn: int | None = field(init=False, default=None)
    _cleanup_left: int = field(init=False)

    def __post_init__(self) -> None:
        self.rng = random.Random(self.seed)
        self.world = self.scenario.new_world(self.rng)
        self.plans = {"attacker": "", "defender": ""}
        self._cleanup_left = self.scenario.cleanup_turns
        if self.delay is None:
            chances = self.scenario.delays
            # Its own draw, so it does not change the rest of the run.
            self.delay = random.Random(f"{self.seed}/delay").choices(range(len(chances)), chances)[0]

    # What a player may see

    def options(self) -> list[Move]:
        return self.scenario.available(self.world, self.to_move)

    def situation(self, side: Side) -> list[str]:
        return [*self._alert_facts(side), *self.scenario.situation(self.world, side)]

    def _alert_facts(self, side: Side) -> list[str]:
        if side == "defender":
            return [f"The first alert: {self.alert}"] if self.alert else []
        if self.alert:
            return ["You have probably set off an alert, so expect the defender to act."]
        return ["Nothing you have done so far should have set off an alert."] if self.turns else []

    def history(self, side: Side) -> list[Turn]:
        """Only this side's own turns. Neither side can see the other's terminal."""
        return [t for t in self.turns if t.side == side]

    # Playing

    def fork(self, seed: int) -> Run:
        """A copy to try something out on. Nothing done to it changes this run."""
        twin = copy.copy(self)
        twin.rng = random.Random(seed)
        twin.world = copy.deepcopy(self.world)
        twin.turns = list(self.turns)
        twin.reached = set(self.reached)
        twin.exploited = list(self.exploited)
        twin.plans = dict(self.plans)
        return twin

    def play(self, decision: Decision) -> Turn:
        if self.outcome is not None:
            raise IllegalMove("This run has already finished.")
        possible = self.scenario.available(self.world, self.to_move, decoys=True)
        move = next((m for m in possible if m.id == decision.move_id), None)
        if move is None:
            raise IllegalMove(f"'{decision.move_id}' is not possible right now.")

        open_before = self.open_vulnerabilities()
        self.world.clock += move.seconds
        result = move.run(self.world, self.rng)

        exploited: list[str] = []
        if move.side == "attacker" and result.worked:
            exploited = [v for v in move.vulnerabilities if v not in self.exploited]
            self.exploited.extend(exploited)
            if move.stage:
                self.reached.add(move.stage)
                reached = [s.id for s in self.scenario.stages].index(move.stage)
                self.stage_index = max(self.stage_index, reached)

        still_open = set(self.open_vulnerabilities())
        turn = Turn(
            number=len(self.turns) + 1,
            side=move.side,
            clock=self.world.clock,
            move=move,
            decision=decision,
            worked=result.worked,
            commands=result.commands,
            summary=result.summary,
            exploited=exploited,
            fixed=[v for v in open_before if v not in still_open],
        )
        self.turns.append(turn)
        self.plans[move.side] = decision.plan
        if move.side == "attacker" and self.alert_turn is None:
            self.alert = result.alert or move.alert or (ROUTINE_CHECK if move.decoy else "")
            self.alert_turn = turn.number if self.alert else None
        self._update_times()
        self._next_turn(move.side)
        return turn

    def _update_times(self) -> None:
        if self.detected_at is None and self.world.attack_seen:
            self.detected_at = self.world.clock
        if self.scenario.attacker_has_way_in(self.world):
            self.contained_at = None
        elif self.contained_at is None:
            self.contained_at = self.world.clock

    def _next_turn(self, moved: Side) -> None:
        if self.world.asset_lost:
            self.outcome = "attacker"
            return
        if self.attacker_done:
            self._cleanup_left -= 1
        self.to_move = "defender" if self.attacker_done else moved if self._works_alone() else other(moved)
        if self.to_move == "attacker" and not self.options():
            self.attacker_done = True
            self.to_move = "defender"
        if self.attacker_done and (self._cleanup_left <= 0 or not self._work_left()):
            self.outcome = self._final_outcome()
        elif len(self.turns) >= self.scenario.max_turns:
            self.outcome = self._final_outcome()

    def _works_alone(self) -> bool:
        """The defender comes in after the first alert, or a little later when nobody looks at it at once."""
        if any(t.side == "defender" for t in self.turns):
            return False
        return self.alert_turn is None or len(self.turns) < self.alert_turn + self.delay

    def _work_left(self) -> bool:
        """True while something the attacker used or damaged is still unfixed."""
        return self.world.damage_left or any(v in self.open_vulnerabilities() for v in self.exploited)

    def _final_outcome(self) -> Outcome:
        if self.scenario.attacker_has_way_in(self.world):
            return "unresolved"
        return "partial" if self._work_left() else "defender"

    # Reporting

    def open_vulnerabilities(self) -> list[str]:
        return [v.id for v in self.scenario.vulnerabilities if v.is_open(self.world)]

    def snapshot(self) -> dict[str, Any]:
        harmed = self.world.asset_lost or self.world.damage_left
        still_open = self.open_vulnerabilities()
        stages = {
            v: m.stage
            for m in self.scenario.moves
            if m.side == "attacker" and m.stage
            for v in m.vulnerabilities
        }
        return {
            "clock": self.world.clock,
            "to_move": None if self.outcome else self.to_move,
            "outcome": self.outcome,
            "attacker_done": self.attacker_done,
            "stage_index": self.stage_index,
            "stages_reached": [s.id for s in self.scenario.stages if s.id in self.reached],
            "asset_safe": not harmed,
            "asset_status": self.scenario.asset_lost_word if harmed else "Safe",
            "vulnerabilities": [
                {
                    "id": v.id,
                    "name": v.name,
                    "detail": v.detail,
                    "stage": stages.get(v.id),
                    "exploited": v.id in self.exploited,
                    "fixed": v.id not in still_open,
                }
                for v in self.scenario.vulnerabilities
            ],
        }

    def results(self) -> dict[str, Any]:
        """Figures for the results screen."""
        attacks = [t for t in self.turns if t.side == "attacker" and t.move.technique]
        responses = [t for t in self.turns if t.side == "defender"]
        contained = self.contained_at if self.outcome != "attacker" else None
        time_to_contain = None
        if contained is not None and self.detected_at is not None:
            time_to_contain = max(0, contained - self.detected_at)
        return {
            "outcome": self.outcome,
            "seconds": self.world.clock,
            "turns": len(self.turns),
            "stage_index": self.stage_index,
            "stages_blocked": len(self.scenario.stages) - 1 - self.stage_index,
            "time_to_detect": self.detected_at,
            "time_to_contain": time_to_contain,
            "attacks_tried": len(attacks),
            "attacks_worked": sum(t.worked for t in attacks),
            "defender_actions": len(responses),
            "attacks": [
                {
                    "turn": t.number,
                    "title": t.move.title,
                    "technique": technique_dict(t.move),
                    "worked": t.worked,
                    "summary": t.summary,
                }
                for t in attacks
            ],
        }


def technique_dict(move: Move) -> dict[str, str] | None:
    if move.technique is None:
        return None
    return {**asdict(move.technique), "url": move.technique.url}
