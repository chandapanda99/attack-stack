"""The simulated clock, the two sides working at once, and the record of what happened."""

from __future__ import annotations

import copy
import random
from dataclasses import asdict, dataclass, field, replace
from typing import Any, Literal

from .scenario import Command, Move, Scenario
from .world import Side, World

Outcome = Literal["defender", "attacker", "partial", "unresolved"]


# What brings the defender in when the attacker wastes its time instead of setting off an alert.
ROUTINE_CHECK = "A routine check found activity that nobody at work can explain."
# A command that is refused fails after this many seconds, however long the work would have taken.
REFUSED_AFTER = 20
# How much longer or shorter than usual a move can take.
PACE = (0.8, 1.2)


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
    # When it began. `clock` is when it ended.
    start: int = 0
    # The other side stopped it before it was done.
    cut: bool = False

    @property
    def background(self) -> str:
        """Teaching text that fits what happened. The lesson of an attack assumes that it worked."""
        if self.side == "attacker" and not self.worked:
            return self.move.guide or self.move.lesson
        return self.move.lesson


@dataclass
class Action:
    """What a side is busy with. Its result comes when the clock reaches `end`."""

    side: Side
    move: Move
    decision: Decision
    start: int
    end: int
    # How long this usually takes, which is what the side itself can expect.
    usual: int
    # The share that was done when the other side stopped it.
    cut_at: float | None = None


@dataclass
class Run:
    """One playthrough. Call `play` with a decision until `outcome` is set.

    Both sides work at once, and `to_move` is a side that is free to choose. `play` runs the clock until somebody is. To
    follow along one result at a time, call `begin` for each side that is free, and otherwise `land`. The clock never
    depends on how long a player thinks.
    """

    scenario: Scenario
    seed: int
    # How many times `look_after` go by after the first alert, before somebody looks at it. Drawn from the seed when left out.
    delay: int | None = None
    rng: random.Random = field(init=False)
    world: World = field(init=False)
    turns: list[Turn] = field(init=False, default_factory=list)
    # None while everybody is busy.
    to_move: Side | None = field(init=False, default="attacker")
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
    alert_at: int = field(init=False, default=0)
    # What each side is doing now.
    working: dict[Side, Action] = field(init=False, default_factory=dict)
    # When the defender started, which is when somebody looked at the alert.
    looked_at: int | None = field(init=False, default=None)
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
            if not self.alert:
                return []
            busy = "The attacker may be in the middle of something. What you finish in time can still cut it off."
            return [f"The first alert: {self.alert}", busy]
        if self.alert:
            return ["You have probably set off an alert, so the defender may be working against you at this moment."]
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
        twin.working = {side: copy.copy(action) for side, action in self.working.items()}
        return twin

    def play(self, decision: Decision) -> Turn | None:
        """Make a move. This can end without a result, because the other side has to choose first."""
        action = self.begin(decision)
        own = None
        while self.outcome is None and self.to_move is None:
            turn = self.land()
            if turn and turn.side == action.side:
                own = turn
        return own

    def _chosen(self, decision: Decision) -> Move:
        if self.outcome is not None:
            raise IllegalMove("This run has already finished.")
        possible = self.scenario.available(self.world, self.to_move, decoys=True) if self.to_move else []
        move = next((m for m in possible if m.id == decision.move_id), None)
        if move is None:
            raise IllegalMove(f"'{decision.move_id}' is not possible right now.")
        return move

    def _finish(self, move: Move, decision: Decision, start: int, cut_at: float | None = None) -> Turn:
        """Work out what the move did, and record it."""
        open_before = self.open_vulnerabilities()
        result = move.run(self.world, self.rng)
        partly = bool(cut_at and move.part)
        if partly:
            printed, note = move.part(self.world, cut_at)
            first, *rest = result.commands
            result.commands = [replace(first, output=f"{printed}\n{first.output}"), *rest]
            result.summary = f"{note} {result.summary}"

        exploited: list[str] = []
        if move.side == "attacker" and (result.worked or partly):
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
            start=start,
            cut=cut_at is not None,
        )
        self.turns.append(turn)
        self.plans[move.side] = decision.plan
        if move.side == "attacker" and self.alert_turn is None:
            self.alert = result.alert or move.alert or (ROUTINE_CHECK if move.decoy else "")
            self.alert_turn = turn.number if self.alert else None
            self.alert_at = self.world.clock
        self._update_times()
        return turn

    # On the clock

    def begin(self, decision: Decision) -> Action:
        """The side that is free starts a move. Nothing comes of it until it lands."""
        move = self._chosen(decision)
        now, usual = self.world.clock, move.usual_seconds(self.world)
        length = usual if move.steady else max(1, round(usual * self.rng.uniform(*PACE)))
        if move.stops and move.stops(self.world):
            length = min(length, REFUSED_AFTER)
        elif move.begins:
            move.begins(self.world)
        action = Action(move.side, move, decision, now, now + length, usual)
        self.working[move.side] = action
        self.to_move = self._who_is_free()
        return action

    def land(self) -> Turn | None:
        """Move the clock to the next result and return it. Returns None when the defender comes in first."""
        if self.outcome is not None or self.to_move is not None:
            raise IllegalMove("Somebody has to choose a move first.")
        action = min(self.working.values(), key=lambda a: (a.end, a.cut_at is None, a.start), default=None)
        looks_at = self.alert_at + self.delay * self.scenario.look_after
        if self.looked_at is None and self.alert and (action is None or looks_at <= action.end):
            self.world.clock = self.looked_at = max(self.world.clock, looks_at)
            self.to_move = "defender"
            return None

        self.world.clock = action.end
        del self.working[action.side]
        turn = self._finish(action.move, action.decision, action.start, action.cut_at)
        if action.side == "attacker":
            self.world.connected = False
        for busy in self.working.values():
            self._cut_off(busy)
        self._after_landing(action.side)
        return turn

    def _cut_off(self, action: Action) -> None:
        """Stop what the other side is doing if it cannot go on after what just happened."""
        if action.move.stops and action.cut_at is None and action.move.stops(self.world):
            action.cut_at = (self.world.clock - action.start) / (action.end - action.start)
            action.end = self.world.clock

    def _after_landing(self, side: Side) -> None:
        if self.world.asset_lost:
            self.outcome = "attacker"
        else:
            if self.attacker_done and side == "defender":
                self._cleanup_left -= 1
            if "attacker" not in self.working and not self.scenario.available(self.world, "attacker"):
                self.attacker_done = True
                if not self.alert:
                    self.looked_at = self.world.clock
            # The defender always gets to look, also when the attack failed by itself.
            defended = side == "defender" or bool(self.history("defender"))
            if self.attacker_done and defended and (self._cleanup_left <= 0 or not self._work_left()):
                self.outcome = self._final_outcome()
            elif len(self.turns) >= self.scenario.max_turns:
                self.outcome = self._final_outcome()
        if self.outcome:
            self.working.clear()
        self.to_move = self._who_is_free()

    def _who_is_free(self) -> Side | None:
        # A move that was just cut off ends before anybody starts something new.
        if self.outcome or any(a.cut_at is not None for a in self.working.values()):
            return None
        if "attacker" not in self.working and not self.attacker_done:
            return "attacker"
        if "defender" not in self.working and self.looked_at is not None:
            return "defender"
        return None

    def _update_times(self) -> None:
        if self.detected_at is None and self.world.attack_seen:
            self.detected_at = self.world.clock
        if self.scenario.attacker_has_way_in(self.world):
            self.contained_at = None
        elif self.contained_at is None:
            self.contained_at = self.world.clock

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
        harmed, part, now = self.world.asset_harmed, self.world.part_lost, self.world.harm_under_way
        lost_word = self.scenario.asset_lost_word
        if 0 < part < 1 and not self.world.asset_lost:
            lost_word = f"{part:.0%} {lost_word.lower()}"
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
            "asset_safe": not (harmed or now),
            "asset_status": now or (lost_word if harmed else "Safe"),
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
            # The share that got out or was damaged although the attacker was stopped.
            "part_lost": round(self.world.part_lost, 2) if self.outcome != "attacker" else 0,
            "part_damaged": self.world.harm_shows,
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
