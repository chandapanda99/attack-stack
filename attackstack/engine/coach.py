"""Helps a person play one side: the choices they see, typed commands, hints and a review."""

from __future__ import annotations

import random
from dataclasses import dataclass, replace

from . import rules, shell
from .game import Decision, Run, Turn
from .scenario import Command, Move

YOU = "You"
MIN_CHOICES, MAX_CHOICES = 3, 5
# Each move is tried out this many times. More is steadier but slower.
TRIALS = 40
# How much worse than the best move a move must do before the review calls it weaker.
MARGIN = 0.15
# How good each outcome is for the defender. The attacker's score is the rest.
OUTCOME_SCORE = {"defender": 1.0, "partial": 0.75, "unresolved": 0.35, "attacker": 0.0}
# How much of the score the defender loses when almost everything was taken before the attacker was cut off.
PART_LOST = 0.35


def possible(run: Run) -> list[Move]:
    """Every move a person can make now, including the weak ideas agents never see."""
    return run.scenario.available(run.world, run.to_move, decoys=True)


def rate(run: Run) -> dict[str, float]:
    """How well each move does, from 0 to 1, when the built-in rules play out the rest.

    This looks at the true state, so it is hindsight. Show it only after the run.
    """
    side = run.to_move
    moves = possible(run)
    ratings = {move.id: sum(_trial(run, move, n, side) for n in range(TRIALS)) / TRIALS for move in moves}
    # Waiting can happen to pay off, but a weak idea is never the best advice.
    best = max((ratings[m.id] for m in moves if not m.decoy), default=1.0)
    return {move.id: min(ratings[move.id], best) if move.decoy else ratings[move.id] for move in moves}


def _trial(run: Run, move: Move, seed: int, side: str) -> float:
    twin = run.fork(seed)
    twin.play(Decision(move.id, "", ""))
    while twin.outcome is None:
        twin.play(rules.choose(twin))
    score = OUTCOME_SCORE[twin.outcome]
    if twin.outcome != "attacker":
        score = max(0.0, score - PART_LOST * twin.world.part_lost)
    return score if side == "defender" else 1 - score


def is_weaker(move: Move, ratings: dict[str, float]) -> bool:
    return move.decoy or max(ratings.values()) - ratings[move.id] >= MARGIN


def pick_choices(run: Run, ratings: dict[str, float]) -> list[Move]:
    """Three to five moves in a random order, with the best one and at least one weaker one."""
    rng = random.Random(f"{run.seed}/{len(run.turns)}")
    moves = possible(run)
    real = [m for m in moves if not m.decoy]
    best = max(real, key=lambda m: ratings[m.id])
    others = [m for m in real if m is not best]
    rng.shuffle(others)
    chosen = [best, *others[: MAX_CHOICES - 1]]
    decoys = [m for m in moves if m.decoy]
    rng.shuffle(decoys)
    if not any(is_weaker(m, ratings) for m in chosen) and decoys:
        chosen = [*chosen[: MAX_CHOICES - 1], decoys.pop()]
    while len(chosen) < MIN_CHOICES and decoys:
        chosen.append(decoys.pop())
    rng.shuffle(chosen)
    return chosen


# Manual mode


@dataclass(frozen=True)
class Reply:
    """What a typed command gets when it does not make a move. The turn is not used up."""

    output: str
    note: str


NO_TURN = "Your turn was not used."
# Real programs that people may well try, but that change nothing here.
KNOWN_PROGRAMS = frozenset(
    "awk base64 bash cat cd chmod chown clear cp crontab curl cut date dig dmesg docker du echo env exit "
    "export file find git grep head history host hostname htop id ip iptables john kill less ln ls lsof man "
    "mkdir more mount mv mysql nano nc netstat nft nikto nmap openssl passwd ping php ping6 pkill printf ps pwd "
    "python python3 reboot rm rsync scp sed service sftp sh sort ss ssh sshd stat strace su sudo systemctl tail "
    "tar tee telnet test top touch tr traceroute ufw uname uptime useradd usermod vi vim w wc wget which who "
    "whoami whois xargs".split()
)


def interpret(run: Run, line: str) -> Move | Reply:
    """Work out which move a typed line makes, by what it would do and not by its exact text."""
    try:
        commands = shell.read(line)
    except ValueError:
        return Reply("bash: unexpected end of file while looking for a closing quote", NO_TURN)
    if not commands:
        return Reply("", "Type a command, or ask for a hint.")

    side = run.to_move
    mine = [m for m in run.scenario.moves if m.side == side]
    for command in commands:
        # "ssh -i key" also fits plain "ssh", so only the closest fits count.
        fits = {m.id: shell.closeness(m.typed, command) for m in mine}
        fitting = [m for m in mine if fits[m.id] and fits[m.id] == max(fits.values())]
        ready = [m for m in fitting if m.available(run.world)]
        if ready:
            return _checked(run, ready[0], command, line)
        if fitting:
            return Reply(
                "",
                "That is a useful command in this attack, but not now. Either it is already done, or nothing you "
                f"have found so far gives you a reason for it. {NO_TURN}",
            )
    program = commands[0].program
    if program in KNOWN_PROGRAMS | _programs(mine):
        return Reply("", f"The simulation understands {program}, but this use of it would not change anything here. {NO_TURN}")
    return Reply(f"{program}: command not found", NO_TURN)


def _checked(run: Run, move: Move, command: shell.Typed, line: str) -> Move | Reply:
    problem = move.check_typed(run.world, line) if move.check_typed else None
    if problem:
        return Reply("", f"{problem} {NO_TURN}")
    shown = _own_command(move, preview(run, move), command.program)
    if shown.text.startswith("sudo ") or "| sudo " in shown.text:
        if not command.sudo:
            return Reply(f"{command.program}: Permission denied", f"This needs administrator rights. Try sudo. {NO_TURN}")
    return move


def _programs(moves: list[Move]) -> set[str]:
    return {name for m in moves for pattern in m.typed for name in pattern.split()[0].split("|")}


def preview(run: Run, move: Move) -> list[Command]:
    """The commands a move would run, without changing the run."""
    twin = run.fork(0)
    return move.run(twin.world, twin.rng).commands


def _own_command(move: Move, commands: list[Command], program: str | None = None) -> Command:
    """The command that defines the move, when it has more than one. Prefers the program typed."""
    defining = [c for c in commands if any(shell.closeness(move.typed, part) for part in shell.read(c.text))]
    same = [c for c in defining if any(part.program == program for part in shell.read(c.text))]
    return [*same, *defining, *commands][0]


def show_typed(turn: Turn, line: str) -> None:
    """Put the person's own words in the terminal instead of the app's.

    Some moves take two commands. The app shows the ones that the person did not type.
    """
    move = turn.move
    programs = [part.program for part in shell.read(line) if shell.closeness(move.typed, part)]
    own = _own_command(move, turn.commands, programs[0] if programs else None)
    typed = " ".join(line.split())
    # "passwd: password changed." would be odd after usermod.
    speaker = own.output.partition(":")[0]
    foreign = bool(programs) and speaker in _programs([move]) and speaker != programs[0]
    turn.commands = [
        replace(c, text=typed, output="" if foreign else c.output) if c is own else c
        for c in turn.commands
        if c is own or c.text.removeprefix("sudo ") not in typed
    ]


def hint(run: Run, step: int) -> dict[str, str | None]:
    """First the idea, then the command. Uses only what the player's side knows."""
    move = max(run.options(), key=lambda m: m.weight(run.world))
    if step == 1:
        return {"text": move.why, "command": None}
    return {"text": f"{move.title}. {move.why}", "command": _own_command(move, preview(run, move)).text}


# Afterwards


@dataclass(frozen=True)
class Judged:
    """One of the person's turns beside the strongest move they had."""

    turn: Turn
    better: Move | None


def judge(turn: Turn, ratings: dict[str, float], run: Run) -> Judged:
    if not is_weaker(turn.move, ratings):
        return Judged(turn, None)
    real = {id_: score for id_, score in ratings.items() if not run.scenario.move(id_).decoy}
    return Judged(turn, run.scenario.move(max(real, key=lambda id_: real[id_])))
