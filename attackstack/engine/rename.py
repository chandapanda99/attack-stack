"""Gives a scenario new names, in everything it prints and everything a person can type."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import replace

from .scenario import Command, Move, Result, Scenario

# These start with a vowel but sound like a consonant: "a university", "a one-page form".
SOUNDS_LIKE_A_CONSONANT = re.compile(r"(uni|use|usu|uti|eu|one\b)", re.I)


def article(word: str) -> str:
    return "an" if word[:1].lower() in tuple("aeiou") and not SOUNDS_LIKE_A_CONSONANT.match(word) else "a"


class Renamer:
    """Replaces whole words and phrases in one pass, so a new name is never replaced again.

    A lower-case entry also covers the same words at the start of a sentence. "a" and "an" follow the new word.
    An entry that maps a phrase to itself protects it from shorter entries.
    """

    def __init__(self, names: Mapping[str, str]) -> None:
        self._names = dict(names)
        for old, new in names.items():
            self._names.setdefault(_capital(old), _capital(new))
        longest_first = sorted(self._names, key=len, reverse=True)
        words = "|".join(re.escape(w) for w in longest_first)
        self._pattern = re.compile(rf"(?<![A-Za-z0-9])(?:(?<!-)([Aa])n? )?({words})(?![A-Za-z0-9])") if words else None

    def __call__(self, text: str) -> str:
        return self._pattern.sub(self._swap, text) if self._pattern else text

    def _swap(self, match: re.Match[str]) -> str:
        new = self._names[match[2]]
        if match[1] is None:
            return new
        return match[1] + article(new)[1:] + " " + new

    def reversed(self) -> Renamer:
        return Renamer({new: old for old, new in self._names.items()})


def _capital(text: str) -> str:
    return text[:1].upper() + text[1:]


def align(output: str) -> str:
    """Line up the columns of a printed table again after its words changed."""
    lines = output.split("\n")
    start = 0
    while start < len(lines):
        end = start
        while end < len(lines) and re.fullmatch(r"\|.*\|", lines[end]):
            end += 1
        rows = [[cell.strip() for cell in line[1:-1].split("|")] for line in lines[start:end]]
        if len(rows) > 1 and len({len(row) for row in rows}) == 1:
            widths = [max(map(len, column)) for column in zip(*rows, strict=True)]
            lines[start:end] = [
                "| " + " | ".join(cell.ljust(width) for cell, width in zip(row, widths, strict=True)) + " |" for row in rows
            ]
        start = end + 1
    return "\n".join(lines)


def rename(scenario: Scenario, names: Mapping[str, str]) -> Scenario:
    """The same scenario in other words. What happens in it does not change."""
    say, back = Renamer(names), Renamer(names).reversed()

    def result(r: Result) -> Result:
        commands = [Command(say(c.text), align(say(c.output)), say(c.prompt)) for c in r.commands]
        return Result(r.worked, commands, say(r.summary), say(r.alert))

    def move(m: Move) -> Move:
        check, part = m.check_typed, m.part
        return replace(
            m,
            title=say(m.title),
            run=lambda w, rng: result(m.run(w, rng)),
            lesson=say(m.lesson),
            prevention=say(m.prevention),
            why=say(m.why),
            next_step=say(m.next_step),
            guide=say(m.guide),
            alert=say(m.alert),
            typed=tuple(say(t) for t in m.typed),
            part=part and (lambda w, share: tuple(say(text) for text in part(w, share))),
            check_typed=check and (lambda w, line: (problem := check(w, back(line))) and say(problem)),
        )

    texts = ("name", "summary", "attacker_goal", "defender_goal", "asset", "attacker_brief", "defender_brief")
    return replace(
        scenario,
        **{field: say(getattr(scenario, field)) for field in (*texts, "attacker_prompt", "defender_prompt")},
        vulnerabilities=tuple(replace(v, name=say(v.name), detail=say(v.detail)) for v in scenario.vulnerabilities),
        moves=tuple(move(m) for m in scenario.moves),
        situation=lambda w, side: [say(fact) for fact in scenario.situation(w, side)],
    )
