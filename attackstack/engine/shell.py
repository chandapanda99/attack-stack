"""Reads what a person types in manual mode. It only recognizes commands and never runs any."""

from __future__ import annotations

import re
import shlex
from collections.abc import Iterable
from dataclasses import dataclass
from fnmatch import fnmatchcase

SEPARATORS = {";", "&&", "||", "&"}
SUDO_WITH_VALUE = {"-u", "-g", "-U", "--user", "--group"}


@dataclass(frozen=True)
class Typed:
    """One command, with any pipe or redirect it uses, split into words."""

    words: tuple[str, ...]
    sudo: bool = False

    @property
    def program(self) -> str:
        return self.words[0]


def read(line: str) -> list[Typed]:
    """Split a line into its commands. Raises ValueError when a quote is not closed."""
    lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    commands: list[Typed] = []
    words: list[str] = []
    for word in [*lexer, ";"]:
        if word not in SEPARATORS:
            words.append(word)
        elif words:
            command = _command(words)
            if command:
                commands.append(command)
            words = []
    return commands


def _command(words: list[str]) -> Typed | None:
    while words and re.match(r"^\w+=", words[0]):
        words = words[1:]
    # "echo ... | sudo tee file" needs administrator rights just as much as "sudo ..." does.
    sudo = "sudo" in words
    if words and words[0] == "sudo":
        rest = words[1:]
        while rest and rest[0].startswith("-"):
            if re.match(r"^(-[a-zA-Z]*l|--list)", rest[0]):
                return Typed(("sudo", *rest), True)
            rest = rest[2:] if rest[0] in SUDO_WITH_VALUE else rest[1:]
        words = rest
    if not words:
        return Typed(("sudo",), True) if sudo else None
    # /usr/bin/find and find are the same program.
    return Typed((words[0].rsplit("/", 1)[-1], *words[1:]), sudo)


def matches(pattern: str, command: Typed) -> bool:
    """Check a command against a pattern such as "passwd -l|--lock deploy".

    The first part is the program. Every other part must match some word of the command, in
    any order. "|" separates alternatives, "*" stands for any text and "~" ignores case.
    """
    program, *needed = pattern.split()
    return _fits(program, [command.program]) and all(_fits(part, command.words[1:]) for part in needed)


def _fits(part: str, words: Iterable[str]) -> bool:
    ignore_case = part.startswith("~")
    choices = part.removeprefix("~").split("|")
    return any(fnmatchcase(word.lower() if ignore_case else word, choice) for word in words for choice in choices)


def closeness(patterns: Iterable[str], command: Typed) -> int:
    """How many parts of the best fitting pattern the command has, or 0 when none fits."""
    return max((len(p.split()) for p in patterns if matches(p, command)), default=0)
