"""What an attack offers for making new scenarios, and the check on a scenario that somebody wrote."""

from __future__ import annotations

import random
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from ..engine.scenario import Scenario
from ..engine.variation import TARGET, Guardrail, Obstacle
from ..engine.world import World


@dataclass(frozen=True)
class Word:
    """Something the scenario can call by another name."""

    id: str
    # What the field for it is called on the page.
    label: str
    meaning: str
    # The name in the standard scenario.
    usual: str
    # One lower-case word, because it is also part of a file name, an address or a command.
    one_word: bool = True


@dataclass(frozen=True)
class Setting:
    """Who is attacked, and what things are called there. An AI can write one."""

    organization: str
    story: str
    words: Mapping[str, str]


@dataclass(frozen=True)
class Variation:
    words: tuple[Word, ...]
    # Turns the words into every phrase to replace. It may add details of its own, such as an address.
    names: Callable[[Mapping[str, str], random.Random], dict[str, str]]
    obstacles: tuple[Obstacle, ...]
    guardrails: tuple[Guardrail, ...]
    # Settings for when no AI writes one.
    prepared: tuple[Setting, ...]
    # How often the attacker should win.
    target: float = TARGET
    # What the attacker gets in return for the moves that obstacles cost.
    make_up: Callable[[World, random.Random], None] = lambda w, rng: None


ONE_WORD = re.compile(r"[a-z][a-z0-9]{2,13}")
PHRASE = re.compile(r"[A-Za-z][A-Za-z]*(?:[ -][A-Za-z]+){0,3}")
ORGANIZATION = re.compile(r"[A-Z0-9][A-Za-z0-9 &'.,-]{1,48}[A-Za-z0-9.]")
MAX_PHRASE, STORY_LENGTH = 30, (40, 400)
# Names that would clash with something real on the simulated machines.
TAKEN = frozenset(
    "admin administrator root backup nobody daemon guest user users mysql nginx php ssh sshd sudo www data tmp srv var etc usr bin home "
    "log logs uploads upload shares backups nightly attacker defender office staff public server localhost html http https index "
    "password passwords config theme curl wget the and for not you your with from".split()
)


def check_setting(setting: Setting, variation: Variation, scenario: Scenario) -> None:
    """Raises ValueError, with what to change, when a setting does not fit the attack."""
    for field, problem in setting_problems(setting, variation, scenario).items():
        raise ValueError(f"{field}: {problem}")


def setting_problems(setting: Setting, variation: Variation, scenario: Scenario) -> dict[str, str]:
    """What to change in each field that does not fit the attack. A word's field is its id."""
    problems = {}
    if not ORGANIZATION.fullmatch(setting.organization):
        problems["organization"] = "Use a plain name of 3 to 50 letters, digits and spaces that starts with a capital letter or a digit."
    shortest, longest = STORY_LENGTH
    if not shortest <= len(setting.story) <= longest or re.search(r"[<>{}\\`\n]|https?:|www\.", setting.story):
        problems["story"] = f"Write {shortest} to {longest} characters of plain text, without links or symbols such as < and {{."

    usual = {w.usual for w in variation.words}
    actions = [*scenario.moves, *(a for o in variation.obstacles for a in (o.around, o.fix))]
    in_commands = {part for a in actions for t in a.typed for part in re.findall(r"[a-z][a-z0-9-]+", t)}
    taken = (TAKEN | in_commands) - usual
    seen: dict[str, Word] = {}
    for word in variation.words:
        value = setting.words.get(word.id, "")
        if word.one_word and value != word.usual and not ONE_WORD.fullmatch(value):
            problems[word.id] = "Use one lower-case word of 3 to 14 letters or digits that starts with a letter, without spaces."
            continue
        if not word.one_word and (len(value) > MAX_PHRASE or not PHRASE.fullmatch(value)):
            problems[word.id] = f"Use one to four plain words, at most {MAX_PHRASE} letters in all."
            continue
        if value.lower() in taken:
            problems[word.id] = f'Use another word. The simulation already uses "{value}" for something else.'
            continue
        other = seen.setdefault(value.lower(), word)
        # A document and its file can share a name when they already do in the standard scenario.
        if other.usual.lower() != word.usual.lower():
            problems[word.id] = f'Use another word. "{other.label}" is already "{value}".'
    return problems


def an_address(rng: random.Random) -> str:
    """An address from the same range as the standard ones, which is reserved for documentation."""
    return f"198.51.100.{rng.randrange(60, 250)}"


def a_password(rng: random.Random) -> str:
    first = rng.choice(("Copper", "Willow", "Meadow", "Lantern", "Pebble", "Saffron", "Juniper", "Marble"))
    second = rng.choice(("Falcon", "Teapot", "Bridge", "Comet", "Violin", "Orchard", "Compass", "Glacier"))
    return f"{first}-{second}-{rng.randrange(11, 99)}"


def a_count(rng: random.Random, low: int, high: int) -> str:
    return f"{rng.randrange(low, high):,}"
