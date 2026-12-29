"""New scenarios for each attack. An attack without an entry here is always played as its standard scenario."""

from __future__ import annotations

import random
from collections.abc import Collection, Sequence
from dataclasses import dataclass, replace

from ..engine.rename import rename
from ..engine.scenario import Scenario
from ..engine.variation import Guardrail, Obstacle, Odds, Unfair, balance, vary
from .denial_of_service import VARIATION as DENIAL_OF_SERVICE
from .kit import Setting, Variation, check_setting
from .leaked_cloud_key import VARIATION as LEAKED_CLOUD_KEY
from .phishing import VARIATION as PHISHING
from .ransomware import VARIATION as RANSOMWARE
from .sql_injection import VARIATION as SQL_INJECTION
from .ssh_password_guessing import VARIATION as SSH_PASSWORD_GUESSING
from .web_shell import VARIATION as WEB_SHELL

VARIATIONS: dict[str, Variation] = {
    "ssh-password-guessing": SSH_PASSWORD_GUESSING,
    "sql-injection": SQL_INJECTION,
    "web-shell": WEB_SHELL,
    "ransomware": RANSOMWARE,
    "phishing": PHISHING,
    "leaked-cloud-key": LEAKED_CLOUD_KEY,
    "denial-of-service": DENIAL_OF_SERVICE,
}


# How many protections a new scenario has.
OBSTACLES, MOST_GUARDRAILS = 2, 1
TRIES = 12
# The odds of each mix that came up so far.
_odds: dict[tuple, Odds] = {}


@dataclass(frozen=True)
class Picks:
    """The ids of the obstacles and the protections that are on from the start."""

    obstacles: tuple[str, ...]
    guardrails: tuple[str, ...] = ()


def pick(variation: Variation, rng: random.Random, avoid: Collection[str] = ()) -> Picks:
    """A random mix. Obstacles from the last scenario come up again only when nothing else is left."""
    fresh = [o.id for o in variation.obstacles if o.id not in avoid]
    used = [o.id for o in variation.obstacles if o.id in avoid]
    chosen = (rng.sample(fresh, len(fresh)) + rng.sample(used, len(used)))[:OBSTACLES]
    fitting = [g.id for g in variation.guardrails if not set(g.not_with) & set(chosen)]
    guardrails = rng.sample(fitting, min(rng.choice((0, 1, 1)), MOST_GUARDRAILS, len(fitting)))
    return Picks(tuple(chosen), tuple(guardrails))


def parts(attack: str, picks: Picks) -> tuple[list[Obstacle], list[Guardrail]]:
    """What was picked, in the order the attacker meets it. Raises ValueError when no attack is left to play."""
    variation = VARIATIONS[attack]
    obstacles = [o for o in variation.obstacles if o.id in picks.obstacles]
    guardrails = [g for g in variation.guardrails if g.id in picks.guardrails]
    for guardrail in guardrails:
        for other in guardrails:
            if other.id in guardrail.never_with:
                raise ValueError(f'"{guardrail.label}" and "{other.label}" together leave the attacker nothing to try')
    return obstacles, guardrails


def _varied(base: Scenario, picks: Picks) -> Scenario:
    return vary(base, *parts(base.id, picks), VARIATIONS[base.id].make_up)


def named(base: Scenario, words: dict[str, str], picks: Picks, rng: random.Random) -> Scenario:
    """The attack with this mix and these names, before anything is known about its odds."""
    return rename(_varied(base, picks), VARIATIONS[base.id].names(words, rng))


def odds(base: Scenario, picks: Picks) -> Odds:
    """How this mix turns out. The first time takes seconds. Names make no difference to it."""
    mix = (base.id, frozenset(picks.obstacles), frozenset(picks.guardrails))
    if mix not in _odds:
        _odds[mix] = balance(_varied(base, picks), VARIATIONS[base.id].target)
    return _odds[mix]


def build(base: Scenario, setting: Setting, picks: Picks, rng: random.Random, id_: str, *, must_be_fair: bool = True) -> Scenario:
    """A new scenario, checked and with balanced odds. Raises ValueError when the parts do not fit."""
    variation = VARIATIONS[base.id]
    check_setting(setting, variation, base)
    if must_be_fair and any(set(g.not_with) & set(picks.obstacles) for g in parts(base.id, picks)[1]):
        raise Unfair("this protection leaves the attacker too little chance with these obstacles")
    found = odds(base, picks)
    if must_be_fair and found.favors:
        raise Unfair(f"the attacker would win {found.attacker:.0%} of runs")
    ready = named(base, setting.words, picks, rng)
    return replace(
        ready,
        head_starts=found.head_starts,
        id=id_,
        name=f"{base.name}: {setting.organization}",
        story=setting.story,
        attacker_brief=f"{setting.organization}: {setting.story} {ready.attacker_brief}",
        defender_brief=f"{setting.organization}: {setting.story} {ready.defender_brief}",
    )


def build_fair(
    base: Scenario, setting: Setting, picks: Sequence[Picks], rng: random.Random, id_: str, avoid: Collection[str] = ()
) -> tuple[Scenario, Picks]:
    """Use the first of these mixes that is fair, or else a random one that is."""
    for number in range(TRIES):
        mix = picks[number] if number < len(picks) else pick(VARIATIONS[base.id], rng, avoid)
        try:
            return build(base, setting, mix, rng, id_), mix
        except Unfair:
            continue
    raise Unfair("no fair mix was found")
