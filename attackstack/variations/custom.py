"""Scenarios that the user builds: checked, saved on this computer, and shared as files."""

from __future__ import annotations

import random
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, Field, ValidationError, field_validator

from ..engine.scenario import Scenario
from ..scenarios import SCENARIOS
from . import VARIATIONS, Picks, build, named, parts
from .kit import Setting, setting_problems


class CustomScenario(BaseModel):
    """What the user chose. It holds no commands or results, so a file from somebody else cannot add any."""

    attack: str
    organization: str = Field(default="", max_length=200)
    story: str = Field(default="", max_length=5000)
    words: dict[str, str] = Field(default={}, max_length=40)
    obstacles: list[str] = Field(default=[], max_length=40)
    guardrails: list[str] = Field(default=[], max_length=40)

    @field_validator("organization", "story")
    @classmethod
    def _tidy(cls, text: str) -> str:
        return " ".join(text.split())

    @field_validator("words")
    @classmethod
    def _tidy_words(cls, words: dict[str, str]) -> dict[str, str]:
        return {id_: " ".join(word.split()) for id_, word in words.items()}

    @property
    def setting(self) -> Setting:
        return Setting(self.organization, self.story, self.words)

    @property
    def picks(self) -> Picks:
        return Picks(tuple(self.obstacles), tuple(self.guardrails))

    def problems(self) -> dict[str, str]:
        """What to change, for each field that is not right yet."""
        variation = VARIATIONS.get(self.attack)
        if variation is None:
            return {"attack": "This version of Attack Stack does not have that attack."}
        problems = setting_problems(self.setting, variation, SCENARIOS[self.attack])
        for field, chosen, known in (
            ("obstacles", self.obstacles, variation.obstacles),
            ("guardrails", self.guardrails, variation.guardrails),
        ):
            if set(chosen) - {part.id for part in known}:
                problems[field] = "This version of Attack Stack does not have one of these."
        try:
            parts(self.attack, self.picks)
        except ValueError as problem:
            problems["guardrails"] = f"{problem}. Turn one of them off."
        return problems

    def preview(self) -> Scenario | None:
        """What it is about, without the wait for its odds. None when something has to change first."""
        if self.problems():
            return None
        return named(SCENARIOS[self.attack], self.words, self.picks, random.Random(0))

    def build(self, rng: random.Random) -> Scenario:
        """Ready to play. The odds may favor one side, because that can be what the user wants."""
        base = SCENARIOS[self.attack]
        return build(base, self.setting, self.picks, rng, f"{base.id}-{uuid4().hex}", must_be_fair=False)


class ScenarioFile(CustomScenario):
    """How a scenario is saved. A shared file looks the same."""

    format: Literal["attack-stack-scenario"] = "attack-stack-scenario"
    version: Literal[1] = 1


class NotReady(ValueError):
    """The scenario cannot be saved yet. `fields` says what to change."""

    def __init__(self, fields: Mapping[str, str]) -> None:
        super().__init__("Some fields need a change before this scenario can be saved.")
        self.fields = dict(fields)


class BadFile(ValueError):
    """The file is not a scenario that this version can use."""


def read_shared(content: Any) -> CustomScenario:
    """Check a file that somebody shared."""
    if not isinstance(content, dict) or content.get("format") != "attack-stack-scenario":
        raise BadFile("That is not an Attack Stack scenario file. Choose one that was saved with Download.")
    if content.get("version") != 1:
        raise BadFile("That scenario was made with a newer Attack Stack. Update the app, then open the file again.")
    try:
        file = ScenarioFile.model_validate(content)
    except ValidationError:
        raise BadFile("That scenario file is damaged. Ask for a new copy.") from None
    if problems := file.problems():
        field, problem = next(iter(problems.items()))
        raise BadFile(f"That scenario cannot be used, because of its {field.replace('_', ' ')}. {problem}")
    return file


class Library:
    """The user's scenarios, one file each."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder

    def all(self) -> tuple[dict[str, CustomScenario], int]:
        """Every scenario by id, the last saved first, and how many files could not be read."""
        found, unreadable = {}, 0
        for path in sorted(self.folder.glob("*.json"), key=lambda p: p.stat().st_mtime_ns, reverse=True):
            try:
                scenario = ScenarioFile.model_validate_json(path.read_bytes())
            except (ValidationError, OSError):
                scenario = None
            if scenario and scenario.attack in VARIATIONS:
                found[path.stem] = scenario
            else:
                unreadable += 1
        return found, unreadable

    def get(self, id_: str) -> CustomScenario:
        """Raises KeyError when there is no such scenario."""
        try:
            return ScenarioFile.model_validate_json(self._path(id_).read_bytes())
        except (ValidationError, OSError):
            raise KeyError(id_) from None

    def save(self, scenario: CustomScenario, id_: str | None = None) -> str:
        """Raises NotReady when a field needs a change."""
        if problems := scenario.problems():
            raise NotReady(problems)
        if id_ is None:
            id_ = uuid4().hex
        else:
            self.get(id_)
        self.folder.mkdir(parents=True, exist_ok=True)
        path = self._path(id_)
        draft = path.with_suffix(".tmp")
        draft.write_text(as_file(scenario).model_dump_json(indent=2), "utf-8")
        draft.replace(path)
        return id_

    def add_shared(self, content: Any) -> str:
        """Save a shared file. Opening the same one twice keeps one copy."""
        scenario = read_shared(content)
        for id_, known in self.all()[0].items():
            if as_file(known) == as_file(scenario):
                return id_
        return self.save(scenario)

    def delete(self, id_: str) -> None:
        self.get(id_)
        self._path(id_).unlink()

    def _path(self, id_: str) -> Path:
        # An id comes from the page, so it must not be able to name another folder.
        if not re.fullmatch(r"[0-9a-f]{32}", id_):
            raise KeyError(id_)
        return self.folder / f"{id_}.json"


def as_file(scenario: CustomScenario) -> ScenarioFile:
    return ScenarioFile(**scenario.model_dump(include=set(CustomScenario.model_fields)))
