"""Reads `ai-settings.toml`, so services and players are ready as soon as the app starts."""

from __future__ import annotations

import io
import os
import re
import sys
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path
from typing import Literal

from dotenv import dotenv_values
from platformdirs import user_config_path
from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError

from .connections import ROLES, Connection, ConnectionInput, Role, check_key

FILE_NAME = "ai-settings.toml"
KEYS_FILE_NAME = ".env"
RULES = "rules"
NO_KEY = "This service needs a key. Add key_env, with the name of a variable that holds it."


KeyProblem = Literal["not_set", "looks_like_a_key"]


class FileProblem(ValueError):
    """The settings file cannot be used, with a message for the user."""


class _Service(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    type: str
    model: str
    reasoning_effort: str | None = None
    address: str | None = None
    api_version: str | None = None
    # Hidden like the key, because people paste the key itself here by mistake.
    key_env: SecretStr | None = None
    key: SecretStr | None = None


class _Players(BaseModel):
    model_config = ConfigDict(extra="forbid")

    attacker: str | None = None
    defender: str | None = None
    explanations: str | None = None
    scenarios: str | None = None


class _File(BaseModel):
    model_config = ConfigDict(extra="forbid")

    service: list[_Service] = Field(min_length=1)
    players: _Players = _Players()


@dataclass
class FileSettings:
    path: Path
    connections: list[Connection] = field(default_factory=list)
    roles: dict[Role, str | None] = field(default_factory=lambda: dict.fromkeys(ROLES))  # type: ignore[bad-assignment]
    keys: dict[str, str] = field(default_factory=dict)
    # Why a service has no key, by connection id. Never what the file says in key_env.
    key_problems: dict[str, KeyProblem] = field(default_factory=dict)

    @property
    def place(self) -> str:
        return describe_place(self.path)


def find_file() -> Path | None:
    """The file in the project folder, or else the one in the user's settings folder."""
    places = [user_config_path("AttackStack", appauthor=False) / FILE_NAME]
    if not getattr(sys, "frozen", False):
        places.insert(0, Path(__file__).resolve().parents[2] / FILE_NAME)
    return next((place for place in places if place.is_file()), None)


def describe_place(path: Path) -> str:
    """Which file this is, without showing the full path."""
    in_project = path.parent == Path(__file__).resolve().parents[2]
    return f"{FILE_NAME} in {'the project folder' if in_project else 'your settings folder'}"


def read_file(path: Path, environment: Mapping[str, str] = os.environ) -> FileSettings:
    try:
        # Notepad and PowerShell can put a marker at the start, which utf-8-sig skips.
        content = _File.model_validate(tomllib.loads(path.read_text("utf-8-sig")))
    except OSError:
        raise FileProblem("The file could not be opened.") from None
    except ValidationError as problem:
        raise FileProblem(_describe(problem)) from None
    except UnicodeDecodeError:
        raise FileProblem("Save the file as UTF-8 text.") from None
    except tomllib.TOMLDecodeError as problem:
        raise FileProblem(f"The file is not valid TOML: {problem}.") from None

    keys_file = _read_keys_file(path.with_name(KEYS_FILE_NAME))
    loaded = FileSettings(path)
    by_name: dict[str, str] = {}
    for service in content.service:
        connection, key = _connection(service, environment, keys_file)
        if connection.name in by_name or connection.name.lower() == RULES:
            raise FileProblem(f'Give every service its own name. "{connection.name}" is taken.')
        by_name[connection.name] = connection.id
        loaded.connections.append(connection)
        if key:
            loaded.keys[connection.id] = key
        elif service.key_env:
            name = service.key_env.get_secret_value()
            loaded.key_problems[connection.id] = (
                "looks_like_a_key" if _looks_like_a_key(name) else "not_set"
            )

    chosen: dict[Role, str | None] = {
        "attacker": content.players.attacker,
        "defender": content.players.defender,
        "explainer": content.players.explanations,
        "writer": content.players.scenarios,
    }
    for role, name in chosen.items():
        if name is None:
            loaded.roles[role] = loaded.connections[0].id
        elif name.strip().lower() == RULES:
            loaded.roles[role] = None
        elif name.strip() in by_name:
            loaded.roles[role] = by_name[name.strip()]
        else:
            raise FileProblem(f'[players] names "{name}", but no service has that name.')
    return loaded


def _read_keys_file(path: Path) -> dict[str, str]:
    """The variables in a .env file beside the settings file. The app's own stay as they are."""
    if not path.is_file():
        return {}
    try:
        content = path.read_bytes()
        # Windows PowerShell writes UTF-16 when it creates a file with > or Out-File.
        utf_16 = content.startswith((b"\xff\xfe", b"\xfe\xff"))
        text = content.decode("utf-16" if utf_16 else "utf-8-sig")
    except OSError:
        raise FileProblem(f"The {KEYS_FILE_NAME} file beside it could not be opened.") from None
    except UnicodeDecodeError:
        raise FileProblem(f"Save the {KEYS_FILE_NAME} file beside it as UTF-8 text.") from None
    values = dotenv_values(stream=io.StringIO(text), interpolate=False)
    return {name: value for name, value in values.items() if value}


def _connection(
    service: _Service, environment: Mapping[str, str], keys_file: Mapping[str, str]
) -> tuple[Connection, str | None]:
    where = f'Service "{service.name}"'
    if service.key and service.key_env:
        raise FileProblem(f"{where}: use key_env or key, not both.")
    try:
        data = ConnectionInput(
            name=service.name,
            kind=service.type,  # type: ignore[arg-type]
            model=service.model,
            reasoning_effort=service.reasoning_effort,  # type: ignore[arg-type]
            address=service.address,
            api_version=service.api_version,
        )
    except ValidationError as problem:
        raise FileProblem(f"{where}: {_describe(problem)}") from None
    identity = sha256(data.name.encode()).hexdigest()[:16]
    connection = Connection(id=f"file-{identity}", **data.model_dump())

    if service.key_env:
        name = service.key_env.get_secret_value().strip()
        key = environment.get(name, "").strip() or keys_file.get(name, "").strip() or None
    else:
        key = service.key.get_secret_value().strip() or None if service.key else None
    # A variable that is not set is shown as a missing key, so the rest still loads.
    if key or not service.key_env:
        try:
            check_key(connection, key, NO_KEY)
        except ValueError as problem:
            raise FileProblem(f"{where}: {problem}") from None
    return connection, key


def _looks_like_a_key(name: str) -> bool:
    name = name.strip()
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
        return True
    return len(name) >= 24 and "_" not in name and any(c.isdigit() for c in name)


def _describe(problem: ValidationError) -> str:
    """One mistake in plain words. It never repeats a value, which could be a key."""
    first = problem.errors(include_input=False, include_url=False)[0]
    place = [str(part + 1) if isinstance(part, int) else str(part) for part in first["loc"]]
    name = "type" if place[-1:] == ["kind"] else " ".join(place)
    match first["type"]:
        case "value_error":
            return str(first["msg"]).removeprefix("Value error, ")
        case "missing":
            return f"{name} is missing."
        case "extra_forbidden":
            return f"{name} is not a setting. Check the spelling."
        case "literal_error" if name == "reasoning_effort":
            return f"{name} must be minimal, low, medium, high, xhigh or max."
        case "literal_error":
            return f"{name} must be openai, azure, claude, ollama or compatible."
        case _:
            return f"Check {name}."
