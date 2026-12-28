"""Reads `ai-settings.toml`, so services and players are ready as soon as the app starts."""

from __future__ import annotations

import os
import sys
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path

from platformdirs import user_config_path
from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError

from .connections import ROLES, Connection, ConnectionInput, Role, check_key

FILE_NAME = "ai-settings.toml"
RULES = "rules"
NO_KEY = "This service needs a key. Add key_env, with the name of a variable that holds it."


class FileProblem(ValueError):
    """The settings file cannot be used, with a message for the user."""


class _Service(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    type: str
    model: str
    address: str | None = None
    api_version: str | None = None
    key_env: str | None = None
    key: SecretStr | None = None


class _Players(BaseModel):
    model_config = ConfigDict(extra="forbid")

    attacker: str | None = None
    defender: str | None = None
    explanations: str | None = None


class _File(BaseModel):
    model_config = ConfigDict(extra="forbid")

    service: list[_Service] = Field(min_length=1)
    players: _Players = _Players()


@dataclass
class FileSettings:
    path: Path
    connections: list[Connection] = field(default_factory=list)
    roles: dict[Role, str | None] = field(default_factory=lambda: dict.fromkeys(ROLES))
    keys: dict[str, str] = field(default_factory=dict)
    # Environment variables that a service names but that are not set, by connection id.
    missing: dict[str, str] = field(default_factory=dict)


def find_file() -> Path | None:
    """The file in the project folder, or else the one in the user's settings folder."""
    places = [user_config_path("AttackStack", appauthor=False) / FILE_NAME]
    if not getattr(sys, "frozen", False):
        places.insert(0, Path(__file__).resolve().parents[2] / FILE_NAME)
    return next((place for place in places if place.is_file()), None)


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

    loaded = FileSettings(path)
    by_name: dict[str, str] = {}
    for service in content.service:
        connection, key = _connection(service, environment)
        if connection.name in by_name or connection.name.lower() == RULES:
            raise FileProblem(f'Give every service its own name. "{connection.name}" is taken.')
        by_name[connection.name] = connection.id
        loaded.connections.append(connection)
        if key:
            loaded.keys[connection.id] = key
        elif service.key_env:
            loaded.missing[connection.id] = service.key_env

    chosen: dict[Role, str | None] = {
        "attacker": content.players.attacker,
        "defender": content.players.defender,
        "explainer": content.players.explanations,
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


def _connection(service: _Service, environment: Mapping[str, str]) -> tuple[Connection, str | None]:
    where = f'Service "{service.name}"'
    if service.key and service.key_env:
        raise FileProblem(f"{where}: use key_env or key, not both.")
    try:
        data = ConnectionInput(
            name=service.name,
            kind=service.type,  # type: ignore[arg-type]
            model=service.model,
            address=service.address,
            api_version=service.api_version,
        )
    except ValidationError as problem:
        raise FileProblem(f"{where}: {_describe(problem)}") from None
    identity = sha256(data.name.encode()).hexdigest()[:16]
    connection = Connection(id=f"file-{identity}", **data.model_dump())

    if service.key_env:
        key = environment.get(service.key_env, "").strip() or None
    else:
        key = service.key.get_secret_value().strip() or None if service.key else None
    # A variable that is not set is shown as a missing key, so the rest still loads.
    if key or not service.key_env:
        try:
            check_key(connection, key, NO_KEY)
        except ValueError as problem:
            raise FileProblem(f"{where}: {problem}") from None
    return connection, key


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
        case "literal_error":
            return f"{name} must be openai, azure, claude, ollama or compatible."
        case _:
            return f"Check {name}."
