"""Saved AI connections, who plays which role, and where keys are kept."""

from __future__ import annotations

import json
from ipaddress import ip_address
from pathlib import Path
from typing import Literal, Self
from urllib.parse import urlparse
from uuid import uuid4

import keyring
from keyring.backends import fail
from keyring.errors import KeyringError, PasswordDeleteError
from platformdirs import user_config_path
from pydantic import BaseModel, Field, field_validator, model_validator

Kind = Literal["openai", "azure", "claude", "ollama", "compatible"]
Role = Literal["attacker", "defender", "explainer"]
ROLES: tuple[Role, ...] = ("attacker", "defender", "explainer")

NEEDS_ADDRESS = {"azure", "ollama", "compatible"}
NEEDS_KEY = {"openai", "azure", "claude"}
KEYRING_SERVICE = "AttackStack"


class ConnectionInput(BaseModel):
    """What the user fills in. The key travels separately and is never saved here."""

    name: str = Field(min_length=1, max_length=60)
    kind: Kind
    model: str = Field(min_length=1, max_length=200)
    address: str | None = None
    api_version: str | None = None

    @field_validator("name", "model", "address", "api_version", mode="before")
    @classmethod
    def _trim(cls, value: object) -> object:
        return (value.strip() or None) if isinstance(value, str) else value

    @model_validator(mode="after")
    def _check_address(self) -> Self:
        if self.kind not in NEEDS_ADDRESS:
            self.address = None
        elif not self.address:
            raise ValueError("Enter the address of the AI service.")
        else:
            parsed = urlparse(self.address)
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                raise ValueError("The address must start with http:// or https://.")
        if self.kind != "azure":
            self.api_version = None
        return self

    @property
    def is_encrypted_or_local(self) -> bool:
        if self.address is None:
            return True
        parsed = urlparse(self.address)
        return parsed.scheme == "https" or is_loopback(parsed.hostname or "")


class Connection(ConnectionInput):
    id: str = Field(default_factory=lambda: uuid4().hex)


class Settings(BaseModel):
    connections: list[Connection] = []
    # None means the built-in rules play that role.
    roles: dict[Role, str | None] = Field(default_factory=lambda: dict.fromkeys(ROLES))


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False


class KeyStore:
    """Keys live in the operating system's credential store, never in a file.

    If the computer has no such store, keys are kept in memory until the app closes.
    """

    def __init__(self) -> None:
        self._memory: dict[str, str] = {}

    @property
    def remembers(self) -> bool:
        return not isinstance(keyring.get_keyring(), fail.Keyring)

    def get(self, connection_id: str) -> str | None:
        if connection_id in self._memory:
            return self._memory[connection_id]
        try:
            return keyring.get_password(KEYRING_SERVICE, connection_id)
        except KeyringError:
            return None

    def set(self, connection_id: str, key: str) -> None:
        self._memory.pop(connection_id, None)
        try:
            keyring.set_password(KEYRING_SERVICE, connection_id, key)
        except KeyringError:
            self._memory[connection_id] = key

    def delete(self, connection_id: str) -> None:
        self._memory.pop(connection_id, None)
        try:
            keyring.delete_password(KEYRING_SERVICE, connection_id)
        except (PasswordDeleteError, KeyringError):
            pass


class SettingsError(ValueError):
    """A settings change that cannot be saved, with a message for the user."""


class SettingsStore:
    def __init__(self, path: Path | None = None, keys: KeyStore | None = None) -> None:
        self.path = path or user_config_path("AttackStack", appauthor=False) / "settings.json"
        self.keys = keys or KeyStore()
        self.settings = self._load()

    def _load(self) -> Settings:
        try:
            return Settings.model_validate(json.loads(self.path.read_text("utf-8")))
        except FileNotFoundError:
            return Settings()
        except ValueError:
            # Keep the unreadable file so nothing is lost, and start fresh.
            self.path.replace(self.path.with_suffix(".unreadable.json"))
            return Settings()

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        draft = self.path.with_suffix(".tmp")
        draft.write_text(self.settings.model_dump_json(indent=2), "utf-8")
        draft.replace(self.path)

    def connection(self, connection_id: str) -> Connection:
        for connection in self.settings.connections:
            if connection.id == connection_id:
                return connection
        raise KeyError(connection_id)

    def for_role(self, role: Role) -> Connection | None:
        connection_id = self.settings.roles.get(role)
        return self.connection(connection_id) if connection_id else None

    def add(self, data: ConnectionInput, key: str | None) -> Connection:
        connection = Connection(**data.model_dump())
        self._check_key(connection, key)
        first = not self.settings.connections
        self.settings.connections.append(connection)
        if first:
            self.settings.roles = dict.fromkeys(ROLES, connection.id)
        if key:
            self.keys.set(connection.id, key)
        self._save()
        return connection

    def update(self, connection_id: str, data: ConnectionInput, key: str | None) -> Connection:
        old = self.connection(connection_id)
        connection = Connection(id=connection_id, **data.model_dump())
        # A saved key must never be sent somewhere the user did not enter it for.
        moved = (old.kind, old.address) != (connection.kind, connection.address)
        self._check_key(connection, key or (None if moved else self.keys.get(connection_id)))
        if key:
            self.keys.set(connection_id, key)
        elif moved:
            self.keys.delete(connection_id)
        index = self.settings.connections.index(old)
        self.settings.connections[index] = connection
        self._save()
        return connection

    def delete(self, connection_id: str) -> None:
        self.settings.connections.remove(self.connection(connection_id))
        self.settings.roles = {
            role: None if used == connection_id else used
            for role, used in self.settings.roles.items()
        }
        self.keys.delete(connection_id)
        self._save()

    def set_roles(self, roles: dict[Role, str | None]) -> None:
        for connection_id in roles.values():
            if connection_id is not None:
                self.connection(connection_id)
        self.settings.roles = {**self.settings.roles, **roles}
        self._save()

    @staticmethod
    def _check_key(connection: Connection, key: str | None) -> None:
        if connection.kind in NEEDS_KEY and not key:
            raise SettingsError("Enter the key for this service.")
        if key and not connection.is_encrypted_or_local:
            raise SettingsError(
                "This address starts with http://, so your key would be sent unprotected. "
                "Use an https:// address."
            )
