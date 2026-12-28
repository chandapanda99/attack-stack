from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from attackstack.ai.client import AIUnavailable
from attackstack.ai.connections import ConnectionInput, SettingsError, SettingsStore
from attackstack.ai.players import Players
from attackstack.ai.settings_file import FileProblem, read_file
from attackstack.server import app as server

KEY = "sk-not-a-real-key"
OPENAI = '[[service]]\nname = "Cloud"\ntype = "openai"\nmodel = "m"\n'
LOCAL = (
    '[[service]]\nname = "Local"\ntype = "ollama"\nmodel = "m"\naddress = "http://localhost:1"\n'
)


@pytest.fixture
def write(tmp_path):
    def write(text: str, encoding: str = "utf-8") -> Path:
        path = tmp_path / "ai-settings.toml"
        path.write_text(text, encoding)
        return path

    return write


@pytest.fixture
def open_store(tmp_path, write):
    def open_store(text: str, **environment: str) -> SettingsStore:
        return SettingsStore(tmp_path / "settings.json", file=read_file(write(text), environment))

    return open_store


def test_services_and_players_are_ready_at_the_start(open_store):
    players = '[players]\nattacker = "Local"\nexplanations = "rules"\n'
    store = open_store(players + OPENAI + 'key_env = "MY_KEY"\n' + LOCAL, MY_KEY=KEY)
    assert store.for_role("attacker").name == "Local"
    assert store.for_role("defender").name == "Cloud"  # Left out, so the first service.
    assert store.for_role("explainer") is None
    assert store.keys.get(store.for_role("defender").id) == KEY


def test_nothing_from_the_file_is_stored(open_store, credential_store):
    store = open_store(OPENAI + f'key = "{KEY}"\n')
    store.set_roles({"attacker": None})
    store.add(ConnectionInput(name="Mine", kind="ollama", model="m", address="http://x:1"), None)
    saved = store.path.read_text()
    assert "Mine" in saved and "Cloud" not in saved and "file-" not in saved and KEY not in saved
    assert credential_store.saved == {}


def test_removing_the_file_brings_back_the_saved_players(store, open_store):
    mine = store.add(
        ConnectionInput(name="Mine", kind="ollama", model="m", address="http://x:1"), None
    )
    with_file = open_store(LOCAL)
    assert with_file.for_role("attacker").name == "Local"
    with_file.set_roles({"attacker": None})
    assert SettingsStore(store.path).for_role("attacker") == mine


def test_services_from_the_file_are_changed_in_the_file(open_store):
    store = open_store(LOCAL)
    connection = store.connections[0]
    with pytest.raises(SettingsError):
        store.delete(connection.id)
    with pytest.raises(SettingsError):
        store.update(connection.id, ConnectionInput(**connection.model_dump()), None)


async def test_a_variable_that_is_not_set_is_named(open_store):
    store = open_store(OPENAI + 'key_env = "MY_KEY"\n')
    connection = store.connections[0]
    assert store.file.missing == {connection.id: "MY_KEY"}
    with pytest.raises(AIUnavailable, match="has no key"):
        await Players(store).test(connection)


@pytest.mark.parametrize(
    ("text", "words"),
    [
        ("", "service is missing"),
        ("[[service", "not valid TOML"),
        (OPENAI, "needs a key"),
        (OPENAI + 'adress = "x"\n', "adress is not a setting"),
        (OPENAI + f'key = "{KEY}"\nkey_env = "X"\n', "not both"),
        (LOCAL + LOCAL, "its own name"),
        (LOCAL.replace("ollama", "olama"), "type must be"),
        (LOCAL.replace("http://localhost:1", "localhost"), "must start with"),
        ('[players]\nattacker = "Nobody"\n' + LOCAL, "Nobody"),
        (
            LOCAL.replace("ollama", "compatible").replace("localhost", "ai.example")
            + f'key = "{KEY}"\n',
            "unprotected",
        ),
    ],
)
def test_mistakes_are_explained_without_showing_the_key(write, text, words):
    with pytest.raises(FileProblem, match=words) as problem:
        read_file(write(text), {})
    assert KEY not in str(problem.value)


def test_a_file_saved_by_notepad_works(write):
    assert read_file(write(LOCAL, "utf-8-sig"), {}).connections[0].name == "Local"


def test_the_example_file_works():
    example = Path(__file__).parent.parent / "ai-settings.example.toml"
    assert read_file(example, {"OPENAI_API_KEY": KEY}).missing == {}


def ask_for_settings(monkeypatch, tmp_path, path):
    monkeypatch.setattr(server, "find_file", lambda: path)
    monkeypatch.setattr(
        "attackstack.ai.connections.user_config_path", lambda *_, **__: tmp_path / "saved"
    )
    headers = {"X-Attack-Stack": "1"}
    with TestClient(server.create_app(), base_url="http://127.0.0.1", headers=headers) as client:
        return client.get("/api/settings")


def test_the_page_shows_the_file_but_not_the_key(monkeypatch, tmp_path, write):
    path = write(OPENAI + f'key = "{KEY}"\n')
    reply = ask_for_settings(monkeypatch, tmp_path, path)
    assert KEY not in reply.text
    assert reply.json()["file"] == str(path)
    assert reply.json()["connections"][0]["from_file"]
    assert reply.json()["connections"][0]["has_key"]


def test_the_app_still_starts_when_the_file_has_a_mistake(monkeypatch, tmp_path, write):
    settings = ask_for_settings(monkeypatch, tmp_path, write("[[service")).json()
    assert "not valid TOML" in settings["file_problem"]
    assert settings["connections"] == [] and settings["file"] is None
