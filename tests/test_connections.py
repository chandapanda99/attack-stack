import keyring
import pytest
from keyring.backends.fail import Keyring as NoKeyring
from pydantic import ValidationError

from attackstack.ai.connections import ConnectionInput, SettingsError, SettingsStore

KEY = "sk-not-a-real-key"


def cloud(**changes):
    data = {"name": "My AI", "kind": "openai", "model": "some-model"} | changes
    return ConnectionInput(**data)


def test_settings_survive_a_restart_and_the_key_is_not_in_the_file(store):
    connection = store.add(cloud(), KEY)
    again = SettingsStore(store.path)
    assert again.connection(connection.id) == connection
    assert again.for_role("attacker") == connection
    assert again.keys.get(connection.id) == KEY
    assert KEY not in store.path.read_text()


def test_first_connection_plays_every_role_and_later_ones_do_not(store):
    first = store.add(cloud(), KEY)
    store.add(cloud(name="Second"), KEY)
    assert set(store.settings.roles.values()) == {first.id}


def test_changing_the_address_forgets_the_key(store):
    data = cloud(kind="compatible", address="https://one.example/v1")
    connection = store.add(data, KEY)
    store.update(connection.id, data.model_copy(update={"name": "Renamed"}), None)
    assert store.keys.get(connection.id) == KEY
    store.update(connection.id, data.model_copy(update={"address": "https://two.example/v1"}), None)
    assert store.keys.get(connection.id) is None


def test_changing_the_service_needs_a_new_key(store):
    connection = store.add(cloud(), KEY)
    with pytest.raises(SettingsError):
        store.update(connection.id, cloud(kind="claude"), None)
    assert store.connection(connection.id).kind == "openai"
    assert store.keys.get(connection.id) == KEY


def test_a_key_is_never_sent_over_plain_http_to_another_computer(store):
    with pytest.raises(SettingsError):
        store.add(cloud(kind="compatible", address="http://ai.example/v1"), KEY)
    store.add(cloud(kind="compatible", address="http://localhost:1234/v1"), KEY)
    store.add(cloud(kind="ollama", address="http://192.168.1.20:11434"), None)


def test_deleting_a_connection_hands_its_roles_to_the_rules(store):
    connection = store.add(cloud(), KEY)
    store.delete(connection.id)
    assert set(store.settings.roles.values()) == {None}
    assert store.keys.get(connection.id) is None


def test_without_a_credential_store_the_key_lasts_until_the_app_closes(store):
    keyring.set_keyring(NoKeyring())
    connection = store.add(cloud(), KEY)
    assert not store.keys.remembers
    assert store.keys.get(connection.id) == KEY
    assert SettingsStore(store.path).keys.get(connection.id) is None


def test_a_damaged_settings_file_is_kept_aside(tmp_path):
    path = tmp_path / "settings.json"
    path.write_text("{broken")
    assert SettingsStore(path).settings.connections == []
    assert (tmp_path / "settings.unreadable.json").read_text() == "{broken"


@pytest.mark.parametrize("address", [None, " ", "ai.example/v1", "file:///etc/passwd"])
def test_addresses_are_checked(address):
    with pytest.raises(ValidationError):
        cloud(kind="ollama", address=address)
