import keyring
import pytest
from keyring.backend import KeyringBackend
from keyring.errors import PasswordDeleteError

from attackstack.ai.connections import ConnectionInput, SettingsStore


class MemoryKeyring(KeyringBackend):
    priority = 1

    def __init__(self):
        super().__init__()
        self.saved = {}

    def get_password(self, service, username):
        return self.saved.get((service, username))

    def set_password(self, service, username, password):
        self.saved[service, username] = password

    def delete_password(self, service, username):
        if (service, username) not in self.saved:
            raise PasswordDeleteError
        del self.saved[service, username]


@pytest.fixture(autouse=True)
def credential_store():
    """Tests never touch the real credential store."""
    before = keyring.get_keyring()
    backend = MemoryKeyring()
    keyring.set_keyring(backend)
    yield backend
    keyring.set_keyring(before)


@pytest.fixture
def store(tmp_path):
    return SettingsStore(tmp_path / "settings.json")


@pytest.fixture
def local_ai(store):
    """A connection that plays every role."""
    data = ConnectionInput(
        name="Test AI", kind="compatible", model="test", address="http://127.0.0.1:9/v1"
    )
    return store.add(data, None)
