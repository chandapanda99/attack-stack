"""Every attack the app can run. Add a new scenario module to this list."""

from ..engine.scenario import Scenario
from .ssh_password_guessing import SCENARIO as SSH_PASSWORD_GUESSING

SCENARIOS: dict[str, Scenario] = {s.id: s for s in (SSH_PASSWORD_GUESSING,)}
