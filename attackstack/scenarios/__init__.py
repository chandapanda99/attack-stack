"""Every attack the app can run. Add a new scenario module to this list."""

from ..engine.scenario import Scenario
from .denial_of_service import SCENARIO as DENIAL_OF_SERVICE
from .leaked_cloud_key import SCENARIO as LEAKED_CLOUD_KEY
from .phishing import SCENARIO as PHISHING
from .ransomware import SCENARIO as RANSOMWARE
from .sql_injection import SCENARIO as SQL_INJECTION
from .ssh_password_guessing import SCENARIO as SSH_PASSWORD_GUESSING
from .web_shell import SCENARIO as WEB_SHELL

SCENARIOS: dict[str, Scenario] = {
    s.id: s
    for s in (
        SSH_PASSWORD_GUESSING,
        SQL_INJECTION,
        WEB_SHELL,
        RANSOMWARE,
        PHISHING,
        LEAKED_CLOUD_KEY,
        DENIAL_OF_SERVICE,
    )
}
