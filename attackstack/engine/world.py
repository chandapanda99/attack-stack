"""The state of both simulated machines.

Nothing here touches a real network, account or file. A "command" only ever changes
the values in these classes.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import ip_address, ip_network
from typing import ClassVar, Literal

SSH = 22
Side = Literal["attacker", "defender"]


@dataclass
class Obstacles:
    """How far each side has got with the extra obstacles of a varied scenario, by obstacle id."""

    # What the attacker believes: it has run into these, found a way around these, and given up on these.
    met: set[str] = field(default_factory=set)
    passed: set[str] = field(default_factory=set)
    given_up: set[str] = field(default_factory=set)
    # What is true: the attacker got around these at least once, and the defender has closed the way around these.
    beaten: set[str] = field(default_factory=set)
    fixed: set[str] = field(default_factory=set)


@dataclass(kw_only=True)
class World:
    """What the turn loop needs to know. Each scenario adds its own machines to this."""

    clock: int = 0
    # The attacker's move under way keeps using one open connection, so a rule that refuses new ones comes too late. The
    # engine resets it when the move ends.
    connected: bool = False
    obstacles: Obstacles = field(default_factory=Obstacles)

    @property
    def asset_lost(self) -> bool:
        """The attacker has reached their goal, and nothing can undo it."""
        raise NotImplementedError

    @property
    def damage_left(self) -> bool:
        """Harm that the defender can still repair, such as files to restore."""
        return False

    @property
    def asset_harmed(self) -> bool:
        """Whether anything has happened to what the attacker is after."""
        return self.asset_lost or self.damage_left

    @property
    def part_lost(self) -> float:
        """The share that the attacker already has, from 0 to 1, when they were cut off before they had everything."""
        return 0.0

    @property
    def harm_under_way(self) -> str:
        """What is happening to it at this moment, if everybody can see that."""
        return ""

    # Everybody notices this harm. Copying leaves no trace, so a defender cannot tell how much is gone.
    harm_shows: ClassVar[bool] = False

    @property
    def attack_seen(self) -> bool:
        """The defender has found proof of an attack."""
        raise NotImplementedError


@dataclass
class FirewallRule:
    """One ufw rule. The first rule that matches a connection wins."""

    action: Literal["allow", "deny"]
    source: str = "any"
    port: int | None = None

    def matches(self, address: str, port: int) -> bool:
        if self.port is not None and self.port != port:
            return False
        return self.source == "any" or ip_address(address) in ip_network(self.source)


@dataclass
class Account:
    name: str
    password: str
    weak_password: bool = False
    locked: bool = False
    # Programs this account may run as root without a password.
    sudo_without_password: list[str] = field(default_factory=list)


@dataclass
class Session:
    """An open SSH session on the defender's machine."""

    login: str
    source: str
    terminal: str
    # Becomes "root" when the attacker escalates inside a normal user's session.
    acting_as: str


@dataclass
class LogLine:
    clock: int
    unit: Literal["ssh", "sudo"]
    text: str


@dataclass
class DefenderMachine:
    hostname: str
    address: str
    accounts: dict[str, Account]
    firewall: list[FirewallRule]
    office_network: str
    secret_file: str
    services: dict[int, tuple[str, str]]
    banned: set[str] = field(default_factory=set)
    password_logins: bool = True
    root_key_logins: bool = True
    root_keys: list[str] = field(default_factory=list)
    secret_encrypted: bool = False
    sessions: list[Session] = field(default_factory=list)
    logs: list[LogLine] = field(default_factory=list)

    def firewall_allows(self, address: str, port: int) -> bool:
        for rule in self.firewall:
            if rule.matches(address, port):
                return rule.action == "allow"
        return False

    def reachable(self, address: str, port: int = SSH) -> bool:
        if port == SSH and address in self.banned:
            return False
        return self.firewall_allows(address, port)

    def open_to_everyone(self, port: int = SSH) -> bool:
        return any(
            rule.action == "allow" and rule.source == "any" and rule.port in (None, port)
            for rule in self.firewall
        )

    def end_sessions(self, *, login: str | None = None, source: str | None = None) -> int:
        """Close matching sessions and return how many were closed."""
        keep = [
            s
            for s in self.sessions
            if (login is not None and s.login != login)
            or (source is not None and s.source != source)
        ]
        closed = len(self.sessions) - len(keep)
        self.sessions = keep
        return closed


@dataclass
class AttackerMachine:
    addresses: list[str]
    current: int = 0
    guesses_done: int = 0
    # How many rounds of guessing it takes to reach the right password.
    guesses_needed: int = 2
    stolen: bool = False
    # The share of the customer file that the attacker has.
    copied: float = 0.0

    @property
    def address(self) -> str:
        return self.addresses[self.current]

    @property
    def spare_addresses(self) -> list[str]:
        return self.addresses[self.current + 1 :]


@dataclass
class AttackerKnowledge:
    """What the attacker has learned. It is never shared with the defender."""

    ssh_found: bool = False
    password: str | None = None
    sudo_rule: bool = False
    backdoor_planted: bool = False
    # Ways in that have already failed and are not worth trying again.
    unreachable: set[str] = field(default_factory=set)
    passwords_refused: bool = False
    backdoor_refused: bool = False
    file_unreadable: bool = False


@dataclass
class DefenderKnowledge:
    """What the defender has found in its own logs and command output."""

    probe_seen: bool = False
    failed_logins_from: set[str] = field(default_factory=set)
    accepted_logins_from: set[str] = field(default_factory=set)
    # Addresses the defender has already blocked.
    blocked: set[str] = field(default_factory=set)
    sessions: set[str] = field(default_factory=set)
    root_shell_seen: bool = False
    backdoor_seen: bool = False
    logs_read_to: int = 0
    sudo_logs_read_to: int = 0

    @property
    def attack_seen(self) -> bool:
        return bool(
            self.failed_logins_from
            or self.accepted_logins_from
            or self.root_shell_seen
            or self.backdoor_seen
        )

    @property
    def hostile_addresses(self) -> set[str]:
        return self.failed_logins_from | self.accepted_logins_from


@dataclass
class SshWorld(World):
    """One server with SSH, sudo, a firewall and a customer file."""

    defender: DefenderMachine
    attacker: AttackerMachine
    attacker_knows: AttackerKnowledge = field(default_factory=AttackerKnowledge)
    defender_knows: DefenderKnowledge = field(default_factory=DefenderKnowledge)

    def log(self, unit: Literal["ssh", "sudo"], text: str) -> None:
        self.defender.logs.append(LogLine(self.clock, unit, text))

    @property
    def asset_lost(self) -> bool:
        return self.attacker.stolen

    @property
    def asset_harmed(self) -> bool:
        return self.asset_lost or self.attacker.copied > 0

    @property
    def part_lost(self) -> float:
        return self.attacker.copied

    @property
    def attack_seen(self) -> bool:
        return self.defender_knows.attack_seen

    @property
    def attacker_session(self) -> Session | None:
        """The attacker's most powerful open session, if there is one."""
        sessions = [s for s in self.defender.sessions if s.source in self.attacker.addresses]
        return max(sessions, key=lambda s: s.acting_as == "root", default=None)
