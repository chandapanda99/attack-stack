"""Parts that several scenarios share: logs, attacker addresses, and moves about both."""

from __future__ import annotations

import random
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from ..engine.scenario import Command, Move, Result, Technique
from ..engine.world import Side, World

OFFICE = "203.0.113.0/24"
ATTACKER_ADDRESSES = ("192.0.2.10", "192.0.2.44", "192.0.2.91")
PROXY = Technique("T1090", "Proxy", "Command and Control")


def pick_addresses(rng: random.Random, counts: tuple[int, ...]) -> list[str]:
    """Some attackers come better prepared than others."""
    return list(ATTACKER_ADDRESSES[: rng.choice(counts)])


def stamp(clock: int) -> str:
    return f"{14 + clock // 3600}:{clock // 60 % 60:02d}:{clock % 60:02d}"


def join(items: Iterable[str]) -> str:
    return " and ".join(sorted(items))


@dataclass
class LogEntry:
    clock: int
    log: str
    # The stage this line is proof of.
    stage: str
    text: str
    address: str | None = None


@dataclass
class NetWorld(World):
    """An attacker with several addresses, and a defender with a firewall and logs."""

    addresses: list[str] = field(default_factory=lambda: list(ATTACKER_ADDRESSES))
    current: int = 0
    firewall_denies: set[str] = field(default_factory=set)
    logs: list[LogEntry] = field(default_factory=list)
    lost: bool = False
    # The share of the files or records that the attacker has.
    copied: float = 0.0
    # What the attacker has learned
    unreachable: set[str] = field(default_factory=set)
    # What the defender has learned
    seen: set[str] = field(default_factory=set)
    hostile: set[str] = field(default_factory=set)
    read_to: dict[str, int] = field(default_factory=dict)

    @property
    def asset_lost(self) -> bool:
        return self.lost

    @property
    def asset_harmed(self) -> bool:
        return self.asset_lost or self.damage_left or self.copied > 0

    @property
    def part_lost(self) -> float:
        return self.copied

    def keep_part(self, share: float) -> None:
        """The attacker keeps what a copy had fetched when it was cut off. The next copy carries on from there."""
        # Never all of it, because then the copy would have finished.
        self.copied = min(0.99, self.copied + share * (1 - self.copied))

    @property
    def left_to_copy(self) -> float:
        return 1 - self.copied

    @property
    def attack_seen(self) -> bool:
        # One odd request proves nothing.
        return bool(self.seen - {"probe"})

    @property
    def address(self) -> str:
        return self.addresses[self.current]

    @property
    def spare_addresses(self) -> list[str]:
        return self.addresses[self.current + 1 :]

    @property
    def to_block(self) -> set[str]:
        return self.hostile - self.firewall_denies

    def reachable(self, address: str) -> bool:
        return address not in self.firewall_denies

    def can_connect(self) -> bool:
        """What the attacker believes about the current address."""
        return self.address not in self.unreachable

    def some_address_gets_in(self) -> bool:
        return any(self.reachable(a) for a in [self.address, *self.spare_addresses])

    def write_log(self, log: str, stage: str, text: str, *, address: bool = True) -> None:
        self.logs.append(LogEntry(self.clock, log, stage, text, self.address if address else None))

    def read_log(self, log: str) -> list[LogEntry]:
        """The lines that are new to the defender. Reading them is how it learns."""
        lines = [entry for entry in self.logs if entry.log == log]
        new = lines[self.read_to.get(log, 0) :]
        self.read_to[log] = len(lines)
        self.seen |= {entry.stage for entry in new}
        if self.attack_seen:
            self.hostile |= {entry.address for entry in new if entry.address}
        return new

    def connect(self, command: str, error: str) -> Result | None:
        """None when the target answers. Otherwise the failed command."""
        if self.reachable(self.address):
            return None
        self.unreachable.add(self.address)
        return Result(False, [Command(command, error)], "The server no longer answers this address.")

    def attacker_address_facts(self) -> list[str]:
        if self.can_connect():
            return []
        return [
            f"The server no longer answers your address, {self.address}.",
            f"Other addresses you have left: {len(self.spare_addresses)}.",
        ]

    def defender_address_facts(self) -> list[str]:
        facts = []
        if self.to_block:
            facts.append(f"The attack comes from {join(self.to_block)}.")
        if self.firewall_denies:
            facts.append(f"You blocked {join(self.firewall_denies)}.")
        return facts


def show_log(entries: list[LogEntry]) -> str:
    lines = [f"{stamp(e.clock)} {e.address + ' ' if e.address else ''}{e.text}" for e in entries[-8:]]
    return "\n".join(lines) or "-- No new entries --"


# Moves that work the same way everywhere


def change_address(has_reason: Callable[[NetWorld], bool]) -> Move:
    def run(w: NetWorld, rng: random.Random) -> Result:
        w.current += 1
        link = f"exit-{w.current}"
        out = f"[#] ip link add {link} type wireguard\n[#] ip link set mtu 1420 up dev {link}"
        return Result(
            True,
            [Command(f"sudo wg-quick up {link}", out), Command("curl -s ifconfig.me", w.address)],
            f"The attacker now connects from {w.address}.",
        )

    return Move(
        id="change_address",
        typed=("wg-quick up",),
        side="attacker",
        title="Come back from another address",
        seconds=120,
        technique=PROXY,
        available=lambda w: not w.can_connect() and bool(w.spare_addresses) and has_reason(w),
        run=run,
        weight=lambda w: 7,
        why="They blocked my address, so I will connect through a different one.",
        next_step="Carry on from where I was stopped.",
        guide=(
            "Gets past a block on one address by connecting from another. It does not help against a server that "
            "refuses every outside address, and each spare address can be used once."
        ),
        lesson="Blocking one address stops only that address. Attackers often have several and simply switch.",
        prevention="Fix the weakness itself instead of only blocking addresses.",
    )


def block_address(prompt: str, still_open: Callable[[NetWorld], str], limit: str = "") -> Move:
    """`still_open` says what the block leaves open now, or nothing, going by what the defender knows.
    `limit` adds to the guide what a block cannot do in this attack.
    """

    def run(w: NetWorld, rng: random.Random) -> Result:
        addresses = sorted(w.to_block)
        w.firewall_denies.update(addresses)
        return Result(
            True,
            [Command(f"sudo ufw prepend deny from {a}", "Rule inserted", prompt) for a in addresses],
            f"The firewall drops everything new from {join(addresses)}. {still_open(w)}".strip(),
        )

    def check(w: NetWorld, text: str) -> str | None:
        if any(address in text for address in w.to_block):
            return None
        return "Name an address that you have seen attacking and not blocked yet."

    return Move(
        id="block_address",
        typed=("ufw deny|reject|drop from", "iptables|nft DROP|REJECT|drop|reject", "fail2ban-client banip"),
        check_typed=check,
        side="defender",
        title="Block the attacking address",
        seconds=45,
        available=lambda w: bool(w.to_block),
        run=run,
        weight=lambda w: 3,
        why="Blocking this address is the fastest way to interrupt the attack.",
        next_step="Fix the weakness before they return from somewhere else.",
        guide=(
            "Refuses new connections from the known attacking address. "
            f"It fixes no weakness, and they may return from another. {limit}"
        ).strip(),
        lesson="The firewall drops new connections from the address. It is quick, but the attacker can return from a different one.",
        prevention="Use the time a block buys you to fix the weakness itself.",
    )


def decoy(
    *,
    id: str,
    side: Side,
    title: str,
    command: str,
    output: str,
    summary: str,
    lesson: str,
    typed: tuple[str, ...],
    seconds: int = 60,
    prompt: str | None = None,
) -> Move:
    """A believable idea that does not help. It fills out the choices a person sees."""
    shown = Command(command, output, prompt or ("$" if side == "attacker" else "admin@web01:~$"))
    return Move(
        id=id,
        typed=typed,
        side=side,
        title=title,
        seconds=seconds,
        available=lambda w: True,
        run=lambda w, rng: Result(False, [shown], summary),
        weight=lambda w: 0,
        why="",
        next_step="",
        lesson=lesson,
        prevention=(
            "Follow what your own terminal has shown you, and pick the move that uses it."
            if side == "attacker"
            else "Look for proof of what the attacker did, then close exactly that."
        ),
        decoy=True,
    )
