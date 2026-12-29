"""New scenarios for the SSH password guessing attack."""

from __future__ import annotations

import random
from collections.abc import Mapping

from ..engine.scenario import Command, Result, Technique
from ..engine.variation import Action, Guardrail, Obstacle
from ..engine.world import SshWorld
from ..scenarios.ssh_password_guessing import (
    FILE_SIZE,
    GUESS,
    TARGET,
    USER,
    _account,
    _backdoor_works,
    _blocked,
    _can_try_passwords,
    _closed,
    _is_root,
    _key_copy_ended,
    _no_answer,
    _no_session,
    _password_works,
    _port,
)
from .kit import Setting, Variation, Word, an_address

FILE_PASSWORDS = Technique("T1552.001", "Credentials In Files", "Credential Access")
UNIX_SHELL = Technique("T1059.004", "Unix Shell", "Execution")
SWITCH_OFF = Technique("T1562.001", "Disable or Modify Tools", "Defense Evasion")


def _online(w: SshWorld) -> bool:
    return not _no_answer(w)


def _from_outside(tool: str):
    def send(w: SshWorld, text: str) -> tuple[str, Result | None]:
        error = _blocked(w, tool)
        return text, error and Result(False, [Command(text, error)], "The server no longer answers this address.")

    return send


def _in_session(prompt: str):
    def send(w: SshWorld, text: str) -> tuple[str, Result | None]:
        return text, _closed(text, prompt) if _no_session(w) else None

    return send


def _failed_guesses(w: SshWorld) -> None:
    for port in (50110, 50112, 50114):
        w.log("ssh", f"Failed password for {USER} from {w.attacker.address} port {port} ssh2")


def _missing_code(w: SshWorld) -> None:
    w.log("ssh", f"Failed verification code for {USER} from {w.attacker.address} port {_port(random.Random(1))} ssh2")


def _in_user_session(w: SshWorld) -> bool:
    s = w.attacker_session
    return s is not None and s.login == USER and not _is_root(w)


OBSTACLES = (
    Obstacle(
        id="login_limit",
        label="Login limit",
        stage="Beat limit",
        idea="The server refuses an address after a few wrong passwords in a minute, but it forgets them a minute later.",
        blocks=("guess_password",),
        error="[ERROR] all connections were closed: too many failed logins",
        refusal="The server cut the attacker off after a few wrong passwords.",
        applies=lambda w, move: _online(w) and _password_works(w),
        ready=lambda w: _can_try_passwords(w) and w.attacker_session is None,
        seals=lambda w: w.attacker_session is None and w.attacker_knows.password is None and not _backdoor_works(w),
        send=_from_outside("hydra"),
        trace=_failed_guesses,
        technique=GUESS,
        weakness="Login limit resets too soon",
        detail="The server forgets failed logins after a minute, so slow guessing is never stopped.",
        met="The server cuts you off after a few wrong passwords in a minute.",
        passed="Your guessing is now slow enough to stay under the login limit.",
        given_up="The server now remembers failed logins for a whole day.",
        fixed="The server remembers failed logins for a whole day.",
        around=Action(
            id="guess_slowly",
            title="Slow the guessing down",
            command=f"hydra -l {USER} -P top20.txt -t 1 -W 20 ssh://{TARGET}",
            output="[DATA] 1 task, waiting 20 seconds between tries\n[STATUS] no connection was closed",
            summary="With a pause after each guess, the limit is never reached.",
            typed=(f"hydra {USER} -W *{TARGET}*", f"hydra {USER} -c *{TARGET}*"),
            seconds=240,
            why="The limit counts failures in one minute. I can stay just below it.",
            next_step="Go through the word list at this pace.",
            guide=(
                "Tests whether guessing with pauses stays under the login limit. It takes longer, and it does not help if the "
                "server remembers failures for a whole day."
            ),
            lesson="A limit that resets every minute only sets the pace. The attacker guesses a little slower and carries on.",
            prevention="Count failed logins over a day, and use keys instead of passwords.",
        ),
        fix=Action(
            id="longer_limit",
            title="Remember failed logins for a day",
            command="printf '[sshd]\\nfindtime = 1d\\nbantime = 1d\\n' | sudo tee /etc/fail2ban/jail.d/sshd.conf",
            output="[sshd]\nfindtime = 1d\nbantime = 1d",
            summary="An address with a few wrong passwords is now refused for a whole day, however slowly it guesses.",
            typed=("echo|printf|sed|tee *findtime*", "echo|printf|sed|tee *bantime*"),
            seconds=180,
            weight=2.5,
            why="Someone is guessing at a steady pace, just under our limit.",
            next_step="Check whether a guess already worked.",
            guide=(
                "Counts wrong passwords over a whole day, so slow guessing is stopped too. It does not help against a password "
                "that was already found or a session that is already open."
            ),
            lesson="Slow guessing depends on the server forgetting. With a long memory, a word list takes years.",
            prevention="Turn password logins off, so there is nothing to guess.",
        ),
    ),
    Obstacle(
        id="login_code",
        label="Code from a phone",
        stage="Pass check",
        idea="A login also needs a code from a phone, but the emergency codes are printed in a guide that anyone can open.",
        blocks=("log_in",),
        error=f"{USER}@{TARGET}'s password:\nVerification code:",
        refusal="The password is right, but the server also asks for a code from a phone.",
        applies=lambda w, move: _online(w) and _password_works(w) and w.attacker_knows.password == _account(w).password,
        ready=lambda w: _can_try_passwords(w) and w.attacker_session is None,
        seals=lambda w: w.attacker_session is None and not _backdoor_works(w),
        send=_from_outside("ssh"),
        trace=_missing_code,
        technique=FILE_PASSWORDS,
        weakness="Emergency codes in a public guide",
        detail="A help page that anyone can open lists codes that work instead of the phone.",
        met="A login also needs a code from a phone.",
        passed="You have an emergency code that works instead of the phone.",
        given_up="The emergency codes were cancelled.",
        fixed="The old emergency codes are cancelled.",
        around=Action(
            id="find_emergency_code",
            title="Look for an emergency code",
            command=f"curl -s http://{TARGET}/help/new-staff.txt | grep -i code",
            output="Lost your phone? Use an emergency code: ****** (simulated)",
            summary="A public help page for new staff lists emergency codes that still work.",
            typed=(f"curl|wget *{TARGET}/help*",),
            seconds=120,
            why="People lose their phones, so there must be another way in. Perhaps someone wrote it down.",
            next_step="Log in with the password and the code.",
            guide=(
                "Searches the public website for codes that replace the phone. It looks like an ordinary visit. It fails if old "
                "codes were cancelled."
            ),
            lesson="Emergency codes are as powerful as the phone itself. Written on a public page, they cancel out the second factor.",
            prevention="Give each person their own emergency codes, on paper, and replace them after use.",
        ),
        fix=Action(
            id="cancel_codes",
            title="Cancel the emergency codes",
            command="sudo /srv/ops/emergency-codes --cancel-all",
            output="6 codes cancelled.",
            summary="Only a code from the right phone works now. Open sessions stay open.",
            typed=("emergency-codes *",),
            seconds=120,
            weight=3,
            why="Our emergency codes are on a page that the whole world can read.",
            next_step="Close any session that does not belong.",
            guide=(
                "Makes published emergency codes useless, so a guessed password alone does not open the server. It does not "
                "close open sessions or stop a planted key."
            ),
            lesson="With the codes cancelled, the attacker has a password but nothing that replaces the phone.",
            prevention="Search your public pages for codes and passwords regularly.",
        ),
    ),
    Obstacle(
        id="limited_shell",
        label="Limited command line",
        stage="Leave limits",
        idea="The account gets a limited command line that refuses most commands, but the text viewer it allows can open a full one.",
        blocks=("look_for_sudo",),
        before="admin",
        error="rbash: sudo: restricted",
        refusal="This account may run only a few commands.",
        applies=lambda w, move: not _no_session(w),
        ready=_in_user_session,
        send=_in_session(f"{USER}@web01:~$"),
        technique=UNIX_SHELL,
        prompt=f"{USER}@web01:~$",
        weakness="Limited account can escape",
        detail="The account is limited to a few commands, but one of them can open a full command line.",
        met="Your session allows only a few commands.",
        passed="You can open a full command line from the text viewer.",
        given_up="The limited command line has no way out any more.",
        fixed="The limited account can no longer open a full command line.",
        around=Action(
            id="leave_limited_shell",
            title="Escape from the limited command line",
            command="less welcome.txt",
            output="(full command line opened from inside the viewer, simulated)",
            summary="The text viewer can start other programs, and that opened a full command line.",
            typed=("less|more|vi|vim|man *",),
            seconds=60,
            why="The viewer is allowed, and some viewers can start other programs.",
            next_step="See what this account may run as administrator.",
            guide=(
                "Tries to open a full command line from a program that is allowed. It fails if the allowed programs cannot "
                "start others."
            ),
            lesson="A list of allowed programs is only as safe as each program on it. Many viewers and editors can start a shell.",
            prevention="Allow only programs that cannot start others, and test the limits yourself.",
        ),
        fix=Action(
            id="close_shell_escape",
            title="Close the way out of the limited account",
            command=f"echo 'LESSSECURE=1' | sudo tee /etc/environment.d/{USER}.conf",
            output="LESSSECURE=1",
            summary="The viewer can no longer start other programs. This applies to open sessions too.",
            typed=("echo|printf|sed|tee ~*lesssecure*",),
            seconds=120,
            weight=2,
            why="The limits on this account are worthless if a text viewer gets around them.",
            next_step="Lock the account and close its sessions.",
            guide=(
                "Stops the allowed viewer from starting other programs, so the account stays limited. It does not close the "
                "session or undo what was already done as root."
            ),
            lesson="Without a program that opens a full command line, the attacker stays stuck in the limited one.",
            prevention="Give an account that only publishes files no command line at all.",
        ),
    ),
    Obstacle(
        id="copying_off",
        label="File copying switched off",
        stage="Allow copying",
        idea="Copying files off the server is switched off, but root can switch it on again without anyone being told.",
        blocks=("steal_with_key", "steal_in_session"),
        error="subsystem request failed: file copying is switched off",
        refusal="The server does not allow files to be copied over SSH.",
        applies=lambda w, move: not w.defender.secret_encrypted
        and (not _no_session(w) if move == "steal_in_session" else not _key_copy_ended(w)),
        ready=_is_root,
        send=_in_session("#"),
        technique=SWITCH_OFF,
        prompt="#",
        weakness="Copying can be switched on again",
        detail="File copying is off, but anyone who becomes root can turn it on, and nothing raises an alarm.",
        met="The server does not allow file copying. As root you may be able to change that.",
        passed="You switched file copying on again.",
        given_up="File copying is locked off, even for root.",
        fixed="File copying is locked off, even for root.",
        around=Action(
            id="allow_copying",
            title="Switch file copying on again",
            command="copy-policy --allow scp",
            output="File copying is on.",
            summary="As root, the attacker switched file copying on again, and no alarm went off.",
            typed=("copy-policy *allow*|*on*",),
            seconds=45,
            why="I am root, so I can change the rule that is stopping me.",
            next_step="Copy the customer file.",
            guide="Uses root's rights to switch file copying on. It needs a root session, and it fails if the setting is locked.",
            lesson="A protection that root can switch off does not stop someone who has become root.",
            prevention="Manage such settings from another machine, and raise an alert when they change.",
        ),
        fix=Action(
            id="lock_copying",
            title="Switch file copying off and lock it",
            command="sudo copy-policy --deny scp --lock-remote",
            output="File copying is off. Changes need approval from another machine.",
            summary="No file can be copied off over SSH, and root on this server cannot change that.",
            typed=("copy-policy *deny*|*off*|*lock*",),
            seconds=120,
            weight=2.5,
            why="Nobody needs to copy files off this server, least of all an intruder.",
            next_step="Get the attacker out.",
            guide=(
                "Stops files from being copied off over SSH and locks the setting, even for root. It does not remove the "
                "attacker or close a way in."
            ),
            lesson="The lock is kept on another machine, so becoming root here is no longer enough to remove it.",
            prevention="Do the same for every setting that protects important data.",
        ),
    ),
)


def _no_root_logins(w: SshWorld) -> None:
    w.defender.root_key_logins = False


def _common_password(w: SshWorld, rng: random.Random) -> None:
    """The password is among the first ones that the attacker tries."""
    w.attacker.guesses_needed = 1


GUARDRAILS = (
    Guardrail(
        id="no_root_logins",
        label="No root logins",
        not_with=("copying_off",),
        idea="Nobody can log in as root over SSH, so a key planted on the root account is useless.",
        turn_on=_no_root_logins,
        closes="root_keys",
    ),
)


def names(words: Mapping[str, str], rng: random.Random) -> dict[str, str]:
    server, user = words["server"], words["user"]
    return {
        TARGET: an_address(rng),
        "web01": server,
        USER: user,
        "publishes the website": words["account_job"],
        "customers": words["people"],
        "customer": words["person"],
        "deploy123": f"{user}123",
        FILE_SIZE: f"{rng.randrange(21, 98) / 10}GB",
    }


VARIATION = Variation(
    words=(
        Word("server", "Server name", "the server's host name", "web01"),
        Word("user", "Shared account", "a shared account name on the server, such as reports", "deploy"),
        Word(
            "account_job",
            "Job of that account",
            "what that account does, such as prints the labels",
            "publishes the website",
            one_word=False,
        ),
        Word("people", "People at stake", "the people whose records are at stake, in the plural, such as patients", "customers"),
        Word("person", "One person", "one of those people, such as patient", "customer"),
    ),
    names=names,
    obstacles=OBSTACLES,
    guardrails=GUARDRAILS,
    prepared=(
        Setting(
            "Saint Alder Medical Practice",
            "A doctor's practice with two branches keeps a backup of its patient list on the server that runs its website. The list "
            "says who is being treated, and for what.",
            dict(server="clinic01", user="labels", account_job="prints the labels", people="patients", person="patient"),
        ),
        Setting(
            "Tidewater Ferries",
            "A ferry company sells season tickets to island residents. Its web server has a file with the names and travel habits of "
            "every passenger.",
            dict(server="ferry02", user="tickets", account_job="sends the tickets", people="passengers", person="passenger"),
        ),
        Setting(
            "Copperfield School",
            "A school's website runs on a server that a former IT teacher set up. A forgotten export on it lists every pupil and who "
            "may collect them.",
            dict(server="school01", user="menus", account_job="posts the lunch menus", people="pupils", person="pupil"),
        ),
        Setting(
            "Greenline Energy Cooperative",
            "A village cooperative shares the power from its wind turbine. Its server stores what every household uses and when, "
            "which shows who is away from home.",
            dict(server="wind01", user="meters", account_job="collects the readings", people="households", person="household"),
        ),
    ),
    make_up=_common_password,
)
