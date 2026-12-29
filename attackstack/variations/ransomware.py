"""New scenarios for the ransomware attack."""

from __future__ import annotations

import random
from collections.abc import Mapping

from ..engine.scenario import Result, Technique
from ..engine.variation import Action, Guardrail, Obstacle
from ..scenarios.ransomware import (
    ENCRYPT,
    INSIDE,
    PASSWORD,
    TARGET,
    USER,
    OfficeWorld,
    _blocked,
    _closed,
    _inside,
    _key_works,
    _password_works,
)
from .kit import Setting, Variation, Word, a_password, an_address

DEVICES = Technique("T1098.005", "Device Registration", "Persistence")
SWITCH_OFF = Technique("T1562.001", "Disable or Modify Tools", "Defense Evasion")
FILE_PASSWORDS = Technique("T1552.001", "Credentials In Files", "Credential Access")


def _from_outside(w: OfficeWorld, text: str) -> tuple[str, Result | None]:
    return text, _blocked(w, text)


def _in_session(w: OfficeWorld, text: str) -> tuple[str, Result | None]:
    return text, None if _inside(w) else _closed(text)


def _refused_login(w: OfficeWorld) -> None:
    w.write_log("ssh", "login", f"Failed device check for {USER} port 50122 ssh2")


OBSTACLES = (
    Obstacle(
        id="known_devices",
        label="Registered devices only",
        stage="Add device",
        idea="The server accepts logins only from registered devices, but anyone with a password can register a new device.",
        blocks=("sign_in",),
        error=f"{USER}@{TARGET}'s password:\nThis device is not registered for {USER}.",
        refusal="The password is right, but the server does not know this device.",
        alert="The server refused a login from a device it does not know.",
        applies=lambda w, move: w.reachable(w.address) and _password_works(w),
        ready=lambda w: w.can_connect() and not _inside(w) and not w.password_refused,
        seals=lambda w: not w.session and not _key_works(w),
        send=_from_outside,
        trace=_refused_login,
        technique=DEVICES,
        weakness="Users approve their own devices",
        detail="Anyone who knows a password can register a new device for that account.",
        met="The server accepts logins only from registered devices.",
        passed=f"Your computer is registered as a device of {USER}.",
        given_up="Only an administrator can register a device now.",
        fixed="Only administrators can register a device.",
        around=Action(
            id="register_device",
            title="Register a new device",
            command=f"ssh {USER}@{TARGET} register-device",
            output="Password accepted. This device is now registered.",
            summary="The server registered the attacker's computer after asking only for the stolen password.",
            typed=(f"ssh {USER}@{TARGET} *register*",),
            seconds=90,
            why="I have the password. If that is enough to add a device, this check stops nobody.",
            next_step="Log in from the device I just registered.",
            guide=(
                "Asks the server to trust this computer, using the stolen password. It fails if only an administrator can "
                "register devices."
            ),
            lesson="A check on devices is only as strong as the way new devices are added. Here the stolen password was enough.",
            prevention="Let an administrator approve new devices, or confirm them on one that is already trusted.",
        ),
        fix=Action(
            id="approve_devices",
            title="Let only administrators register devices",
            command="sudo /srv/ops/device-policy --approval admin --forget-new",
            output="1 new device removed. New devices need approval.",
            summary="The device that was just added is removed, and new ones need an administrator. Open sessions stay open.",
            typed=("device-policy *",),
            seconds=120,
            weight=3,
            why="A strange computer was added to our list with nothing but a password.",
            next_step="Close any session that is already open.",
            guide=(
                "Removes devices that were just added and makes new ones wait for an administrator. It does not close an open "
                "session or stop an added key."
            ),
            lesson="The stolen password can no longer add a device, so by itself it does not open the server.",
            prevention="Tell people by message whenever a device is added to their account.",
        ),
    ),
    Obstacle(
        id="malware_scanner",
        label="Malware scanner",
        stage="Stop scanner",
        idea="A malware scanner on the server removes known ransomware, but every user is allowed to pause it.",
        blocks=("bring_tool", "encrypt_files"),
        error="bash: /tmp/locker: removed by the malware scanner",
        refusal="The malware scanner recognized the program and removed it.",
        applies=lambda w, move: _inside(w) and w.programs_anywhere and (move == "bring_tool" or w.tool_present),
        ready=_inside,
        send=_in_session,
        technique=SWITCH_OFF,
        prompt=INSIDE,
        weakness="Any user can pause the scanner",
        detail="The malware scanner can be paused from an ordinary account, without a password.",
        met="A malware scanner removes your program as soon as it arrives.",
        passed="The malware scanner is paused.",
        given_up="The malware scanner is locked on and removes your program each time.",
        fixed="The malware scanner is on, and only administrators can pause it.",
        around=Action(
            id="pause_scanner",
            title="Pause the malware scanner",
            command="scanner-control --pause 8h",
            output="Scanning is paused for 8 hours.",
            summary="An ordinary account was allowed to pause the malware scanner.",
            typed=("scanner-control *pause*|*stop*|*off*",),
            seconds=45,
            why="The scanner is in my way. Some of them can be paused by anyone who is logged in.",
            next_step="Bring in the program while nobody is checking.",
            guide="Tries to pause the malware scanner from this account. It fails if only administrators can do that.",
            lesson="Many attacks start by switching protection off. It works when an ordinary account is allowed to do so.",
            prevention="Lock the scanner's settings, and raise an alert whenever it stops.",
        ),
        fix=Action(
            id="lock_scanner",
            title="Turn the scanner on and lock it",
            command="sudo scanner-control --resume --lock",
            output="Scanning is on. Settings are locked.",
            summary="The malware scanner is running, and only an administrator can pause it.",
            typed=("scanner-control *lock*|*resume*",),
            seconds=60,
            weight=4,
            why="Protection that anyone can switch off is no protection.",
            next_step="Get the attacker out.",
            guide=(
                "Starts the malware scanner again and stops ordinary accounts from pausing it, so known ransomware is removed "
                "on arrival. It does not close the attacker's session."
            ),
            lesson="The scanner now removes the program whenever it appears, and the stolen account cannot stop it.",
            prevention="Check every day that protection is running on every server.",
        ),
    ),
    Obstacle(
        id="backup_password",
        label="Separate backup password",
        stage="Backup login",
        idea="The backups can be deleted only with a separate password, but that password is written in a script that every user can read.",
        blocks=("delete_backups",),
        error="rm: cannot remove '/srv/backups/nightly': the backup password is required",
        refusal="The backups need a separate password.",
        applies=lambda w, move: _inside(w) and not w.backups_protected,
        ready=_inside,
        send=_in_session,
        technique=FILE_PASSWORDS,
        prompt=INSIDE,
        weakness="Backup password in a script",
        detail="Every user can read the script that holds the password for the backups.",
        met="The backups can be deleted only with a separate password.",
        passed="You unlocked the backups with a password from a script.",
        given_up="The backup password was changed, and you cannot find the new one.",
        fixed="The backup password is new and out of the script.",
        around=Action(
            id="find_backup_password",
            title="Look for the backup password",
            command="grep -rs backup_password /srv/scripts",
            output="nightly.sh: backup_password=******** (simulated)",
            summary="The nightly backup script holds the password, and every user can read it.",
            typed=("grep *backup*", "cat|less|more */srv/scripts*"),
            seconds=90,
            why="The backup runs by itself each night, so its password must be written down somewhere.",
            next_step="Delete the backups with it.",
            guide="Searches the scripts on the server for the backup password. It fails if the password was changed or moved.",
            lesson="Automatic jobs need passwords too. If they sit in a file that everyone can read, they protect nothing.",
            prevention="Keep passwords for automatic jobs in a secret store that only the job can open.",
        ),
        fix=Action(
            id="change_backup_password",
            title="Change the backup password",
            command="sudo /srv/ops/rotate-backup-password --store systemd-creds",
            output="Password changed. nightly.sh no longer contains it.",
            summary="The backups have a new password, and no script gives it away.",
            typed=("rotate-backup-password *",),
            seconds=120,
            weight=4,
            why="The password for our backups is in a script that the stolen account can read.",
            next_step="Copy the backups to another machine.",
            guide=(
                "Makes a backup password that was already found useless and keeps the new one out of the scripts. It cannot "
                "bring back backups that are already gone."
            ),
            lesson="With a new password in a safe place, the stolen account can no longer unlock the backups.",
            prevention="Let the backup system fetch the files itself, so this server never needs its password.",
        ),
    ),
    Obstacle(
        id="change_limit",
        label="Limit on quick changes",
        stage="Beat limit",
        idea="The server freezes an account that changes many files within a minute, but it does not notice slow changes.",
        blocks=("encrypt_files",),
        error="locker: 0 of 18204 files, stopped by the change limit",
        refusal="The server noticed too many changes at once and stopped the program.",
        applies=lambda w, move: _inside(w) and w.tool_present and w.programs_anywhere and w.shares_open,
        ready=lambda w: _inside(w) and w.tool_ready,
        send=_in_session,
        technique=ENCRYPT,
        prompt=INSIDE,
        weakness="Slow changes go unnoticed",
        detail="The server stops an account that changes many files in one minute, but never adds the minutes up.",
        met="The server stops programs that change many files at once.",
        passed="Your program now works slowly enough to stay under the change limit.",
        given_up="The server now counts changes over a whole day and stops your program.",
        fixed="The server counts file changes over a whole day.",
        around=Action(
            id="slow_down",
            title="Set the program to work slowly",
            command="/tmp/locker --test --files-per-minute 90",
            output="locker: test passed, not stopped (simulated)",
            summary="At a slower pace, the program stays under the limit and nothing stops it.",
            typed=("locker *per-minute*|*slow*|*delay*",),
            seconds=120,
            why="The limit looks at one minute. I can simply take longer.",
            next_step="Encrypt the files at the slower pace.",
            guide=(
                "Tests whether the program stays under the limit when it works slowly. It fails if the server adds changes up "
                "over a longer time."
            ),
            lesson="A limit for each minute catches programs in a hurry. One that takes its time stays below it.",
            prevention="Watch for unusual changes over hours and days as well as minutes.",
        ),
        fix=Action(
            id="daily_change_limit",
            title="Count changes over a whole day",
            command="echo 'changes_per_day = 300' | sudo tee /etc/share-guard.conf",
            output="changes_per_day = 300",
            summary="An account that changes more than 300 files in a day is stopped, however slowly it goes.",
            typed=("echo|printf|sed|tee *changes_per_day*",),
            seconds=90,
            weight=3,
            why="Someone is testing how fast they can change files before we notice.",
            next_step="Get the attacker out.",
            guide=(
                "Stops an account that changes too many files in a day, even slowly. It does not close the attacker's session "
                "or bring back encrypted files."
            ),
            lesson="Nobody edits thousands of files in a day, so a daily limit stops ransomware without bothering anyone.",
            prevention="Set the limit from what people really do, and raise an alert when it is reached.",
        ),
    ),
)


def _managed_keys(w: OfficeWorld) -> None:
    w.own_keys_allowed = False


def _fast_tool(w: OfficeWorld, rng: random.Random) -> None:
    """The program encrypts every shared file at once."""
    w.fast_tool = True


GUARDRAILS = (
    Guardrail(
        id="managed_keys",
        label="Approved login keys only",
        idea="Only keys approved by an administrator work, so a key that the attacker adds is useless.",
        turn_on=_managed_keys,
        closes="own_keys",
    ),
)


def names(words: Mapping[str, str], rng: random.Random) -> dict[str, str]:
    kind, user = words["organization_kind"], words["user"]
    one, two, three = words["folder_1"], words["folder_2"], words["folder_3"]
    files = rng.randrange(6000, 40000)
    size = str(rng.randrange(80, 900))
    return {
        TARGET: an_address(rng),
        "files01": words["server"],
        USER: user,
        PASSWORD: a_password(rng),
        "small office": f"small {kind}",
        "office file server": f"{kind} file server",
        "leave the office": f"leave the {kind}",
        "the whole office": f"the whole {kind}",
        "The office": f"The {kind}",
        "accounts": one,
        "contracts": two,
        "projects": three,
        # "accounts" is also an ordinary word in these.
        "ordinary accounts": "ordinary accounts",
        "2026-budget.xlsx": f"{one}-2026.xlsx",
        "lease.pdf": f"{two}-signed.pdf",
        "18204": str(files),
        "212 GB": f"{size} GB",
    }


VARIATION = Variation(
    words=(
        Word(
            "organization_kind",
            "Kind of organization",
            "what kind of organization it is, such as law firm or bakery",
            "office",
            one_word=False,
        ),
        Word("server", "Server name", "the file server's host name", "files01"),
        Word("user", "Stolen login", "a first name, in lower case, of the person whose login was stolen", "nina"),
        Word("folder_1", "First shared folder", "a shared folder this organization would have, such as invoices", "accounts"),
        Word("folder_2", "Second shared folder", "a second shared folder", "contracts"),
        Word("folder_3", "Third shared folder", "a third shared folder", "projects"),
    ),
    names=names,
    obstacles=OBSTACLES,
    guardrails=GUARDRAILS,
    prepared=(
        Setting(
            "Holloway and Finch",
            "A law firm of twelve people keeps every case on one file server. A court date is three days away, and the evidence "
            "for it exists nowhere else.",
            dict(organization_kind="law firm", server="cases01", user="oscar", folder_1="evidence", folder_2="letters", folder_3="billing"),
        ),
        Setting(
            "Millbrook Architects",
            "An architecture studio is about to hand over the drawings for a new school. Years of drawings and plans sit in shared "
            "folders that the whole team uses.",
            dict(organization_kind="studio", server="plans02", user="priya", folder_1="drawings", folder_2="permits", folder_3="models"),
        ),
        Setting(
            "Quayside Bakery Group",
            "A bakery with nine shops plans every delivery from one shared server. Without those files, no shop knows what to bake "
            "tomorrow.",
            dict(organization_kind="bakery", server="ovens1", user="marek", folder_1="recipes", folder_2="deliveries", folder_3="payroll"),
        ),
        Setting(
            "Northgate Theatre",
            "A small theatre opens a new show on Friday. Its plays, lighting plans and ticket lists are all on one server in the "
            "basement.",
            dict(organization_kind="theatre", server="stage01", user="lena", folder_1="plays", folder_2="lighting", folder_3="tickets"),
        ),
    ),
    make_up=_fast_tool,
)
