"""Leaked cloud key: a key in public code, storage it should not reach, a hidden second account.

Nothing here calls a cloud provider. The company is invented, and the key is the example from Amazon's own manual.
"""

from __future__ import annotations

import random
from dataclasses import dataclass

from ..engine.scenario import Command, Move, Result, Scenario, Stage, Technique, Vulnerability
from ..engine.world import Side
from .common import NetWorld, decoy, join, pick_addresses, show_log

KEY = "AKIAIOSFODNN7EXAMPLE"
OWNER = "deploy-bot"
ROGUE = "backup-svc"
BUCKET = "heron-customer-files"
REPO = "https://code.example/heron/shop"
ADMIN = "admin@ops01:~$"

CODE_SECRETS = Technique("T1552.001", "Credentials In Files", "Credential Access")
CLOUD_LOGIN = Technique("T1078.004", "Cloud Accounts", "Initial Access")
STORAGE_LIST = Technique("T1619", "Cloud Storage Object Discovery", "Discovery")
NEW_ACCOUNT = Technique("T1136.003", "Cloud Account", "Persistence")
STORAGE_DATA = Technique("T1530", "Data from Cloud Storage", "Collection")


@dataclass
class CloudWorld(NetWorld):
    # The cloud account
    key_in_code: bool = True
    key_active: bool = True
    wide_rights: bool = True
    may_add_users: bool = True
    storage_open: bool = True
    rogue_exists: bool = False
    # Some leaked keys are spotted by the provider, which then restricts them within minutes.
    quarantined: bool = False
    # A large store takes twice as long to copy.
    large_store: bool = False
    # What the attacker has learned. `using` is the account it acts as.
    key_found: bool = False
    using: str | None = None
    key_refused: bool = False
    rights_refused: bool = False
    storage_found: bool = False
    storage_refused: bool = False
    users_refused: bool = False
    rogue_made: bool = False
    rogue_refused: bool = False
    # What the defender has found and not dealt with yet
    rogue_found: bool = False

    @property
    def damage_left(self) -> bool:
        return self.rogue_exists

    @property
    def asset_harmed(self) -> bool:
        # A hidden account is damage to repair, but it does not touch the files.
        return self.lost or self.copied > 0


def attacker_has_way_in(w: CloudWorld) -> bool:
    return (w.key_active and not w.quarantined) or w.rogue_exists


# Attacker


def _account_dead(w: CloudWorld, account: str | None) -> bool:
    return not (w.key_active if account == OWNER else w.rogue_exists)


def _may_not_read(w: CloudWorld) -> bool:
    """The account in use cannot open the storage."""
    return _account_dead(w, w.using) or (w.using == OWNER and (w.quarantined or not w.wide_rights))


def _profile(w: CloudWorld) -> str:
    return "leaked" if w.using == OWNER else "spare"


def dead(w: CloudWorld, text: str) -> Result | None:
    """The failed command when the account in use no longer works."""
    if not _account_dead(w, w.using):
        return None
    if w.using == OWNER:
        w.key_refused = True
    else:
        w.rogue_refused = True
    w.using = None
    out = "An error occurred (InvalidClientTokenId): The security token included in the request is invalid."
    return Result(False, [Command(text, out)], "The cloud no longer accepts this key.")


def _denied(w: CloudWorld, text: str) -> Result | None:
    """The failed command when the leaked key works but may not do this."""
    if w.using != OWNER or not w.quarantined:
        return None
    w.rights_refused = w.users_refused = True
    out = "An error occurred (AccessDenied): explicit deny in policy AWSCompromisedKeyQuarantine"
    return Result(False, [Command(text, out)], "The cloud provider spotted the leaked key and took away what it can do.")


def _find_key(w: CloudWorld, rng: random.Random) -> Result:
    w.key_found = True
    text = f"git clone {REPO} && grep -rn AKIA shop"
    out = f"Cloning into 'shop'...\nshop/deploy/settings.env:4:ACCESS_KEY_ID={KEY}"
    return Result(True, [Command(text, out)], "A working cloud key was left in the shop's public code.")


def _test_key(w: CloudWorld, rng: random.Random) -> Result:
    text = "aws sts get-caller-identity --profile leaked"
    w.using = OWNER
    if failed := dead(w, text):
        return failed
    w.write_log("trail", "test", f"GetCallerIdentity by {OWNER}")
    return Result(
        True,
        [Command(text, f'"Arn": "arn:aws:iam::111122223333:user/{OWNER}"')],
        f"The key works. It belongs to {OWNER}, the account that publishes the shop.",
    )


def _list_storage(w: CloudWorld, rng: random.Random) -> Result:
    text = f"aws s3 ls --profile {_profile(w)}"
    if failed := dead(w, text) or _denied(w, text):
        return failed
    if w.using == OWNER and not w.wide_rights:
        w.rights_refused = True
        w.write_log("trail", "look", f"ListBuckets by {OWNER}: AccessDenied")
        return Result(
            False, [Command(text, "An error occurred (AccessDenied) when calling ListBuckets")], f"{OWNER} may only publish the shop now."
        )
    w.storage_found = True
    w.write_log("trail", "look", f"ListBuckets by {w.using}")
    return Result(
        True,
        [Command(text, f"heron-shop-images\n{BUCKET}\nheron-invoices")],
        "The key can see every storage bucket, including the customer files.",
    )


def _create_user(w: CloudWorld, rng: random.Random) -> Result:
    text = f"aws iam create-user --user-name {ROGUE} --profile leaked"
    if failed := dead(w, text) or _denied(w, text):
        return failed
    if not w.may_add_users:
        w.users_refused = True
        w.write_log("trail", "stay", f"CreateUser by {OWNER}: AccessDenied")
        return Result(
            False, [Command(text, "An error occurred (AccessDenied) when calling CreateUser")], f"{OWNER} may no longer create accounts."
        )
    w.rogue_exists = w.rogue_made = True
    w.rogue_refused = False
    w.write_log("trail", "stay", f"CreateUser {ROGUE} by {OWNER}")
    return Result(
        True, [Command(text, f'"UserName": "{ROGUE}"')], f"The attacker has an account of their own, called {ROGUE}, with its own key."
    )


def _switch_user(w: CloudWorld, rng: random.Random) -> Result:
    text = "aws sts get-caller-identity --profile spare"
    w.using = ROGUE
    if failed := dead(w, text):
        return failed
    w.write_log("trail", "stay", f"GetCallerIdentity by {ROGUE}")
    return Result(
        True,
        [Command(text, f'"Arn": "arn:aws:iam::111122223333:user/{ROGUE}"')],
        f"The attacker carries on as {ROGUE}. The leaked key is no longer needed.",
    )


def _copy_storage(w: CloudWorld, rng: random.Random) -> Result:
    text = f"aws s3 sync s3://{BUCKET} ./files --profile {_profile(w)}"
    if failed := dead(w, text) or _denied(w, text):
        return failed
    if w.using == OWNER and not w.wide_rights:
        w.rights_refused = True
        return Result(
            False, [Command(text, "fatal error: An error occurred (AccessDenied)")], f"{OWNER} may no longer read the customer files."
        )
    if not w.storage_open:
        w.storage_refused = True
        return Result(
            False,
            [Command(text, "fatal error: An error occurred (AccessDenied): explicit deny by address")],
            "The customer files can only be read from the office now.",
        )
    w.lost = True
    return Result(True, [Command(text, "Completed 64.2 GiB/64.2 GiB")], "The attacker has a copy of every customer file.")


def _copied_part(w: CloudWorld, share: float) -> tuple[str, str]:
    w.keep_part(share)
    return f"Completed {w.copied:.0%} of 64.2 GiB", f"The attacker had {w.copied:.0%} of the customer files when the copy was cut off."


def _stuck(w: CloudWorld) -> bool:
    """The account in use has turned out to be of no use for the files."""
    return w.using == OWNER and w.rights_refused


ATTACKER_MOVES = (
    Move(
        id="find_key",
        typed=("git clone *heron/shop*", "grep *AKIA*", "trufflehog|gitleaks"),
        side="attacker",
        title="Search the public code for keys",
        seconds=300,
        stage="find",
        technique=CODE_SECRETS,
        vulnerabilities=("key_in_code",),
        available=lambda w: not w.key_found,
        run=_find_key,
        weight=lambda w: 9,
        why="Developers often leave keys in their code by accident.",
        next_step="Check whether the key still works.",
        guide="Downloads the shop's public code and searches it for keys. The company cannot see this.",
        lesson="Programs search public code for keys day and night. In one test, keys on GitHub were used within minutes.",
        prevention="Check code for keys automatically, before it can be published.",
    ),
    Move(
        id="test_key",
        typed=("aws sts get-caller-identity leaked",),
        side="attacker",
        alert="The cloud monitor saw a key being used from an address it does not know.",
        title="Test the key",
        seconds=60,
        stage="test",
        technique=CLOUD_LOGIN,
        vulnerabilities=("live_key",),
        available=lambda w: w.key_found and w.using is None and not w.key_refused,
        stops=lambda w: not w.key_active,
        run=_test_key,
        weight=lambda w: 9,
        why="First I want to know whose key this is, and whether it still works.",
        next_step="See what this account can reach.",
        guide="Shows which account the key belongs to. It fails if the key was turned off. The company's audit log records it.",
        lesson="The key works like a user name and password together. Whoever holds it is that account.",
        prevention="Use logins that expire within hours instead of keys that work forever.",
    ),
    Move(
        id="list_storage",
        typed=("aws s3 ls", "aws s3api list-buckets"),
        side="attacker",
        title="See which storage it can open",
        seconds=120,
        stage="look",
        technique=STORAGE_LIST,
        vulnerabilities=("wide_rights",),
        available=lambda w: w.using is not None and not w.storage_found and not _stuck(w),
        run=_list_storage,
        stops=_may_not_read,
        weight=lambda w: 9,
        why="This account may be able to see far more than it needs.",
        next_step="Copy the most valuable files.",
        guide="Lists the storage this account can open. It comes before copying anything. It fails if the account's rights are too narrow.",
        lesson="This account only publishes a website, yet it could open every store in the company.",
        prevention="Give each account only the rights its job needs.",
    ),
    Move(
        id="create_user",
        typed=("aws iam create-user",),
        side="attacker",
        title="Create a hidden account",
        seconds=180,
        stage="stay",
        technique=NEW_ACCOUNT,
        vulnerabilities=("may_add_users",),
        available=lambda w: w.using == OWNER and not w.users_refused and (not w.rogue_made or w.rogue_refused),
        run=_create_user,
        stops=lambda w: _account_dead(w, OWNER) or w.quarantined or not w.may_add_users,
        weight=lambda w: 5,
        why="If they turn off this key, I want another way to stay.",
        next_step="Copy the files.",
        guide=(
            "Makes a second account with full rights, which works even after the leaked key is turned off. "
            "It takes time, is not needed to copy files, and shows up in the audit log."
        ),
        lesson="The new account has a harmless name and its own key. Turning off the leaked key does not touch it.",
        prevention="Allow only a few administrators to create accounts.",
    ),
    Move(
        id="switch_user",
        typed=("aws sts get-caller-identity spare",),
        side="attacker",
        title="Switch to the hidden account",
        seconds=60,
        technique=NEW_ACCOUNT,
        available=lambda w: w.rogue_made and not w.rogue_refused and (w.using is None or _stuck(w)),
        run=_switch_user,
        stops=lambda w: not w.rogue_exists,
        weight=lambda w: 9,
        why="The leaked key is of no more use, but nobody may have noticed my own account.",
        next_step="Carry on copying.",
        guide=(
            "Carries on with the hidden account. It has its own rights, so limits on the first account do not matter. It "
            "fails if it was deleted."
        ),
        lesson="Cleaning up the first account was not enough. The attacker had already prepared a second one.",
        prevention="After a leak, look for everything the stolen key created.",
    ),
    Move(
        id="copy_storage",
        typed=("aws s3 sync|cp *heron-customer-files*",),
        side="attacker",
        title="Copy the customer files",
        seconds=720,
        stage="copy",
        technique=STORAGE_DATA,
        vulnerabilities=("storage_open",),
        available=lambda w: w.using is not None and w.storage_found and not w.storage_refused and not _stuck(w),
        run=_copy_storage,
        stops=lambda w: _may_not_read(w) or not w.storage_open,
        part=_copied_part,
        size=lambda w: (2 if w.large_store else 1) * w.left_to_copy,
        weight=lambda w: 9,
        why="These files are worth money, and I can reach them from anywhere.",
        next_step="Finish before the key stops working.",
        guide=(
            "Copies the customer files, which takes a while. It is cut off if the key is turned off, the account loses its rights, or "
            "the storage accepts only the office. Whatever was copied by then is kept, and another account can copy the rest."
        ),
        lesson="Most cloud break-ins are about data. Copying it needs no special tool, only a key that is allowed to read it.",
        prevention="Let important storage be read only from your own network.",
    ),
)


# Defender


def _cmd(text: str, output: str = "") -> Command:
    return Command(text, output, ADMIN)


def _read_alerts(w: CloudWorld, rng: random.Random) -> Result:
    text = "aws health describe-events --filter services=RISK"
    if w.quarantined and w.key_found:
        w.seen.add("find")
        return Result(
            True,
            [_cmd(text, f"AWS_RISK_CREDENTIALS_EXPOSED  {OWNER}  {KEY}")],
            "The cloud provider found our key in public code and has already restricted it. It still has to be turned off.",
        )
    return Result(False, [_cmd(text, '"events": []')], "No warnings from the cloud provider. It does not spot every leak.")


def _read_trail(w: CloudWorld, rng: random.Random) -> Result:
    new = w.read_log("trail")
    if any(ROGUE in e.text for e in new):
        w.rogue_found = w.rogue_exists
    summary = "Someone outside the company is using our cloud account." if new else "Only the usual activity from our own systems."
    return Result(bool(new), [_cmd("aws cloudtrail lookup-events --max-results 20", show_log(new))], summary)


def _search_code(w: CloudWorld, rng: random.Random) -> Result:
    text = "git log -p --all -S AKIA -- deploy"
    if not w.key_in_code:
        return Result(False, [_cmd(text)], "No keys are left in the code.")
    w.seen.add("find")
    out = f"commit 7c1e09a  Add deploy settings\n+ACCESS_KEY_ID={KEY}"
    return Result(True, [_cmd(text, out)], f"The key of {OWNER} is in our public code, where anyone can read it.")


def _list_users(w: CloudWorld, rng: random.Random) -> Result:
    names = ["admin", OWNER, "reports"]
    if w.rogue_exists:
        names.append(f"{ROGUE}   (created today)")
        w.seen.add("stay")
        w.rogue_found = True
    summary = f"Nobody here created {ROGUE}." if w.rogue_exists else "Every account belongs to someone we know."
    return Result(w.rogue_exists, [_cmd("aws iam list-users", "\n".join(names))], summary)


def _revoke_key(w: CloudWorld, rng: random.Random) -> Result:
    w.key_active = False
    text = f"aws iam update-access-key --user-name {OWNER} --access-key-id {KEY} --status Inactive"
    return Result(True, [_cmd(text)], "The leaked key no longer works anywhere. Accounts it created are not affected.")


def _delete_user(w: CloudWorld, rng: random.Random) -> Result:
    w.rogue_exists = w.rogue_found = False
    return Result(True, [_cmd(f"aws iam delete-user --user-name {ROGUE}")], f"{ROGUE} is gone, together with its key.")


def _narrow_rights(w: CloudWorld, rng: random.Random) -> Result:
    w.wide_rights = False
    text = f"aws iam put-user-policy --user-name {OWNER} --policy-name publish-only --policy-document file://publish-only.json"
    return Result(True, [_cmd(text)], f"{OWNER} can now only publish the shop. It cannot read the customer files.")


def _limit_admins(w: CloudWorld, rng: random.Random) -> Result:
    w.may_add_users = False
    text = f"aws iam detach-user-policy --user-name {OWNER} --policy-arn arn:aws:iam::aws:policy/IAMFullAccess"
    return Result(True, [_cmd(text)], f"{OWNER} can no longer create accounts. An account it already created keeps working.")


def _limit_storage(w: CloudWorld, rng: random.Random) -> Result:
    w.storage_open = False
    text = f"aws s3api put-bucket-policy --bucket {BUCKET} --policy file://office-only.json"
    return Result(True, [_cmd(text)], "The customer files can be read only from the office network, whichever key is used.")


def _clean_code(w: CloudWorld, rng: random.Random) -> Result:
    w.key_in_code = False
    return Result(
        True,
        [_cmd("git filter-repo --path deploy/settings.env --invert-paths --force"), _cmd("git push --force --all")],
        "The key is out of the public code and its history. Anyone who already copied it still has it.",
    )


DEFENDER_MOVES = (
    Move(
        id="read_alerts",
        typed=("aws health describe-events",),
        side="defender",
        title="Read the cloud provider's warnings",
        seconds=120,
        available=lambda w: True,
        run=_read_alerts,
        weight=lambda w: 0.3 if w.attack_seen else 4,
        why="Providers look for leaked keys themselves and send a warning.",
        next_step="Turn off any key they name.",
        guide="Shows whether the provider found one of your keys in public. It does not spot every leak, so no warning proves nothing.",
        lesson=(
            "Some providers scan public code and restrict a leaked key within minutes. They cannot see every place where "
            "a key can leak."
        ),
        prevention="Send these warnings to a phone, not to a mailbox nobody reads.",
    ),
    Move(
        id="read_trail",
        typed=("aws cloudtrail lookup-events",),
        side="defender",
        title="Read the audit log",
        seconds=240,
        available=lambda w: True,
        run=_read_trail,
        weight=lambda w: 1 if w.attack_seen else 3,
        why="Every use of a key leaves a line here, with the address it came from.",
        next_step="Turn off whatever key the stranger is using.",
        guide="Shows what each account did since the last look, and from where. It does not record files being read.",
        lesson="The audit log shows who did what. Reading of files is not recorded unless you turn that on.",
        prevention="Raise an alert when a key is used from a new place.",
    ),
    Move(
        id="search_code",
        typed=("git log *AKIA*", "grep *AKIA*", "trufflehog|gitleaks"),
        side="defender",
        title="Search our public code for keys",
        seconds=300,
        available=lambda w: True,
        run=_search_code,
        weight=lambda w: 0.2 if not w.key_in_code or "find" in w.seen else 2,
        why="If a key leaked, our own code is the most likely place.",
        next_step="Turn off the key before removing it from the code.",
        guide="Shows whether a key is in the public code or its history. It does not show whether anyone has used it.",
        lesson="Old versions of code are public too. A key that was deleted later can still be found in the history.",
        prevention="Scan every change for keys before it is published.",
    ),
    Move(
        id="list_users",
        typed=("aws iam list-users",),
        side="defender",
        title="Look for accounts nobody knows",
        seconds=120,
        available=lambda w: w.attack_seen,
        run=_list_users,
        weight=lambda w: 0.4 if w.rogue_found else 3,
        why="An intruder may have made an account of their own.",
        next_step="Delete any account nobody recognizes.",
        guide="Lists every account. An unknown one keeps working after the leaked key is turned off.",
        lesson="A new account is a common way to stay. It often has a harmless name, such as a backup service.",
        prevention="Compare the list of accounts with your staff and systems every month.",
    ),
    Move(
        id="revoke_key",
        typed=("aws iam update-access-key ~inactive", "aws iam delete-access-key"),
        side="defender",
        title="Turn off the leaked key",
        seconds=180,
        vulnerabilities=("live_key",),
        available=lambda w: w.attack_seen and w.key_active,
        run=_revoke_key,
        weight=lambda w: 7,
        why="Anyone in the world can use this key. It has to stop working now.",
        next_step="Look for anything it created.",
        guide="Makes the leaked key useless everywhere at once. An account the attacker created with it keeps working.",
        lesson="Turning the key off is the one step that really stops it. Deleting it from the code does not.",
        prevention="Know how to replace each key, so nobody is afraid to turn one off.",
    ),
    Move(
        id="delete_user",
        typed=(f"aws iam delete-user {ROGUE}",),
        side="defender",
        title="Delete the hidden account",
        seconds=120,
        available=lambda w: w.rogue_found,
        run=_delete_user,
        weight=lambda w: 8,
        why="Nobody here made this account, so it belongs to the attacker.",
        next_step="Make sure the leaked key cannot create another.",
        guide="Removes the unknown account and its key. While the leaked key works and may create accounts, another could appear.",
        lesson="With the hidden account gone, the attacker has to rely on the leaked key again.",
        prevention="Get an alert each time an account is created.",
    ),
    Move(
        id="narrow_rights",
        typed=("aws iam put-user-policy",),
        side="defender",
        title="Limit what the account can open",
        seconds=360,
        vulnerabilities=("wide_rights",),
        available=lambda w: w.attack_seen and w.wide_rights,
        run=_narrow_rights,
        weight=lambda w: 3,
        why="An account that publishes a website has no need for customer files.",
        next_step="Turn off the leaked key.",
        guide="Stops the leaked key from listing or reading storage. It does not limit an account the attacker created.",
        lesson="Now even a working key would show the attacker nothing of value.",
        prevention="Review the rights of automatic accounts, because nobody else will ask about them.",
    ),
    Move(
        id="limit_admins",
        typed=("aws iam detach-user-policy",),
        side="defender",
        title="Stop it from creating accounts",
        seconds=180,
        vulnerabilities=("may_add_users",),
        available=lambda w: "stay" in w.seen and w.may_add_users,
        run=_limit_admins,
        weight=lambda w: 4,
        why="A publishing account should never create other accounts.",
        next_step="Delete what it already created.",
        guide="Stops the leaked key from creating more accounts. An account that already exists keeps working.",
        lesson="The right to create accounts is as good as full control, so it belongs to very few people.",
        prevention="Keep a short list of who may manage accounts.",
    ),
    Move(
        id="limit_storage",
        typed=("aws s3api put-bucket-policy",),
        side="defender",
        title="Open the files only to the office",
        seconds=300,
        vulnerabilities=("storage_open",),
        available=lambda w: w.attack_seen and w.storage_open,
        run=_limit_storage,
        weight=lambda w: 3,
        why="Nobody outside the office needs these files, whatever key they hold.",
        next_step="Turn off the leaked key.",
        guide="Refuses every reader outside the office network, whichever account they use. The key itself keeps working for other things.",
        lesson="The rule sits on the storage itself, so it holds for every key, even one you do not know about.",
        prevention="Set this for all storage that holds personal data.",
    ),
    Move(
        id="clean_code",
        typed=("git filter-repo|filter-branch", "bfg *"),
        side="defender",
        title="Remove the key from the public code",
        seconds=900,
        vulnerabilities=("key_in_code",),
        available=lambda w: "find" in w.seen and w.key_in_code,
        run=_clean_code,
        weight=lambda w: 5 if not w.key_active else 1,
        why="The key should not be there for the next person to find.",
        next_step="Make sure the key is turned off as well.",
        guide="Removes the key from the code and its history. It does not stop anyone who has already copied it.",
        lesson="This comes after turning the key off. A key that was public for one minute must be treated as stolen.",
        prevention="Keep keys in a secrets manager, never in a file next to the code.",
    ),
)

DECOYS = (
    decoy(
        id="guess_admin",
        side="attacker",
        title="Guess the administrator's password",
        command="hydra -l admin -P wordlist.txt https-post-form://signin.cloud.example",
        output="[STATUS] attack finished\n0 of 1 target completed, 0 valid password found",
        summary="The sign-in page asks for a second factor and blocks repeated guesses.",
        lesson="Keys in public code are far easier than the front door, because they need no password and no second factor.",
        typed=("hydra|medusa|ncrack *",),
        seconds=900,
    ),
    decoy(
        id="scan_shop",
        side="attacker",
        title="Scan the shop's website",
        command="nmap -sV shop.heron.example",
        output="443/tcp open  https\nNot shown: 999 filtered ports",
        summary="Only the public website answers.",
        lesson="The website is not the weak point here. The company's own code is.",
        typed=("nmap *",),
        seconds=240,
    ),
    decoy(
        id="star_code",
        side="attacker",
        title="Watch the code for changes",
        command=f"git ls-remote {REPO}",
        output="7c1e09a  refs/heads/main",
        summary="Nothing new was published.",
        lesson="Waiting for the next mistake wastes time when the first one is already there.",
        typed=("git ls-remote|fetch|pull",),
        seconds=180,
    ),
    decoy(
        id="restart_shop",
        side="defender",
        title="Restart the web shop",
        command="aws ecs update-service --service shop --force-new-deployment",
        output='"status": "ACTIVE"',
        summary="The shop started again. Nothing about the accounts changed.",
        lesson="The attacker is not in the shop. They use the cloud account directly, so a restart does not touch them.",
        typed=("aws ecs update-service", "systemctl|service restart *"),
        seconds=300,
        prompt=ADMIN,
    ),
    decoy(
        id="change_own_password",
        side="defender",
        title="Change your own password",
        command="aws iam change-password --old-password old --new-password new",
        output="",
        summary="Your password is new. The leaked key does not use a password.",
        lesson="A key works by itself. Changing passwords has no effect on it.",
        typed=("aws iam change-password",),
        seconds=120,
        prompt=ADMIN,
    ),
    decoy(
        id="check_bill",
        side="defender",
        title="Check the cloud bill",
        command="aws ce get-cost-and-usage --granularity DAILY --metrics BlendedCost",
        output='"Amount": "41.07"',
        summary="Yesterday's costs look normal.",
        lesson="A bill shows stolen computing time a day later. It shows nothing about copied files.",
        typed=("aws ce",),
        seconds=180,
        prompt=ADMIN,
    ),
)


def situation(w: CloudWorld, side: Side) -> list[str]:
    if side == "defender":
        found = [
            ("find" in w.seen and w.key_in_code, f"The key of {OWNER} is in our public code."),
            (bool(w.hostile), f"Someone uses our cloud account from {join(w.hostile)}."),
            ("look" in w.seen, "They listed our storage."),
            (w.rogue_found, f"An account that nobody here made exists: {ROGUE}."),
            (not w.key_active, "The leaked key is turned off."),
            (not w.key_in_code, "The key is out of the public code."),
            (not w.wide_rights, f"{OWNER} can only publish the shop."),
            (not w.may_add_users, f"{OWNER} cannot create accounts."),
            (not w.storage_open, "The customer files can be read only from the office."),
        ]
        return [text for yes, text in found if yes]
    found = [
        (w.key_found and w.using is None and not w.key_refused, "You have a cloud key from the public code. You have not tested it yet."),
        (w.using is not None, f"You are using the account {w.using}."),
        (w.key_refused, "The leaked key was turned off."),
        (w.rights_refused, f"{OWNER} may not open the storage."),
        (w.users_refused, f"{OWNER} may not create accounts."),
        (w.storage_found, f"The customer files are in {BUCKET}."),
        (w.storage_refused, "The customer files can be read only from the company's office."),
        (w.rogue_made and not w.rogue_refused, f"You made an account of your own, {ROGUE}."),
        (w.rogue_refused, f"{ROGUE} was deleted."),
        (w.copied > 0, f"You have {w.copied:.0%} of the customer files."),
    ]
    return [text for yes, text in found if yes]


def new_world(rng: random.Random) -> CloudWorld:
    return CloudWorld(
        addresses=pick_addresses(rng, (1,)),
        quarantined=rng.random() < 0.1,
        large_store=rng.random() < 0.1,
    )


SCENARIO = Scenario(
    id="leaked-cloud-key",
    name="Leaked cloud key",
    summary=(
        "A developer left a cloud key in public code. An attacker finds it, looks through the company's storage, "
        "makes a hidden account and copies the customer files."
    ),
    attacker_goal="Find a working cloud key and copy the customer files.",
    defender_goal="Notice that the key leaked, turn it off, remove whatever it created and keep the customer files private.",
    attacker_brief=(
        f"Your target is a company called Heron. Its shop's code is public at {REPO}, and its systems run in the cloud. "
        "You have no account there yet."
    ),
    defender_brief=(
        f"You look after Heron's cloud account. {OWNER} is the automatic account that publishes the shop, and its code is public. "
        f"Customer files are in the storage bucket {BUCKET}. Your commands run as an administrator."
    ),
    situation=situation,
    evidence=lambda w: set(w.seen),
    asset="Customer files",
    defender_prompt=ADMIN,
    cleanup_turns=12,
    stages=(
        Stage("find", "Find the key"),
        Stage("test", "Test it"),
        Stage("look", "List storage"),
        Stage("stay", "Hidden account"),
        Stage("copy", "Copy files"),
    ),
    vulnerabilities=(
        Vulnerability(
            "key_in_code",
            "A key in public code",
            "Anyone who reads the shop's code can copy the key.",
            lambda w: w.key_in_code,
        ),
        Vulnerability(
            "live_key",
            "The key never expires",
            "The key works from anywhere until someone turns it off.",
            lambda w: w.key_active,
        ),
        Vulnerability(
            "wide_rights",
            "The account can open everything",
            "An account that only publishes a website can read all storage.",
            lambda w: w.wide_rights,
        ),
        Vulnerability(
            "may_add_users",
            "It can create accounts",
            "The same account can make new accounts with full rights.",
            lambda w: w.may_add_users,
        ),
        Vulnerability(
            "storage_open",
            "Files open to any network",
            "The customer files can be read from anywhere in the world with a valid key.",
            lambda w: w.storage_open,
        ),
    ),
    moves=ATTACKER_MOVES + DEFENDER_MOVES + DECOYS,
    delays=(2, 3, 3, 1),
    fair_delay=1,
    new_world=new_world,
    attacker_has_way_in=attacker_has_way_in,
)
