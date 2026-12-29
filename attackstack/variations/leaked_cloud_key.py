"""New scenarios for the leaked cloud key attack."""

from __future__ import annotations

import random
from collections.abc import Mapping

from ..engine.scenario import Result, Technique
from ..engine.variation import Action, Guardrail, Obstacle
from ..scenarios.common import PROXY
from ..scenarios.leaked_cloud_key import BUCKET, OWNER, ROGUE, STORAGE_DATA, CloudWorld, dead
from .kit import Setting, Variation, Word

MORE_RIGHTS = Technique("T1098.003", "Additional Cloud Roles", "Privilege Escalation")


def _signed_in(w: CloudWorld) -> bool:
    return w.using is not None


def _account_works(w: CloudWorld) -> bool:
    if w.using == ROGUE:
        return w.rogue_exists
    return w.using == OWNER and w.key_active and not w.quarantined and w.wide_rights


def _send(w: CloudWorld, text: str) -> tuple[str, Result | None]:
    """The cloud refuses whoever uses an account that no longer works."""
    return text, dead(w, text)


def _drop_added_rights(w: CloudWorld) -> None:
    if "self_service" in w.obstacles.beaten:
        w.wide_rights = False


def _can_reach_files(w: CloudWorld, move: str) -> bool:
    return _account_works(w) and w.storage_open


OBSTACLES = (
    Obstacle(
        id="known_addresses",
        label="Known addresses only",
        stage="Match address",
        idea="The key works only from the addresses of a public build service, but anyone can rent a machine there.",
        blocks=("test_key",),
        error="An error occurred (AccessDenied): explicit deny by address",
        refusal="The key is accepted only from the service that builds the shop.",
        applies=lambda w, move: w.key_active,
        ready=lambda w: w.key_found and w.using is None and not w.key_refused,
        seals=lambda w: w.using is None and not w.rogue_exists,
        trace=lambda w: w.write_log("trail", "test", f"GetCallerIdentity by {OWNER}: AccessDenied by address"),
        technique=PROXY,
        weakness="Key trusts a shared service",
        detail="The key works from every machine of a public build service, and thousands of strangers use the same one.",
        met="The key works only from the addresses of a public build service.",
        passed="You work from a machine at the same build service.",
        given_up="The key now works only from the company's own build machine.",
        fixed="The key works only from our own build machine.",
        around=Action(
            id="rent_builder",
            seconds=300,
            title="Rent a machine at the build service",
            command="buildhost run --shell",
            output="machine ready (simulated)",
            summary="The attacker now works from the build service, so the cloud accepts the address.",
            typed=("buildhost",),
            why="They trust the build service. Anyone with an email address can get a machine there.",
            next_step="Test the key from here.",
            guide=(
                "Gets an address that the key is allowed to be used from. It does not help if the company accepts only its own "
                "machine or turned the key off."
            ),
            lesson="An address that is shared with strangers proves nothing about who is using it.",
            prevention="Trust only addresses that belong to you alone.",
        ),
        fix=Action(
            id="own_builder_only",
            seconds=240,
            title="Accept the key from our own machine only",
            command=f"aws iam put-user-permissions-boundary --user-name {OWNER} --permissions-boundary own-builds-only",
            output="",
            summary="Nobody can start using the key from outside our own build machine. A session that is already open continues.",
            typed=("aws iam put-user-permissions-boundary",),
            weight=3,
            why="Half the internet can get an address at that build service.",
            next_step="Turn off the leaked key.",
            guide=(
                "Stops anyone else from starting to use the key. Someone who already uses it stays in, and an account that they "
                "created keeps working."
            ),
            lesson="Now the key is tied to one machine, so a copy of it is of little use anywhere else.",
            prevention="Set this when you create a key, not after it leaks.",
        ),
    ),
    Obstacle(
        id="self_service",
        label="Limited account rights",
        stage="Take rights",
        idea="The leaked account may not list the storage, but it is allowed to give itself more rights.",
        blocks=("list_storage",),
        error="An error occurred (AccessDenied) when calling ListBuckets",
        refusal="This account may not list the storage.",
        applies=lambda w, move: w.using == OWNER and _account_works(w),
        ready=_signed_in,
        send=_send,
        close=_drop_added_rights,
        trace=lambda w: w.write_log("trail", "look", f"ListBuckets by {OWNER}: AccessDenied"),
        technique=MORE_RIGHTS,
        weakness="Accounts can raise their own rights",
        detail="The account has few rights, but one of them lets it add any other right to itself.",
        met="This account may not list the storage.",
        passed="You gave the account the right to list and read the storage.",
        given_up="Accounts can no longer give themselves more rights.",
        fixed="No account can change its own rights.",
        around=Action(
            id="raise_rights",
            seconds=120,
            title="Give the account more rights",
            command=f"aws iam attach-user-policy --user-name {OWNER} --policy-arn arn:aws:iam::aws:policy/AmazonS3FullAccess",
            output="",
            summary="The account was allowed to change its own rights, so it can now open all storage.",
            typed=("aws iam attach-user-policy",),
            why="I may not look at the storage, but maybe I may change what I am allowed to do.",
            next_step="List the storage again.",
            guide=(
                "Adds the right to list and read storage. It works only while accounts may change their own rights, and it needs "
                "an account that still works."
            ),
            lesson="A right to hand out rights is worth as much as all of them together.",
            prevention="Never let an account change its own rights.",
        ),
        fix=Action(
            id="stop_self_service",
            seconds=300,
            title="Stop accounts from raising their own rights",
            command="aws organizations attach-policy --policy-id no-self-service --target-id 111122223333",
            output="",
            summary="No account can add rights to itself any more, and rights that were added this way are gone.",
            typed=("aws organizations attach-policy",),
            weight=3,
            why="This account gave itself rights that nobody here approved.",
            next_step="Turn off the leaked key.",
            guide=(
                "Takes away rights that an account gave itself and prevents more. It does not turn off the key or remove an "
                "account that the attacker created."
            ),
            lesson="The rule applies to every account at once, so it also covers the ones you have not checked.",
            prevention="Keep the right to change rights with a few people.",
        ),
    ),
    Obstacle(
        id="sealed_files",
        label="Encrypted files",
        stage="Get file key",
        idea="The files are encrypted with a second key, but the leaked account may allow itself to use that key.",
        blocks=("copy_storage",),
        error="fatal error: An error occurred (AccessDenied) when calling Decrypt",
        refusal="The files are encrypted, and this account may not use the key for them.",
        applies=_can_reach_files,
        ready=lambda w: _signed_in(w) and w.storage_found,
        send=_send,
        trace=lambda w: w.write_log("trail", "copy", f"Decrypt by {w.using}: AccessDenied"),
        technique=MORE_RIGHTS,
        weakness="File key can be shared by anyone",
        detail="The files are encrypted, but any account may permit itself to use the key that opens them.",
        met="The customer files are encrypted with a key that you may not use yet.",
        passed="You may use the key that opens the customer files.",
        given_up="Only the administrators can hand out the key for the files now.",
        fixed="Only administrators decide who may use the key for the files.",
        around=Action(
            id="grant_file_key",
            seconds=180,
            title="Allow yourself to use the file key",
            command="aws kms create-grant --key-id files --operations Decrypt --grantee-principal self",
            output='"GrantId": "simulated"',
            summary="The cloud let the attacker add themselves to the list of accounts that may open the files.",
            typed=("aws kms create-grant",),
            why="The files are locked, but the lock lets anyone copy the key.",
            next_step="Copy the files again.",
            guide=(
                "Permits this account to open the encrypted files. It works only while ordinary accounts may share the key, and "
                "the key owner can cancel it."
            ),
            lesson="Encryption is only as good as the rules about who may use the key.",
            prevention="Let only administrators decide who can use an encryption key.",
        ),
        fix=Action(
            id="protect_file_key",
            seconds=240,
            title="Limit who may use the file key",
            command="aws kms put-key-policy --key-id files --policy file://admins-only.json",
            output="",
            summary="Every permission that was not given by an administrator is cancelled. The files cannot be opened from outside.",
            typed=("aws kms put-key-policy",),
            weight=3,
            why="Someone gave themselves the key to our files.",
            next_step="Turn off the leaked key.",
            guide=(
                "Makes copied files unreadable for anyone without an administrator's permission. It does not turn off the leaked "
                "key or remove other accounts."
            ),
            lesson="Without the right to decrypt, a copy of the files is only noise.",
            prevention="Review the rules for each encryption key when you create it.",
        ),
    ),
    Obstacle(
        id="blocked_copies",
        label="No copies outside",
        stage="Make a link",
        idea="The storage refuses to copy files outside the organization, but it still makes share links that work anywhere.",
        blocks=("copy_storage",),
        error="fatal error: An error occurred (AccessDenied): copying outside the organization is off",
        refusal="The storage does not allow files to be copied outside the company.",
        applies=_can_reach_files,
        ready=lambda w: _signed_in(w) and w.storage_found,
        send=_send,
        trace=lambda w: w.write_log("trail", "copy", f"CopyObject by {w.using}: AccessDenied"),
        technique=STORAGE_DATA,
        weakness="Share links get around the rule",
        detail="Copying outside the company is off, but anyone with a share link can still download the files.",
        met="The customer files cannot be copied outside the company directly.",
        passed="You can make share links for the customer files.",
        given_up="Share links for the customer files no longer work.",
        fixed="Share links for the customer files are off.",
        around=Action(
            id="make_link",
            seconds=120,
            title="Make a share link",
            command=f"aws s3 presign s3://{BUCKET} --expires-in 3600",
            output="https://storage.example/share/simulated",
            summary="The storage made a link that opens the files from anywhere for an hour.",
            typed=("aws s3 presign",),
            why="They blocked copying, but people still need to share files somehow.",
            next_step="Download everything through links.",
            guide=(
                "Makes links that open the files without any login. It works only while share links are on and the account can "
                "read the files."
            ),
            lesson="A rule that covers one way out does not help while another stays open.",
            prevention="List every way a file can leave, and close each of them.",
        ),
        fix=Action(
            id="stop_links",
            seconds=180,
            title="Turn off share links",
            command=f"aws s3api put-public-access-block --bucket {BUCKET} --public-access-block-configuration file://no-links.json",
            output="",
            summary="Share links for the customer files no longer work, including the ones that were already made.",
            typed=("aws s3api put-public-access-block",),
            weight=3,
            why="Nobody needs to share these files with a link.",
            next_step="Turn off the leaked key.",
            guide=(
                "Cancels every share link for these files, so nothing gets around the ban on copies. It does not turn off the "
                "leaked key."
            ),
            lesson="With the links gone, the ban on copying finally holds.",
            prevention="Turn share links off for every store with personal data.",
        ),
    ),
)


def _no_new_accounts(w: CloudWorld) -> None:
    w.may_add_users = False


def _small_store(w: CloudWorld, rng: random.Random) -> None:
    w.large_store = False


GUARDRAILS = (
    Guardrail(
        id="no_new_accounts",
        label="No new accounts",
        idea="The leaked account may not create other accounts, so the attacker cannot prepare a second way in.",
        turn_on=_no_new_accounts,
        closes="may_add_users",
    ),
)


def names(words: Mapping[str, str], rng: random.Random) -> dict[str, str]:
    size = rng.randrange(200, 900)
    return {
        "heron": words["short_name"],
        "company": words["organization_kind"],
        "web shop": f"public {words['product']}",
        "shop": words["product"],
        "customer": words["person"],
        "invoices": rng.choice(("invoices", "archive", "letters")),
        OWNER: rng.choice(("deploy-bot", "release-bot", "publish-bot", "build-bot")),
        ROGUE: rng.choice(("backup-svc", "metrics-svc", "sync-svc", "health-svc")),
        "64.2": f"{size / 10}",
    }


VARIATION = Variation(
    words=(
        Word("short_name", "Short name", "the organization's name as one word, such as fernhill", "heron"),
        Word("organization_kind", "Kind of organization", "what kind of organization it is, such as hospital", "company", one_word=False),
        Word("product", "Public program", "the program whose code is public, such as portal, app or map", "shop"),
        Word("person", "Person at stake", "one of the people whose files are at stake, such as patient", "customer"),
    ),
    names=names,
    obstacles=OBSTACLES,
    guardrails=GUARDRAILS,
    prepared=(
        Setting(
            "Marlow Health Trust",
            "A group of clinics lets patients book visits in an app that volunteers helped to write. Their scans and letters are kept "
            "in the cloud.",
            dict(short_name="marlow", organization_kind="health trust", product="app", person="patient"),
        ),
        Setting(
            "Quarry Hill Council",
            "A town council publishes the code of its parking map, as the law asks. Its cloud storage also holds scanned identity "
            "papers.",
            dict(short_name="quarryhill", organization_kind="council", product="map", person="resident"),
        ),
        Setting(
            "Lumen Tutors",
            "A tutoring service built its lesson planner with help from other teachers. School reports and home addresses are stored in "
            "the same cloud.",
            dict(short_name="lumen", organization_kind="tutoring service", product="planner", person="student"),
        ),
        Setting(
            "Driftwood Insurance",
            "An insurer for small boats shares the code of its damage calculator. Claims with bank details and photos of homes are kept "
            "next to it.",
            dict(short_name="driftwood", organization_kind="insurer", product="calculator", person="member"),
        ),
    ),
    target=0.44,
    make_up=_small_store,
)
