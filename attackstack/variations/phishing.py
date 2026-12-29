"""New scenarios for the phishing attack."""

from __future__ import annotations

import random
from collections.abc import Mapping

from ..engine.scenario import Result, Technique
from ..engine.variation import Action, Guardrail, Obstacle
from ..scenarios.common import PROXY
from ..scenarios.phishing import MAIL, REMOTE_MAIL, STAFF, MailWorld, _blocked, _can_mail, _closed, _forwards, _inside
from .kit import Setting, Variation, Word

HIDE_FROM_SCANNER = Technique("T1497", "Virtualization/Sandbox Evasion", "Defense Evasion")
PRETEND = Technique("T1036", "Masquerading", "Defense Evasion")


def _in_session(w: MailWorld, text: str) -> tuple[str, Result | None]:
    return text, _blocked(w, text) or (None if _inside(w) else _closed(text))


def _refused_place(w: MailWorld) -> None:
    w.write_log("login", "login", f"Password accepted for {w.target}, refused because of an unusual place")


OBSTACLES = (
    Obstacle(
        id="link_scanner",
        label="Link scanner",
        stage="Pass scanner",
        idea="The mail server opens every link and holds back fake login pages, but it gives up on a page that asks a question first.",
        blocks=("send_emails",),
        error="250 accepted\n0 of 100 delivered, held by the link scanner",
        refusal="The mail server opened the link, recognized a fake login page and held the emails back.",
        alert="The link scanner held back emails that lead to a fake login page.",
        applies=lambda w, move: w.lookalikes_accepted and w.sender not in w.blocked_senders,
        ready=lambda w: _can_mail(w) and not _inside(w),
        technique=HIDE_FROM_SCANNER,
        weakness="Scanner stops at a question",
        detail="The scanner checks where a link leads, but passes any page that asks the visitor to answer something first.",
        met="A scanner opens the links in your emails and holds back your fake page.",
        passed="Your page asks a question first, so the scanner does not see the fake login.",
        given_up="The scanner now holds back every page that hides behind a question.",
        fixed="Mail with a link to a page that hides behind a question is held back.",
        around=Action(
            id="add_question",
            title="Put a question in front of the page",
            command="cp question.html /var/www/start.html",
            output="",
            summary="Visitors now see a harmless question first. The scanner does not answer it, so it never sees the login page.",
            typed=("cp *question*",),
            seconds=180,
            why="The scanner is a program. It looks at the first page and goes away.",
            next_step="Send the emails again.",
            guide=(
                "Hides the fake login page behind a simple question, so that a scanner sees nothing wrong. It fails if the "
                "scanner treats such pages as suspicious."
            ),
            lesson="A scanner sees only what the page shows it. Attackers show programs something harmless, and people the real trap.",
            prevention="Hold back links to pages that the scanner cannot see all the way through.",
        ),
        fix=Action(
            id="hold_unseen_pages",
            title="Hold back links that cannot be checked",
            command="sudo link-scanner --unseen-pages hold",
            output="Pages that cannot be checked: hold",
            summary="Mail with a link that the scanner cannot check now waits for an administrator. Caught passwords still work.",
            typed=("link-scanner *hold*",),
            seconds=90,
            weight=3,
            why="If our scanner cannot see the page, our staff should not either.",
            next_step="Reset whoever already fell for it.",
            guide=(
                "Stops more emails with this link from arriving. It does nothing about passwords that were already caught or a "
                "session that is open."
            ),
            lesson="A scanner that is unsure should ask a person, instead of letting the mail through.",
            prevention="Make holding back the normal answer to anything that cannot be checked.",
        ),
    ),
    Obstacle(
        id="usual_places",
        label="Usual places only",
        stage="Look local",
        idea="Logins from unusual places are refused, but an attacker can rent an address in the same town.",
        blocks=("sign_in",),
        error="403 Forbidden: login from an unusual place",
        refusal="The password is right, but the login came from a place where nobody in the company works.",
        applies=lambda w, move: w.reachable(w.address) and w.target not in w.reset,
        ready=lambda w: w.can_connect() and w.target is not None and not _inside(w),
        seals=lambda w: not _inside(w) and not _forwards(w),
        trace=_refused_place,
        technique=PROXY,
        weakness="Only the place is checked",
        detail="A login is trusted if it seems to come from the right town, whatever device it comes from.",
        met="The company refuses logins from unusual places.",
        passed="Your logins now seem to come from the company's own town.",
        given_up="Logins now work only from devices that the company knows.",
        fixed="Logins work only from devices that the company knows.",
        around=Action(
            id="nearby_address",
            title="Connect through a nearby address",
            command="nearby-relay start --town same",
            output="relay ready, 4 km from the target (simulated)",
            summary="Through a hijacked home router in the same town, the attacker looks like someone working from home.",
            typed=("nearby-relay",),
            seconds=120,
            why="They only look at where I am. So I will be somewhere else.",
            next_step="Sign in again with the same password.",
            guide=(
                "Makes logins seem to come from the company's own town. It does not help if the company accepts only devices it "
                "knows, or if the password was reset."
            ),
            lesson="Where a login comes from is only a hint. An address in the right town can be rented for very little.",
            prevention="Check the device as well as the place.",
        ),
        fix=Action(
            id="known_devices_only",
            title="Accept logins from known devices only",
            command="sudo kcadm.sh update authentication/config/devices -r kestrel -s config.knownDevicesOnly=true",
            output="",
            summary="A new login needs a device that the company has registered. Open sessions stay open.",
            typed=("kcadm.sh update ~*knowndevices*",),
            seconds=180,
            weight=3,
            why="An address proves nothing. A laptop that we handed out does.",
            next_step="Reset the stolen accounts and end their sessions.",
            guide=(
                "Stops new logins from unknown devices, even with the right password and from the right town. It does not close "
                "an open session or stop a forwarding rule."
            ),
            lesson="The attacker can copy a password and rent an address, but does not have one of the company's laptops.",
            prevention="Register each device when you hand it out.",
        ),
    ),
    Obstacle(
        id="company_devices",
        label="Company devices only",
        stage="Fake a device",
        idea="The shared mailbox opens only on company devices, but the mail server believes whatever a device says about itself.",
        blocks=("add_rule", "steal_mail"),
        before="stay",
        error="403 Forbidden: this mailbox needs a company device",
        refusal="The mailbox opens only on a company device.",
        applies=lambda w, move: w.reachable(w.address) and _inside(w) and w.mailbox_open,
        ready=lambda w: w.can_connect() and _inside(w),
        send=_in_session,
        technique=PRETEND,
        weakness="Devices are taken at their word",
        detail="The mail server asks a device whether it belongs to the company, and does not check the answer.",
        met="The customer mailbox opens only on a company device.",
        passed="The mail server believes that you use a company device.",
        given_up="The mail server now asks each device for proof, which you do not have.",
        fixed="The customer mailbox opens only on devices with a certificate.",
        around=Action(
            id="claim_device",
            title="Pretend to use a company device",
            command=f'curl -b session -H "X-Device: company-laptop" https://{MAIL}/device',
            output="200 OK: welcome back, company-laptop",
            summary="The attacker simply claimed to use a company laptop, and the mail server did not check.",
            typed=(f"curl *{MAIL}/device*",),
            seconds=60,
            why="It asks what device I have. Nobody says I must tell the truth.",
            next_step="Open the customer mailbox.",
            guide=(
                "Tells the mail server that this is a company device. It works only while the server does not ask for proof, and "
                "it needs an open session."
            ),
            lesson="Anything that a device says about itself can be made up. Only something it cannot copy is proof.",
            prevention="Give each device a certificate and check it at every login.",
        ),
        fix=Action(
            id="device_certificates",
            title="Ask devices for a certificate",
            command="sudo doveadm devices require-certificate customers",
            output="customers: certificate required",
            summary="The customer mailbox now opens only on devices with a certificate. A forwarding rule would still work.",
            typed=("doveadm devices *",),
            seconds=180,
            weight=3,
            why="Our server believed a stranger who said they had one of our laptops.",
            next_step="Get the attacker out.",
            guide=(
                "Keeps the mailbox closed to anyone without a registered device, even while they are signed in. It does not stop "
                "a forwarding rule or end a session."
            ),
            lesson="A certificate is stored in the device and cannot be typed or guessed, so a claim alone no longer works.",
            prevention="Protect every shared mailbox like this.",
        ),
    ),
    Obstacle(
        id="copy_limit",
        label="Copy limit",
        stage="Beat limit",
        idea="The mail server stops anyone who copies a whole mailbox at once, but does not notice when it is read page by page.",
        blocks=("steal_mail",),
        error="NO [LIMIT] Too many messages at once",
        refusal="The mail server stopped the copy, because it was too large.",
        applies=lambda w, move: w.reachable(w.address) and _inside(w) and w.mailbox_open,
        ready=lambda w: w.can_connect() and _inside(w),
        send=_in_session,
        technique=REMOTE_MAIL,
        unavoidable=False,
        detour="add_rule",
        weakness="Slow copying goes unnoticed",
        detail="The limit counts messages in one request and never adds up the requests.",
        met="The mail server stops you when you copy too much at once.",
        passed="Page by page, the mail server lets you copy as much as you like.",
        given_up="The mail server now limits how much one account can read in a day.",
        fixed="One account can read only 500 messages of the customer mailbox a day.",
        around=Action(
            id="read_by_page",
            title="Copy the mail page by page",
            command=f"curl -b session 'https://{MAIL}/pages?mailbox=customers&size=50'",
            output="page 1: 50 messages\npage 2: 50 messages",
            summary="Small pages stay under the limit, so nothing stops a program that asks for all of them.",
            typed=(f"curl *{MAIL}/pages*",),
            seconds=120,
            why="Reading mail is allowed. I will just read all of it.",
            next_step="Let the copy run to the end.",
            guide=(
                "Tests whether small requests get past the limit on one large copy. It needs an open session and does not help if "
                "the server counts a whole day."
            ),
            lesson="A limit on one request does not limit a program that sends a thousand of them.",
            prevention="Count what each account reads over a whole day.",
        ),
        fix=Action(
            id="daily_mail_limit",
            title="Limit how much an account can read in a day",
            command="sudo doveadm limit set customers --per-day 500",
            output="customers: 500 messages per account and day",
            summary="Nobody can read more than 500 customer messages a day, so a full copy would take months.",
            typed=("doveadm limit *",),
            seconds=90,
            weight=3,
            why="No colleague reads forty thousand messages in a day.",
            next_step="Get the attacker out.",
            guide=(
                "Stops a full copy of the mailbox, however slowly it is made. It does not end the session or stop a forwarding "
                "rule."
            ),
            lesson="A daily limit fits how people work and gets in the way of a program that wants everything.",
            prevention="Raise an alert when an account comes close to its limit.",
        ),
    ),
)


def _no_forwarding(w: MailWorld) -> None:
    w.forwarding_allowed = False


def _matching_numbers(w: MailWorld) -> None:
    w.simple_prompts = False


def _small_mailbox(w: MailWorld, rng: random.Random) -> None:
    w.large_mailbox = False


GUARDRAILS = (
    Guardrail(
        id="no_forwarding",
        label="No forwarding outside",
        not_with=("copy_limit", "company_devices"),
        idea="Mail cannot be forwarded outside the organization, so a forwarding rule is refused.",
        turn_on=_no_forwarding,
        closes="outside_forwarding",
    ),
    Guardrail(
        id="matching_numbers",
        label="Matching numbers on the phone",
        idea="Approving a login on a phone needs a number from the login page, so a flood of requests gets nowhere.",
        turn_on=_matching_numbers,
        closes="simple_prompts",
    ),
)

# First names that are not also words in the texts.
PEOPLE = (
    "amara", "bruno", "carla", "dmitri", "elena", "farid", "greta", "hugo", "imani", "jasper", "keiko", "liam", "marta", "nadia",
    "oscar", "paula", "quentin", "rosa", "samir", "tessa", "ursula", "viktor", "wanda", "zoe",
)  # fmt: skip


def names(words: Mapping[str, str], rng: random.Random) -> dict[str, str]:
    people = [p for p in PEOPLE if p not in words.values()]
    return {
        "kestrel": words["short_name"],
        "company": words["organization_kind"],
        "customers": words["people"],
        "customer": words["person"],
        "sales team": words["team"],
        "40212": str(rng.randrange(20000, 60000)),
        **dict(zip(STAFF, rng.sample(people, len(STAFF)), strict=True)),
    }


VARIATION = Variation(
    words=(
        Word("short_name", "Short name", "the organization's name as one word. It becomes its web address, such as fernhill", "kestrel"),
        Word("organization_kind", "Kind of organization", "what kind of organization it is, such as hospital", "company", one_word=False),
        Word(
            "people",
            "People at stake",
            "the people whose mail is at stake, in the plural. It is also a mailbox, such as patients",
            "customers",
        ),
        Word("person", "One person", "one of those people, such as patient", "customer"),
        Word("team", "Team that answers mail", "the team that answers that mail, such as front desk", "sales team", one_word=False),
    ),
    names=names,
    obstacles=OBSTACLES,
    guardrails=GUARDRAILS,
    prepared=(
        Setting(
            "Whitmore Children's Hospital",
            "A children's hospital answers questions from worried parents by mail. The shared mailbox is full of names, symptoms and "
            "test results.",
            dict(short_name="whitmore", organization_kind="hospital", people="parents", person="parent", team="ward desk"),
        ),
        Setting(
            "Tarn Valley University",
            "A university helps its students with money trouble and illness through one shared mailbox. What they write there is "
            "meant for nobody else.",
            dict(short_name="tarnvalley", organization_kind="university", people="students", person="student", team="advice team"),
        ),
        Setting(
            "Corbel and Lane Architects",
            "A firm of architects plans bank branches and private homes. Its clients send floor plans, alarm details and holiday "
            "dates by mail.",
            dict(short_name="corbel", organization_kind="firm", people="clients", person="client", team="project office"),
        ),
        Setting(
            "Seabright Shelter",
            "A charity finds safe homes for people who had to leave theirs. Their letters contain new addresses that must never get "
            "out.",
            dict(short_name="seabright", organization_kind="charity", people="residents", person="resident", team="welcome team"),
        ),
    ),
    target=0.4,
    make_up=_small_mailbox,
)
