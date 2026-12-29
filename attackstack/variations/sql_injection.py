"""New scenarios for the SQL injection attack."""

from __future__ import annotations

import random
from collections.abc import Mapping

from ..engine.scenario import Result, Technique
from ..engine.variation import Action, Guardrail, Obstacle
from ..scenarios.sql_injection import (
    EXPLOIT,
    SITE,
    SQLMAP,
    STAFF,
    STAFF_PASSWORD,
    TARGET,
    ShopWorld,
    _blocked,
    _can_inject,
    _can_use_login,
)
from .kit import Setting, Variation, Word, an_address

LOOK_UP_PEOPLE = Technique("T1589", "Gather Victim Identity Information", "Reconnaissance")
FILE_PASSWORDS = Technique("T1552.001", "Credentials In Files", "Credential Access")
ABUSE_RIGHTS = Technique("T1548", "Abuse Elevation Control Mechanism", "Privilege Escalation")


def _from_outside(w: ShopWorld, text: str) -> tuple[str, Result | None]:
    return text, _blocked(w, text)


def _injectable(w: ShopWorld, move: str) -> bool:
    return w.reachable(w.address) and w.query_unsafe and (w.disguised or not w.filter_on)


def _too_many(w: ShopWorld) -> None:
    w.write_log("web", "inject", '"GET /search?q=lamp\'+UNION+SELECT-- HTTP/1.1" 429')


def _login_worked(w: ShopWorld) -> bool:
    return w.admin_open and w.password == w.staff_password


OBSTACLES = (
    Obstacle(
        id="request_limit",
        label="Request limit",
        stage="Beat limit",
        idea="The website refuses visitors who send many requests in a few seconds, but slow visitors are never counted.",
        blocks=("list_tables", "read_staff", "dump_records"),
        error="[CRITICAL] HTTP error 429 (Too Many Requests)",
        refusal="The website noticed too many requests at once and refused them.",
        applies=_injectable,
        ready=_can_inject,
        seals=lambda w: not (w.admin_open and (w.admin_session or w.password == w.staff_password)),
        send=_from_outside,
        trace=_too_many,
        technique=EXPLOIT,
        weakness="Slow requests are never limited",
        detail="The website limits bursts of requests, but not how many one visitor sends in an hour.",
        met="The website refuses you when you send many requests at once.",
        passed="Your requests are now slow enough to stay under the website's limit.",
        given_up="The website now limits your requests for a whole day.",
        fixed="The website limits how many searches each visitor can make in a day.",
        around=Action(
            id="slow_requests",
            title="Send the requests slowly",
            command=f"{SQLMAP} --delay=3 --banner",
            output="[INFO] waiting 3 seconds between requests\n[INFO] no request was refused",
            summary="With a pause between them, the requests no longer trigger the limit.",
            typed=(f"sqlmap {SITE}/search* --delay*",),
            seconds=180,
            why="The limit looks for bursts. If I wait between requests, I look like any other visitor.",
            next_step="Go on reading the database, slowly.",
            guide=(
                "Adds a pause between requests to stay under a limit on bursts. It costs time, and it does not help if the "
                "website counts requests over a whole day."
            ),
            lesson="A limit on requests per second stops only tools in a hurry. An attacker with patience stays under it.",
            prevention="Limit requests over longer periods as well, and fix the query that makes them dangerous.",
        ),
        fix=Action(
            id="daily_search_limit",
            title="Limit searches for a whole day",
            command="echo 'limit_searches 200 per day;' | sudo tee /etc/nginx/snippets/search-limit.conf",
            output="limit_searches 200 per day;",
            summary="Each visitor can make only a limited number of searches in a day. The search box itself is unchanged.",
            typed=("echo|printf|tee *search*limit*", "echo|printf|tee *limit*search*"),
            seconds=120,
            weight=3,
            why="Someone is sending us odd searches at a steady pace, just below our limit.",
            next_step="Fix the search query.",
            guide=(
                "Counts searches over a whole day, so tools that read the database piece by piece are cut off. It does not fix "
                "the query or stop a stolen staff login."
            ),
            lesson="Reading a database through a search box takes many requests. A daily limit cuts that off.",
            prevention="Keep the limit, but fix the query as well.",
        ),
    ),
    Obstacle(
        id="login_question",
        label="Code for the staff page",
        stage="Pass check",
        idea="The staff page asks for a code from a phone, but staff can answer a personal question instead, which is easy to look up.",
        blocks=("sign_in",),
        error="HTTP/1.1 200 OK\nEnter the code from your phone, or answer your question.",
        refusal="The password is right, but the page also wants a code from a phone.",
        applies=lambda w, move: w.reachable(w.address) and _login_worked(w),
        ready=lambda w: w.can_connect() and _can_use_login(w),
        seals=lambda w: not w.query_unsafe and not w.admin_session,
        send=_from_outside,
        trace=lambda w: w.write_log("web", "admin", '"POST /admin/login HTTP/1.1" 200 code=missing'),
        technique=LOOK_UP_PEOPLE,
        unavoidable=False,
        detour="dump_records",
        detour_weight=7,
        weakness="Easy question instead of a code",
        detail="Staff can answer a personal question instead of using the code from their phone.",
        met="The staff page wants a code from a phone, or the answer to a personal question.",
        passed=f"You know the answer to {STAFF}'s personal question.",
        given_up="The staff page now accepts only a code from a phone.",
        fixed="The staff page accepts only a code from a phone.",
        around=Action(
            id="look_up_answer",
            title="Look up the answer to the question",
            command=f"curl -s {SITE}/team | grep -A2 -i {STAFF}",
            output=f"{STAFF}: came to us from Lisbon (simulated)",
            summary="The team page gives away the answer: the town where this person grew up.",
            typed=(f"curl|wget *{TARGET}/team*",),
            seconds=180,
            why="The question asks for a home town. People tell the internet that all the time.",
            next_step="Sign in and answer the question.",
            guide=(
                "Searches public pages for the answer to the personal question. It looks like an ordinary visit. It does not "
                "help if the question can no longer be used."
            ),
            lesson="Answers to personal questions are often public, so they add almost nothing to a password.",
            prevention="Do not offer a weaker way around a second factor.",
        ),
        fix=Action(
            id="remove_question",
            title="Accept only the code from a phone",
            command="sudo php /srv/shop/bin/staff-login.php --no-questions",
            output="Personal questions are off for 3 accounts.",
            summary="The personal question is gone. Without the phone, nobody new can sign in. Open sessions stay open.",
            typed=("php *staff-login*",),
            seconds=180,
            weight=5,
            why="Anyone can look up the answers to these questions.",
            next_step="Sign out anyone who is already in.",
            guide=(
                "Makes the phone code the only second step, so a cracked password is not enough to sign in. It does not close a "
                "session that is already open or stop injection."
            ),
            lesson="A second factor protects an account only when there is no easier way around it.",
            prevention="Plan for lost phones with printed codes kept in a safe place.",
        ),
    ),
    Obstacle(
        id="secret_salt",
        label="Secret mixed into passwords",
        stage="Find secret",
        idea="A secret value is mixed into every stored staff password, but an old copy of the website's code gives it away.",
        blocks=("crack_hash",),
        error="Status...........: Exhausted\nRecovered........: 0/1 (0.00%), a secret value is missing",
        refusal="The passwords are mixed with a secret value, so guesses cannot be checked without it.",
        applies=lambda w, move: not w.hash_is_slow,
        ready=lambda w: w.can_connect() and w.has_hash,
        seals=lambda w: not w.query_unsafe and w.password is None and not w.admin_session,
        send=_from_outside,
        technique=FILE_PASSWORDS,
        unavoidable=False,
        detour="dump_records",
        detour_weight=7,
        weakness="Secret value in public files",
        detail="The secret that protects the staff passwords is in an old copy of the code that anyone can download.",
        met="The staff passwords are mixed with a secret value that you do not have.",
        passed="You have the secret value that is mixed into the staff passwords.",
        given_up="The secret value was changed, so the stolen password cannot be cracked.",
        fixed="The secret value is new and no longer in public files.",
        around=Action(
            id="find_secret",
            title="Look for the secret in public files",
            command=f"curl -s {SITE}/old/site-code.zip -o code.zip && unzip -p code.zip | grep -i secret",
            output="login_secret = ******** (simulated)",
            summary="An old copy of the website's code can be downloaded, and the secret is written in it.",
            typed=(f"curl|wget *{TARGET}/old*",),
            seconds=180,
            why="The website has to know this secret, so it is somewhere in its code.",
            next_step="Crack the password with the secret.",
            guide=(
                "Looks for an old copy of the website's code that contains the secret. It looks like an ordinary download. It "
                "fails if the secret was replaced."
            ),
            lesson="A secret in the code spreads with every copy of the code. One forgotten download is enough.",
            prevention="Keep secrets out of the code, and replace them when a copy gets out.",
        ),
        fix=Action(
            id="replace_secret",
            title="Replace the secret value",
            command="sudo php /srv/shop/bin/replace-secret.php --remove-old-copies",
            output="New secret in use. 1 public copy removed.",
            summary="The old secret is useless. A password that was already cracked still works until it is reset.",
            typed=("php *replace-secret*",),
            seconds=120,
            weight=2.5,
            why="Our code, with the secret in it, could be downloaded by anyone.",
            next_step="Reset the staff passwords too.",
            guide=(
                "Changes the secret that is mixed into staff passwords and removes the public copy, so a stolen hash can no "
                "longer be cracked. It does not help if the password is already known."
            ),
            lesson="Without the secret, guesses cannot be checked against a stolen hash, however fast the attacker's machine is.",
            prevention="Keep the secret in a store that the database and the website's files never contain.",
        ),
    ),
    Obstacle(
        id="second_approval",
        label="Second approval for exports",
        stage="Get approval",
        idea="An export of all records must be approved by a second person, but staff can approve their own request.",
        blocks=("export_records",),
        error="HTTP/1.1 202 Accepted\nWaiting for approval by a second person.",
        refusal="The export waits until a second person approves it.",
        applies=lambda w, move: w.reachable(w.address) and w.admin_open and w.admin_session,
        ready=lambda w: w.can_connect() and w.signed_in,
        send=_from_outside,
        trace=lambda w: w.write_log("web", "admin", '"GET /admin/export?table=customers HTTP/1.1" 202'),
        technique=ABUSE_RIGHTS,
        unavoidable=False,
        detour="dump_records",
        detour_weight=7,
        weakness="Staff approve their own exports",
        detail="The admin page asks for a second approval, but does not check that it comes from someone else.",
        met="An export needs the approval of a second person.",
        passed="Your export request is approved.",
        given_up="Someone else now has to approve every export.",
        fixed="Every export needs approval from a different person.",
        around=Action(
            id="approve_export",
            title="Approve the request with the same account",
            command=f'curl -s -b jar -d "request=1&approve=yes" {SITE}/admin/approve',
            output="Request 1 approved.",
            summary="The page accepted an approval from the same person who asked for the export.",
            typed=(f"curl|wget *{TARGET}/admin/approve*",),
            seconds=30,
            why="It asks for a second person, but maybe nobody checks who that is.",
            next_step="Download the export.",
            guide=(
                "Tries to approve the export with the account that asked for it. It works only if the page does not check who "
                "approves, and only while the admin session lasts."
            ),
            lesson="A rule that takes two people works only if the system checks that there are two.",
            prevention="Test such rules by trying to break them with a single account.",
        ),
        fix=Action(
            id="separate_approver",
            title="Require a different person to approve",
            command="sudo git -C /srv/shop merge fix/second-approver",
            output="Fast-forward\n approve.php | 5 ++++-",
            summary="Nobody can approve their own export any more, and earlier approvals are cancelled.",
            typed=("git merge|pull|cherry-pick|checkout *second-approver*",),
            seconds=180,
            weight=6,
            why="One stolen account should not be able to ask for an export and approve it too.",
            next_step="Sign the attacker out.",
            guide=(
                "Makes the admin page refuse approval by the person who asked, so one stolen account cannot export the records. "
                "It does not stop injection through the search box."
            ),
            lesson="Now the attacker would need two staff accounts, not one.",
            prevention="Send every approval request to a manager by message, so that a strange one is noticed.",
        ),
    ),
)


def _set(**facts: bool):
    def turn_on(w: ShopWorld) -> None:
        for name, value in facts.items():
            setattr(w, name, value)

    return turn_on


def _common_password(w: ShopWorld, rng: random.Random) -> None:
    """The staff password is on the first list that the attacker tries."""
    w.lists_needed = 1


GUARDRAILS = (
    Guardrail(
        id="hidden_errors",
        label="Hidden error messages",
        idea="Visitors never see database errors, so the attacker must find the hole without them.",
        turn_on=_set(errors_shown=False),
        closes="shown_errors",
        never_with=("web_filter",),
    ),
    Guardrail(
        id="web_filter",
        label="Web filter",
        idea="A web filter already refuses requests that look like known attacks.",
        turn_on=_set(filter_on=True),
    ),
    Guardrail(
        id="office_admin",
        label="Staff page for the office only",
        idea="Only the office can open the staff page, so a stolen login is useless from outside.",
        turn_on=_set(admin_open=False),
        closes="open_admin",
    ),
    Guardrail(
        id="slow_hashes",
        label="Slow password hashes",
        idea="Staff passwords are stored with a slow hash that cannot be cracked in time.",
        turn_on=_set(weak_hashes=False),
        closes="weak_hash",
    ),
)


def names(words: Mapping[str, str], rng: random.Random) -> dict[str, str]:
    place, records, record = words["place"], words["people"], words["person"]
    goods, item = words["items"], words["search_word"]
    rows = rng.randrange(1200, 9800)
    return {
        TARGET: an_address(rng),
        "shop": place,
        "web shop": words["website"],
        "shop01": words["server"],
        "shopweb": f"{place}web",
        "customers": records,
        "customer": record,
        "products": goods,
        "product": goods,
        "only the product table": f"only the {goods} table",
        "the product list": f"the list of {goods}",
        "orders": words["other_table"],
        "lamp": item,
        "price": "status",
        "card": words["detail"],
        "card numbers": "details",
        "maria": words["staff_member"],
        STAFF_PASSWORD: f"{rng.choice(('butterfly', 'rainbow', 'football', 'chocolate'))}{rng.randrange(1, 99)}",
        "/cart": "/help",
        "the shopping cart": "the help pages",
        "4,812": f"{rows:,}",
        "Lisbon": rng.choice(("Lisbon", "Bergen", "Leeds", "Turin", "Ghent")),
    }


VARIATION = Variation(
    words=(
        Word("place", "Short name", "what the organization is called for short. It is also the database name, such as library", "shop"),
        Word("website", "Kind of website", "what kind of website it is, such as online library", "web shop", one_word=False),
        Word("server", "Server name", "the web server's host name", "shop01"),
        Word(
            "people",
            "People at stake",
            "the people whose records are at stake, in the plural. It is a table name, such as members",
            "customers",
        ),
        Word("person", "One person", "one of those people, such as member", "customer"),
        Word(
            "items",
            "What visitors search for",
            "what visitors search for on the website, in the plural. It is a table name, such as books",
            "products",
        ),
        Word("search_word", "Example search", "one of those things, as a visitor might type it", "lamp"),
        Word("other_table", "What else staff manage", "something else the staff manage, in the plural, such as loans", "orders"),
        Word("detail", "Sensitive detail", "a sensitive detail stored about each person, such as phone or address", "card"),
        Word("staff_member", "Staff member", "a first name, in lower case, of someone on the staff", "maria"),
    ),
    names=names,
    obstacles=OBSTACLES,
    guardrails=GUARDRAILS,
    prepared=(
        Setting(
            "Eastmoor Public Library",
            "A town library lets readers search its catalog online. The same database remembers every member's home address and "
            "every book they ever borrowed.",
            dict(place="library", website="online library", server="reads01", people="members", person="member", items="books",
                 search_word="poetry", other_table="loans", detail="address", staff_member="helen"),
        ),
        Setting(
            "Juniper Travel",
            "A travel agency sells walking holidays through a search page. Behind it sit the passport numbers of everyone who has "
            "booked a trip.",
            dict(place="agency", website="travel website", server="trips02", people="travelers", person="traveler", items="tours",
                 search_word="alps", other_table="bookings", detail="passport", staff_member="david"),
        ),
        Setting(
            "Kestrel Fitness",
            "A chain of gyms has a page where members look up classes. The database also holds health notes that members shared "
            "with their trainers.",
            dict(place="gym", website="fitness website", server="gym01", people="members", person="member", items="classes",
                 search_word="yoga", other_table="payments", detail="healthnote", staff_member="ruth"),
        ),
        Setting(
            "Oldgate Museum",
            "A museum put its whole collection online. The website shares a database with the list of donors, some of whom asked to "
            "stay anonymous.",
            dict(place="museum", website="museum website", server="arts01", people="donors", person="donor", items="paintings",
                 search_word="landscape", other_table="tickets", detail="phone", staff_member="clara"),
        ),
    ),
    make_up=_common_password,
)
