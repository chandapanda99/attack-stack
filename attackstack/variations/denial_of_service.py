"""New scenarios for the denial of service attack."""

from __future__ import annotations

import random
from collections.abc import Mapping

from ..engine.scenario import Technique
from ..engine.variation import Action, Guardrail, Obstacle
from ..scenarios.denial_of_service import BOTNET, TARGET, ShopWorld, _ready
from .kit import Setting, Variation, Word, an_address

SHARE_PASS = Technique("T1550.004", "Web Session Cookie", "Defense Evasion")
FOLLOW = Technique("T1590.005", "IP Addresses", "Reconnaissance")


def _spare_takes_over(w: ShopWorld) -> None:
    w.stopped.update({"network", "pages", "origin"})


OBSTACLES = (
    Obstacle(
        id="abroad_filter",
        label="Filter for foreign traffic",
        stage="Go local",
        idea="The internet provider drops floods from other countries, but not from hijacked devices in the same country.",
        blocks=("flood_line",),
        error="target: 200 OK in 0.2 s\n3910 of 4000 devices dropped on the way",
        refusal="The provider drops traffic from abroad, and most of these devices are abroad.",
        applies=lambda w, move: w.works("network"),
        ready=_ready,
        close=lambda w: w.stopped.update({"network", "origin"}),
        technique=BOTNET,
        unavoidable=False,
        detour="flood_pages",
        weakness="Only foreign floods are dropped",
        detail="The provider drops floods by country, so one from devices nearby gets through.",
        met="The shop's provider drops floods from other countries.",
        passed="Your devices are in the shop's own country, so the provider lets them through.",
        given_up="The provider now drops floods from every country.",
        fixed="The provider drops floods wherever they come from.",
        around=Action(
            id="local_devices",
            title="Use devices in the same country",
            command="floodctl region --local",
            output="4000 local devices ready (simulated)",
            summary="The attacker switched to hijacked devices in the shop's own country.",
            typed=("floodctl region",),
            seconds=30,
            why="They cannot drop their own country, because that is where their customers are.",
            next_step="Flood the line again.",
            guide=(
                "Gets past a filter that goes by country. It does not help against a filtering service, or a provider that looks "
                "at how the traffic behaves."
            ),
            lesson="Hijacked devices are everywhere, so the country says little about who is behind the traffic.",
            prevention="Filter by what traffic does, not by where it comes from.",
        ),
        fix=Action(
            id="filter_by_behavior",
            title="Have the provider filter by behavior",
            command="provider-cli filter --mode behavior",
            output="filter: behavior, all countries",
            summary="The provider now drops any flood before it reaches our line. Searches still get through.",
            typed=("provider-cli filter",),
            seconds=120,
            weight=2,
            why="This flood comes from our own country, so a list of countries is no use.",
            next_step="Watch for a flood of searches.",
            guide=(
                "Stops floods that fill the line, from any country. It does nothing against floods of searches, which look like "
                "real visitors."
            ),
            lesson="A flood can be recognized by its shape: far too much traffic that nobody asked for.",
            prevention="Ask your provider for this before you need it.",
        ),
    ),
    Obstacle(
        id="visitor_puzzle",
        label="Puzzle for busy visitors",
        stage="Solve puzzle",
        idea="Busy visitors must solve a small puzzle, but one solved puzzle can be shared by thousands of devices.",
        blocks=("flood_pages",),
        error="target: 403 Forbidden, solve the puzzle first",
        refusal="Visitors who search a lot must solve a puzzle first, and the devices cannot.",
        applies=lambda w, move: w.works("pages"),
        ready=lambda w: _ready(w) and w.slow_page_found,
        close=lambda w: w.stopped.add("pages"),
        technique=SHARE_PASS,
        unavoidable=False,
        detour="flood_line",
        weakness="A solved puzzle can be shared",
        detail="The pass for a solved puzzle works on any device, so one person can solve it for thousands.",
        met="The search page wants busy visitors to solve a puzzle.",
        passed="All your devices share the pass for a puzzle that you solved once.",
        given_up="Each device now has to solve its own puzzle.",
        fixed="The pass for a solved puzzle works on one device only.",
        around=Action(
            id="share_pass",
            title="Share one solved puzzle",
            command="floodctl pass --share",
            output="pass copied to 4000 devices (simulated)",
            summary="The attacker solved the puzzle once and copied the pass to every device.",
            typed=("floodctl pass",),
            seconds=20,
            why="I only have to prove once that I am a person.",
            next_step="Flood the search page again.",
            guide=(
                "Gets all devices past the puzzle on the search page. It does not help if each pass works on one device only, or "
                "if visitors are limited in other ways."
            ),
            lesson="A pass that works for anybody who holds it can be copied like a key.",
            prevention="Tie each pass to the visitor who earned it.",
        ),
        fix=Action(
            id="tie_pass",
            title="Tie each pass to one visitor",
            command="echo 'puzzle_pass_per_visitor on;' | sudo tee /etc/nginx/snippets/puzzle.conf",
            output="puzzle_pass_per_visitor on;",
            summary="A copied pass is refused, so the flooding devices are back at the puzzle.",
            typed=("echo|printf|tee *puzzle*",),
            seconds=20,
            weight=2,
            why="Four thousand visitors are using the same pass. That is not a coincidence.",
            next_step="Make the search page cheaper as well.",
            guide=(
                "Stops floods of searches that use a copied pass. It does not help when the line itself is full."
            ),
            lesson="The puzzle works again, because every device would now need a person to solve it.",
            prevention="Check that a pass comes from the device it was given to.",
        ),
    ),
    Obstacle(
        id="spare_server",
        label="Spare server",
        stage="Follow spare",
        idea="A spare server takes over when the first one is flooded, but its address is in a public list.",
        blocks=("flood_line", "flood_pages"),
        error="target: 200 OK in 0.3 s, answered by another server",
        refusal="A spare server took over, and customers can get in again.",
        applies=lambda w, move: w.works("network" if move == "flood_line" else "pages"),
        ready=_ready,
        close=_spare_takes_over,
        technique=FOLLOW,
        weakness="The spare server is easy to find",
        detail="The address of the spare server is in a public list, so a flood can hit both servers.",
        met="A spare server takes over when you flood the first one.",
        passed="Your floods now hit the spare server too.",
        given_up="The spare server has a new address that you cannot find.",
        fixed="The spare server has a secret address and takes over at once.",
        around=Action(
            id="find_spare",
            title="Find the spare server",
            command="floodctl targets --add spare",
            output="2 targets (simulated)",
            summary="The spare server's address was in a public list. Every flood now hits both servers.",
            typed=("floodctl targets",),
            seconds=20,
            why="They have a second server, and it must have an address too.",
            next_step="Start the flood again.",
            guide=(
                "Adds the spare server to the target, so that it cannot take over. It fails if the spare has moved to an address "
                "that is not public."
            ),
            lesson="A spare that everybody can find goes down together with the original.",
            prevention="Keep the address of a spare server out of public lists.",
        ),
        fix=Action(
            id="move_spare",
            title="Move the spare server to a secret address",
            command="sudo spare-server --new-address --take-over",
            output="spare server: running, address not public",
            summary="The spare server runs at a new address that is not public, and customers can get in again.",
            typed=("spare-server",),
            seconds=60,
            weight=2,
            why="They found our spare server. It needs an address that nobody can look up.",
            next_step="Stop the flood on the first server as well.",
            guide=(
                "Keeps the site open on a server that the attacker cannot find, whatever kind of flood is running. The weaknesses "
                "of the first server stay."
            ),
            lesson="The flood goes on, but it hits a server that nobody is using.",
            prevention="Practice moving to the spare server before you need it.",
        ),
    ),
)


def _locked_server(w: ShopWorld) -> None:
    w.origin_open = False


def _more_time(w: ShopWorld, rng: random.Random) -> None:
    """The devices are rented for longer, and the shop has room to spare less often."""
    w.rented += 4
    w.line_holds = w.line_holds and rng.random() < 0.5
    # With room to spare in both places, there would be nothing left to attack.
    w.server_copes = w.server_copes and not w.line_holds and rng.random() < 0.5


GUARDRAILS = (
    Guardrail(
        id="no_side_door",
        label="Filtered traffic only",
        idea="The server would accept traffic only from the filtering service, so nobody can go around it.",
        turn_on=_locked_server,
        closes="open_origin",
    ),
)


def names(words: Mapping[str, str], rng: random.Random) -> dict[str, str]:
    seconds = rng.choice(("2.914", "3.127", "2.876", "3.208"))
    return {
        TARGET: an_address(rng),
        "plover": words["short_name"],
        "online shop": words["website"],
        "shop01": words["server"],
        "shop": words["place"],
        "customers": words["people"],
        "customer": words["person"],
        "2.914": seconds,
        "2.9 s": f"{seconds[:3]} s",
    }


VARIATION = Variation(
    words=(
        Word("short_name", "Short name", "the organization's name as one word. It becomes its web address, such as fernhill", "plover"),
        Word("website", "Kind of website", "what kind of website it is, such as booking site", "online shop", one_word=False),
        Word("place", "What people call it", "what people call that website for short, such as library or portal", "shop"),
        Word("server", "Server name", "the web server's host name", "shop01"),
        Word("people", "People who use it", "the people who use it, in the plural, such as patients", "customers"),
        Word("person", "One person", "one of those people, such as patient", "customer"),
    ),
    names=names,
    obstacles=OBSTACLES,
    guardrails=GUARDRAILS,
    prepared=(
        Setting(
            "Brightwater Festival",
            "A music festival sells all its tickets on one morning in March. If the website is down that morning, there may be no "
            "festival this year.",
            dict(short_name="brightwater", website="ticket website", place="boxoffice", server="tickets01", people="fans", person="fan"),
        ),
        Setting(
            "Ferrow Island Ferries",
            "A ferry company takes bookings for the only boats to a small island. Visitors, doctors and food deliveries all depend on "
            "it.",
            dict(short_name="ferrow", website="booking website", place="portal", server="boats01", people="travelers", person="traveler"),
        ),
        Setting(
            "Northgate Exam Board",
            "An exam board publishes the results of forty thousand students at nine in the morning. Many of them need the result that "
            "day to accept a place.",
            dict(short_name="northgate", website="results website", place="noticeboard", server="exam01", people="pupils", person="pupil"),
        ),
        Setting(
            "Clearspring Pharmacy",
            "A pharmacy sends medicine to people who cannot leave their homes. Most of them order the next box when the last one is "
            "nearly empty.",
            dict(short_name="clearspring", website="online pharmacy", place="pharmacy", server="med1", people="patients", person="patient"),
        ),
    ),
    target=0.23,
    make_up=_more_time,
)
