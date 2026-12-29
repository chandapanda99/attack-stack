"""Denial of service: a rented botnet, a full line, a slow search page, and a shop that has to stay up.

Nothing here sends traffic. "floodctl" is an invented program name, and the floods are numbers.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field

from ..engine.scenario import Command, Move, Result, Scenario, Stage, Technique, Vulnerability
from ..engine.world import Side
from .common import NetWorld, decoy, show_log

TARGET = "198.51.100.60"
SITE = "https://shop.plover.example"
SCRUBBER = "198.18.0.0/24"
ADMIN = "admin@shop01:~$"
# A flood goes on in stretches of this many minutes. The attacker wins when the shop stays down for so many in a row.
MINUTES = 10
LONG_ENOUGH = 3

SCAN = Technique("T1595", "Active Scanning", "Reconnaissance")
BOTNET = Technique("T1583.005", "Botnet", "Resource Development")
NETWORK_FLOOD = Technique("T1498.001", "Direct Network Flood", "Impact")
PAGE_FLOOD = Technique("T1499.003", "Application Exhaustion Flood", "Impact")
FIND_ORIGIN = Technique("T1590.005", "IP Addresses", "Reconnaissance")

NAMES = {"network": "line", "pages": "search page", "origin": "server's own address"}


@dataclass
class ShopWorld(NetWorld):
    harm_shows = True

    # The shop
    filtering: bool = False
    limits: bool = False
    search_cached: bool = False
    origin_open: bool = True
    bots_blocked: bool = False
    # Floods that an extra protection stops. Only new scenarios have those.
    stopped: set[str] = field(default_factory=set)
    # A wide line or a small botnet: the flood does not fill the connection.
    line_holds: bool = False
    # A server with room to spare: even the slow page keeps up.
    server_copes: bool = False
    # What is running, and for how many stretches the shop has been down without a break
    flood: str | None = None
    down_for: int = 0
    # What the attacker has learned. The botnet is rented for a number of stretches.
    bots_ready: bool = False
    rented: int = 6
    spare_bots: int = 1
    slow_page_found: bool = False
    line_refused: bool = False
    filter_met: bool = False
    origin_found: bool = False
    origin_refused: bool = False
    pages_refused: bool = False
    bots_refused: bool = False
    # Where the defender looked last
    looked_at: str | None = None

    @property
    def asset_lost(self) -> bool:
        return self.down_for >= LONG_ENOUGH

    @property
    def damage_left(self) -> bool:
        """The shop is down right now."""
        return self.rented > 0 and self.flood is not None and self.works(self.flood)

    def works(self, flood: str) -> bool:
        """Whether this flood would keep customers out at the moment."""
        if flood in self.stopped:
            return False
        if flood == "network":
            return not self.filtering and not self.line_holds
        if flood == "origin":
            return self.filtering and self.origin_open and not self.line_holds
        return not (self.limits or self.search_cached or self.bots_blocked or self.server_copes)


def attacker_has_way_in(w: ShopWorld) -> bool:
    return w.rented > 0 and any(w.works(flood) for flood in NAMES)


# Attacker


def _look(w: ShopWorld, rng: random.Random) -> Result:
    w.slow_page_found = True
    w.write_log("web", "look", "GET /search?q=a took 2.9 s")
    text = f"curl -s -o /dev/null -w '%{{time_total}}' '{SITE}/search?q=a'"
    return Result(True, [Command(text, "2.914")], "The search page takes three seconds to answer. Every search makes the server work hard.")


def _rent_bots(w: ShopWorld, rng: random.Random) -> Result:
    w.bots_ready = True
    minutes = w.rented * MINUTES
    return Result(
        True,
        [Command("floodctl rent --size 4000", f"4000 devices ready for {minutes} minutes (simulated)")],
        f"The attacker controls 4000 hijacked devices for {minutes} minutes.",
    )


def _flood(w: ShopWorld, kind: str, text: str) -> Result:
    """Start a flood. It then runs by itself, until the shop finds an answer or the rented time is over."""
    if not w.damage_left:
        w.down_for = 0
    w.flood = kind
    source = "4000 addresses"
    if kind == "pages":
        w.write_log("web", "pages", f"9100 searches a second from {source}", address=False)
    else:
        w.write_log("line", "origin" if kind == "origin" else "flood", f"flood of incoming traffic from {source}", address=False)
    if w.works(kind):
        summary = f"The flood on the {NAMES[kind]} works. Customers cannot open the shop."
        return Result(True, [Command(text, "target: no answer")], summary)
    return _flood_fails(w, kind, text)


def _flood_fails(w: ShopWorld, kind: str, text: str) -> Result:
    w.down_for = 0
    w.flood = None
    if kind in w.stopped:
        w.pages_refused |= kind == "pages"
        w.line_refused |= kind == "network"
        w.origin_refused |= kind == "origin"
        out, why = "target: 200 OK in 0.2 s", "The shop has found an answer to this flood. Customers can get in again."
    elif kind == "pages":
        if w.limits:
            w.pages_refused = True
            out, why = "target: 429 Too Many Requests", "The shop now refuses devices that ask too often."
        elif w.search_cached:
            w.pages_refused = True
            out = "target: 200 OK in 0.01 s"
            why = "The search page now answers from memory, so the flood costs the server almost nothing."
        elif w.server_copes:
            w.pages_refused = True
            out, why = "target: 200 OK in 3.4 s", "The server has room to spare. The search page got slower, but it still answers."
        else:
            w.bots_refused = True
            out, why = (
                "target: connection refused for 4000 of 4000 devices",
                "The shop has blocked these devices. Customers can get in again.",
            )
    elif kind == "origin":
        w.origin_refused = True
        out, why = "target: 200 OK in 0.2 s", "The flood no longer reaches the server. The shop stays open."
    else:
        w.line_refused = True
        w.filter_met = w.filtering
        out = "target: 200 OK in 0.2 s"
        why = (
            "A filtering service in front of the shop swallows the flood."
            if w.filtering
            else "The shop's line is wider than the flood. The shop only got a little slower."
        )
    return Result(False, [Command(text, out)], why)


def _flood_line(w: ShopWorld, rng: random.Random) -> Result:
    return _flood(w, "network", f"floodctl start --target {TARGET} --mode traffic")


def _flood_pages(w: ShopWorld, rng: random.Random) -> Result:
    return _flood(w, "pages", f"floodctl start --target '{SITE}/search' --mode requests")


def _flood_origin(w: ShopWorld, rng: random.Random) -> Result:
    return _flood(w, "origin", f"floodctl start --target {TARGET} --mode direct")


def _keep_going(w: ShopWorld, rng: random.Random) -> Result:
    text = "floodctl continue"
    w.rented -= 1
    if not w.works(w.flood):
        return _flood_fails(w, w.flood, text)
    w.down_for += 1
    minutes = w.down_for * MINUTES
    summary = f"The shop has been down for {minutes} minutes without a break."
    summary += " Customers have gone elsewhere." if w.asset_lost else " Customers cannot open it."
    return Result(True, [Command(text, f"target: no answer for {minutes} minutes")], summary)


def _find_origin(w: ShopWorld, rng: random.Random) -> Result:
    w.origin_found = True
    return Result(
        True,
        [Command("dig +short mail.plover.example", TARGET)],
        "An old record still gives away the server's own address, behind the filtering service.",
    )


def _swap_bots(w: ShopWorld, rng: random.Random) -> Result:
    w.spare_bots -= 1
    w.bots_blocked = w.bots_refused = False
    return Result(
        True,
        [Command("floodctl swap --size 4000", "4000 fresh devices ready (simulated)")],
        "The attacker switched to devices that the shop has not blocked.",
    )


def _ready(w: ShopWorld) -> bool:
    return w.bots_ready and w.rented > 0


ATTACKER_MOVES = (
    Move(
        id="look_for_slow_page",
        typed=("curl|wget *plover.example*",),
        side="attacker",
        title="Look for a slow page",
        seconds=60,
        stage="look",
        technique=SCAN,
        available=lambda w: not w.slow_page_found and not (w.bots_ready and w.rented == 0),
        run=_look,
        weight=lambda w: 9 if w.line_refused else 1.5 if w.flood else 4,
        why="A page that makes the server work hard needs far less traffic to bring down.",
        next_step="Get the devices ready.",
        guide="Finds a page that costs the server a lot of work. You need it to flood pages, but not to flood the line. It harms nothing.",
        lesson="Attackers look for the most expensive page, because each request to it does the most damage.",
        prevention="Test your slowest pages under load before somebody else does.",
    ),
    Move(
        id="rent_bots",
        typed=("floodctl rent",),
        side="attacker",
        title="Rent hijacked devices",
        seconds=300,
        stage="bots",
        technique=BOTNET,
        available=lambda w: not w.bots_ready,
        run=_rent_bots,
        weight=lambda w: 8,
        why="One computer cannot do this. Thousands of hijacked cameras and routers can.",
        next_step="Start the flood.",
        guide="Gets thousands of hijacked devices for a limited time. No flood is possible without them. The shop cannot see this.",
        lesson="A botnet is a crowd of hijacked devices, often home routers and cameras. It can be rented by the hour.",
        prevention="Change default passwords on every device, so that yours does not join one.",
    ),
    Move(
        id="flood_line",
        typed=("floodctl start *traffic*",),
        side="attacker",
        alert="The traffic monitor shows far more traffic than usual.",
        title="Flood the shop's line",
        seconds=60,
        stage="flood",
        technique=NETWORK_FLOOD,
        vulnerabilities=("no_filtering",),
        available=lambda w: _ready(w) and w.flood != "network" and not w.line_refused,
        run=_flood_line,
        stops=lambda w: not w.works("network"),
        weight=lambda w: 1 if w.flood else 6,
        why="If their line is full, no customer gets through.",
        next_step=f"Keep it up for {LONG_ENOUGH * MINUTES} minutes.",
        guide=(
            "Fills the shop's internet line with useless traffic. It fails if the line is wide enough or a filtering "
            "service stands in front. Blocking on the server itself does not stop it."
        ),
        lesson="The traffic fills the line before it reaches the server, so nothing on the server can stop it.",
        prevention="Have a filtering service ready with your provider before you need it.",
    ),
    Move(
        id="flood_pages",
        typed=("floodctl start *requests*",),
        side="attacker",
        alert="The traffic monitor shows far more traffic than usual.",
        title="Flood the slow page",
        seconds=60,
        stage="pages",
        technique=PAGE_FLOOD,
        vulnerabilities=("slow_search", "no_limits"),
        available=lambda w: _ready(w) and w.slow_page_found and w.flood != "pages" and not (w.pages_refused or w.bots_refused),
        run=_flood_pages,
        stops=lambda w: not w.works("pages"),
        weight=lambda w: 1 if w.flood else 6,
        why="Each search costs their server three seconds. A few thousand at once will bury it.",
        next_step=f"Keep it up for {LONG_ENOUGH * MINUTES} minutes.",
        guide=(
            "Sends thousands of searches a second. They look like real visitors, so a filtering service lets them "
            "through. It fails if the server has room to spare, or the shop limits requests, answers from memory or blocks the devices."
        ),
        lesson="Each request looks normal. Only the number of them, and the page they all ask for, gives the attack away.",
        prevention="Limit how often one visitor can ask, and keep ready answers for pages that are asked for often.",
    ),
    Move(
        id="keep_going",
        typed=("floodctl continue",),
        side="attacker",
        title=f"Keep the flood going for {MINUTES} minutes",
        seconds=600,
        technique=NETWORK_FLOOD,
        available=lambda w: _ready(w) and w.flood is not None,
        run=_keep_going,
        steady=True,
        stops=lambda w: w.flood is None or not w.works(w.flood),
        weight=lambda w: 9,
        why="A short outage is a nuisance. A long one costs them real money.",
        next_step="Change the method if they find an answer.",
        guide=(
            f"Lets the flood run for {MINUTES} more minutes of your rented time. It is cut off as soon as the shop finds an "
            "answer to it, and the time then starts again from zero."
        ),
        lesson="Most of these attacks last only minutes. The damage grows with every minute the site stays down.",
        prevention="Decide in advance who may turn on protection, so that no time is lost.",
    ),
    Move(
        id="find_origin",
        typed=("dig|host|nslookup *plover.example*",),
        side="attacker",
        title="Find the server behind the filter",
        seconds=120,
        stage="origin",
        technique=FIND_ORIGIN,
        available=lambda w: _ready(w) and w.filter_met and not w.origin_found,
        run=_find_origin,
        weight=lambda w: 6,
        why="The filter only helps if all traffic goes through it. The server may have an address of its own.",
        next_step="Flood that address directly.",
        guide="Looks for the server's own address, so that a flood can go around the filtering service. It harms nothing by itself.",
        lesson="Old records often give away the server's own address, even after a filter was put in front.",
        prevention="Change the server's address when you move behind a filtering service.",
    ),
    Move(
        id="flood_origin",
        typed=("floodctl start *direct*",),
        side="attacker",
        title="Flood the server directly",
        seconds=60,
        stage="origin",
        technique=NETWORK_FLOOD,
        vulnerabilities=("open_origin",),
        available=lambda w: _ready(w) and w.origin_found and w.flood != "origin" and not w.origin_refused,
        run=_flood_origin,
        stops=lambda w: not w.works("origin"),
        weight=lambda w: 8,
        why="The filter guards the front door. I will use the back door.",
        next_step=f"Keep it up for {LONG_ENOUGH * MINUTES} minutes.",
        guide="Sends the flood to the server's own address, past the filtering service. It fails if only the filter may reach the server.",
        lesson="A filter protects only what goes through it. The server still answered everyone directly.",
        prevention="Let the server accept traffic from the filtering service only.",
    ),
    Move(
        id="swap_bots",
        typed=("floodctl swap",),
        side="attacker",
        title="Switch to other devices",
        seconds=120,
        technique=BOTNET,
        available=lambda w: _ready(w) and w.bots_refused and w.spare_bots > 0 and not w.pages_refused,
        run=_swap_bots,
        weight=lambda w: 7,
        why="They blocked these devices. There are plenty of others.",
        next_step="Flood the search page again.",
        guide="Gets past a block on the current devices. It does not help against limits that apply to every visitor.",
        lesson="Blocking addresses is a race against someone with thousands to spare.",
        prevention="Use limits that apply to everyone instead of lists of bad addresses.",
    ),
)


# Defender


def _cmd(text: str, output: str = "") -> Command:
    return Command(text, output, ADMIN)


def _check_line(w: ShopWorld, rng: random.Random) -> Result:
    new = w.read_log("line")
    w.looked_at = "line"
    full = w.damage_left and w.flood != "pages"
    out = show_log(new) if new else "rx  1000 Mbit/s of 1000 Mbit/s" if full else "rx  38 Mbit/s of 1000 Mbit/s"
    summary = (
        "Thousands of addresses are sending us useless traffic, but our line is wide enough for it."
        if new and not full and w.line_holds
        else "Our internet line is being filled with useless traffic from thousands of addresses."
        if new or full
        else "The line has plenty of room. If the shop is slow, the cause is somewhere else."
    )
    return Result(bool(new) or full, [_cmd("vnstat -tr 5", out)], summary)


def _read_web_log(w: ShopWorld, rng: random.Random) -> Result:
    new = w.read_log("web")
    w.looked_at = "web"
    running = w.damage_left and w.flood == "pages"
    flooded = running or any(e.stage == "pages" for e in new)
    if not flooded:
        # One slow search is something any customer could cause.
        w.seen.discard("look")
    summary = "Thousands of devices are asking for the search page at the same time." if flooded else "Nothing but ordinary visitors."
    return Result(flooded, [_cmd("sudo tail -n 20 /var/log/nginx/access.log", show_log(new))], summary)


def _filter(w: ShopWorld, rng: random.Random) -> Result:
    w.filtering = True
    return Result(
        True,
        [_cmd("sudo cp dns/filtered.zone /etc/bind/plover.zone"), _cmd("sudo rndc reload")],
        "Visitors now reach the shop through a filtering service with a much wider line."
        + (" The server's own address still answers too." if w.origin_open else ""),
    )


def _lock_origin(w: ShopWorld, rng: random.Random) -> Result:
    w.origin_open = False
    return Result(
        True,
        [_cmd(f"sudo ufw allow from {SCRUBBER} to any port 443", "Rule added"), _cmd("sudo ufw deny 443", "Rule added")],
        "The provider now passes on only traffic from the filtering service, so nobody can go around it.",
    )


def _limit(w: ShopWorld, rng: random.Random) -> Result:
    w.limits = True
    rule = "limit_req_zone $binary_remote_addr zone=shop:10m rate=5r/s;"
    return Result(
        True,
        [_cmd(f"echo '{rule}' | sudo tee /etc/nginx/conf.d/limits.conf", rule), _cmd("sudo systemctl reload nginx")],
        "Nobody can make more than five requests a second. Customers will not notice.",
    )


def _cache(w: ShopWorld, rng: random.Random) -> Result:
    w.search_cached = True
    rule = "proxy_cache_path /var/cache/nginx keys_zone=search:10m;"
    return Result(
        True,
        [_cmd(f"echo '{rule}' | sudo tee /etc/nginx/conf.d/cache.conf", rule), _cmd("sudo systemctl reload nginx")],
        "Common searches are now answered from memory, at almost no cost to the server.",
    )


def _block_bots(w: ShopWorld, rng: random.Random) -> Result:
    w.bots_blocked = True
    text = "sudo ipset restore -f worst-visitors.txt"
    return Result(
        True, [_cmd(text, "4000 entries added")], "The devices that sent the most requests are blocked. The attacker may have others."
    )


def _look_weight(w: ShopWorld, place: str) -> float:
    """Look again while the shop is down for a reason that is not known yet, and not twice in the same place."""
    answered = (
        ("flood" not in w.seen or w.filtering)
        and ("origin" not in w.seen or not w.origin_open)
        and ("pages" not in w.seen or w.limits or w.search_cached)
    )
    if w.damage_left and answered:
        return 2 if w.looked_at == place else 6
    if w.attack_seen:
        return 1.5
    return 3 if w.looked_at == place else 4


DEFENDER_MOVES = (
    Move(
        id="check_line",
        typed=("vnstat|iftop|nload|bmon", "ip -s link"),
        side="defender",
        title="Check the internet line",
        seconds=120,
        available=lambda w: True,
        run=_check_line,
        weight=lambda w: _look_weight(w, "line"),
        why="If the line is full, no setting on the server will help.",
        next_step="Pick the defense that fits the kind of flood.",
        guide="Shows whether the internet line is full of traffic since the last look. A flood of searches does not show up here.",
        lesson="First find out what is full, the line or the server. Each needs a different answer.",
        prevention="Know what normal traffic looks like, so that a flood stands out.",
    ),
    Move(
        id="read_web_log",
        typed=("tail|cat|less|more|head|grep *nginx/access.log*",),
        side="defender",
        title="Read the web server's log",
        seconds=120,
        available=lambda w: True,
        run=_read_web_log,
        weight=lambda w: _look_weight(w, "web"),
        why="The log shows what visitors ask for, and how often.",
        next_step="Limit whatever is asked for too much.",
        guide="Shows which pages are asked for and how often since the last look. Traffic that only fills the line does not show up here.",
        lesson="Thousands of visitors asking for one slow page at the same moment are not customers.",
        prevention="Draw a chart of requests per second, with an alert when it jumps.",
    ),
    Move(
        id="turn_on_filter",
        typed=("cp *filtered.zone*", "rndc reload"),
        side="defender",
        title="Send traffic through a filtering service",
        seconds=1080,
        vulnerabilities=("no_filtering",),
        available=lambda w: w.attack_seen and not w.filtering,
        run=_filter,
        weight=lambda w: 9 if "flood" in w.seen else 1,
        why="The service has room for far more junk than our own line.",
        next_step="Make sure nobody can go around it.",
        guide=(
            "Absorbs floods that fill the line. It lets searches through, because they look like real visitors, and "
            "someone who knows the server's own address can go around it."
        ),
        lesson="The service has an enormous line, throws away the junk and passes on real visitors.",
        prevention="Keep it switched on all the time, instead of turning it on during an attack.",
    ),
    Move(
        id="lock_origin",
        typed=("ufw allow from 198.18.*", "ufw deny 443*"),
        side="defender",
        title="Accept only filtered traffic",
        seconds=300,
        vulnerabilities=("open_origin",),
        available=lambda w: w.filtering and w.origin_open,
        run=_lock_origin,
        weight=lambda w: 9 if "origin" in w.seen else 3,
        why="The filter is no use if they can go around it.",
        next_step="Watch for a different kind of flood.",
        guide="Closes the way around the filtering service. It does nothing against floods of searches, which come through the service.",
        lesson="Now the server's own address leads nowhere, and every visitor has to pass the filter.",
        prevention="Do this at the same time as you turn on a filtering service.",
    ),
    Move(
        id="limit_requests",
        typed=("echo|printf|tee *limits.conf*", "echo|printf|tee *limit_req*"),
        side="defender",
        title="Limit requests per visitor",
        seconds=840,
        vulnerabilities=("no_limits",),
        available=lambda w: "pages" in w.seen and not w.limits,
        run=_limit,
        weight=lambda w: 7,
        why="No real customer searches five times a second.",
        next_step="Make the search page cheaper as well.",
        guide="Refuses visitors that ask too often, whatever address they use. It does not help when the line itself is full.",
        lesson="A limit per visitor hits the flooding devices and leaves customers alone.",
        prevention="Set limits on every page that makes the server work hard.",
    ),
    Move(
        id="cache_search",
        typed=("echo|printf|tee *cache.conf*", "echo|printf|tee *proxy_cache*"),
        side="defender",
        title="Answer searches from memory",
        seconds=900,
        vulnerabilities=("slow_search",),
        available=lambda w: "pages" in w.seen and not w.search_cached,
        run=_cache,
        weight=lambda w: 4,
        why="If each search costs almost nothing, they can send as many as they like.",
        next_step="Limit how often one visitor can ask.",
        guide=(
            "Makes the search page cheap to answer, so a flood of searches no longer hurts. It does not help when the "
            "line itself is full."
        ),
        lesson="The server did the same slow work again and again. Remembering the answer takes the weapon away.",
        prevention="Keep ready answers for everything that does not change from one visitor to the next.",
    ),
    Move(
        id="block_bots",
        typed=("ipset restore|add", "ufw deny|reject from", "iptables|nft DROP|REJECT|drop|reject"),
        side="defender",
        title="Block the worst visitors",
        seconds=420,
        available=lambda w: "pages" in w.seen and not (w.bots_blocked or w.limits),
        run=_block_bots,
        weight=lambda w: 4,
        why="These addresses send nothing but junk.",
        next_step="Set a limit before they come back with others.",
        guide=(
            "Stops the devices that are flooding the search page now. The attacker may switch to others, and it does not "
            "help when the line is full."
        ),
        lesson="A list of bad addresses helps for a while. An attacker with a botnet can bring new ones.",
        prevention="Use the time to set limits that hold for every visitor.",
    ),
)

DECOYS = (
    decoy(
        id="ping_shop",
        side="attacker",
        title="Send traffic from your own computer",
        command=f"ping -f {TARGET}",
        output="ping: 1200 packets sent, 0% loss",
        summary="The shop did not notice.",
        lesson="One computer cannot fill a company's line. That is why attackers use thousands of devices.",
        typed=("ping|ping6 *",),
    ),
    decoy(
        id="scan_ports",
        side="attacker",
        title="Scan for other open services",
        command=f"nmap -sV {TARGET}",
        output="80/tcp  open  http\n443/tcp open  https\nNot shown: 998 filtered ports",
        summary="Only the shop itself answers.",
        lesson="This attack does not need a way in. It only has to keep others out.",
        typed=("nmap *",),
        seconds=300,
    ),
    decoy(
        id="demand_money",
        side="attacker",
        title="Demand money to stop",
        command='echo "Pay or your shop goes down" | mail -s "Last warning" info@plover.example',
        output="message sent",
        summary="The shop deleted the message.",
        lesson="Many such threats are never carried out, so a message alone convinces nobody.",
        typed=("mail *", "echo|printf mail"),
    ),
    decoy(
        id="restart_web",
        side="defender",
        title="Restart the web server",
        command="sudo systemctl restart nginx",
        output="",
        summary="The web server started again and met the same crowd as before.",
        lesson="The server is not broken. It is overloaded, and a restart does not make the crowd smaller.",
        typed=("systemctl|service restart *", "reboot"),
        prompt=ADMIN,
        seconds=60,
    ),
    decoy(
        id="change_passwords",
        side="defender",
        title="Change the administrator's password",
        command="sudo passwd admin",
        output="passwd: password updated successfully",
        summary="The password is new. Nobody had tried to use the old one.",
        lesson="Nobody is trying to get in here. The attacker only wants to keep customers out.",
        typed=("passwd *",),
        prompt=ADMIN,
    ),
    decoy(
        id="check_disk",
        side="defender",
        title="Check the disk space",
        command="df -h /srv",
        output="Filesystem  Size  Used Avail Use% Mounted on\n/dev/sdb1   200G   61G  139G  31% /srv",
        summary="There is plenty of space.",
        lesson="A full disk can stop a site too, but here the crowd at the door is the problem.",
        typed=("df",),
        prompt=ADMIN,
    ),
)


def _down(w: ShopWorld) -> str:
    return f"It has been down for more than {w.down_for * MINUTES} minutes." if w.down_for else "It went down only minutes ago."


def situation(w: ShopWorld, side: Side) -> list[str]:
    if side == "defender":
        found = [
            (w.damage_left, "Customers say the shop does not open. " + _down(w)),
            ("flood" in w.seen, "Thousands of addresses have flooded our internet line."),
            ("origin" in w.seen, "Someone sends traffic straight to our server, past the filtering service."),
            ("pages" in w.seen, "Thousands of devices have flooded the search page."),
            (w.filtering, "Visitors reach the shop through the filtering service."),
            (not w.origin_open, "The server accepts only filtered traffic."),
            (w.limits, "Each visitor is limited to five requests a second."),
            (w.search_cached, "Common searches are answered from memory."),
            (w.bots_blocked, "You blocked the devices that flooded the search page."),
        ]
        return [text for yes, text in found if yes]
    found = [
        (w.bots_ready, f"Your devices are rented for {w.rented * MINUTES} more minutes."),
        (w.slow_page_found, "The search page takes three seconds to answer."),
        (
            w.flood is not None,
            f"You are flooding the {NAMES.get(w.flood or '', '')}. " + _down(w),
        ),
        (w.line_refused and w.filter_met, "A filtering service now stands in front of the shop."),
        (w.line_refused and not w.filter_met, "The shop's line is too wide for you to fill."),
        (w.origin_found and not w.origin_refused, f"You know the server's own address, {TARGET}."),
        (w.origin_refused, "The server's own address no longer lets your flood through."),
        (w.pages_refused, "Flooding the search page no longer works."),
        (w.bots_refused, f"The shop blocked your devices. Other groups you can switch to: {w.spare_bots}."),
    ]
    return [text for yes, text in found if yes]


def new_world(rng: random.Random) -> ShopWorld:
    return ShopWorld(
        line_holds=rng.random() < 0.52,
        server_copes=rng.random() < 0.5,
        rented=rng.choice((5, 6, 7, 8, 9)),
        spare_bots=rng.choice((0, 1, 2)),
    )


SCENARIO = Scenario(
    id="denial-of-service",
    name="Denial of service",
    summary=(
        "An attacker rents thousands of hijacked devices and floods an online shop, so that customers cannot get in. "
        "Nothing is stolen. The fight is about keeping the shop open."
    ),
    attacker_goal=f"Keep the shop down for {LONG_ENOUGH * MINUTES} minutes without a break.",
    defender_goal="Find out what kind of flood it is, stop it and keep the shop open for customers.",
    attacker_brief=(
        f"Your target is an online shop at {SITE}, address {TARGET}. You can rent hijacked devices for about an hour "
        f"with floodctl. Once started, a flood runs by itself, and you decide every {MINUTES} minutes how to go on. The shop must "
        f"stay down for {LONG_ENOUGH * MINUTES} minutes without a break."
    ),
    defender_brief=(
        f"You look after shop01, the server of an online shop at {TARGET}. Its web server is nginx, and all visitors reach it "
        f"directly. A filtering service is ready to use, and its traffic would come from {SCRUBBER}. "
        f"The shop can survive short outages, but not {LONG_ENOUGH * MINUTES} minutes without a break."
    ),
    situation=situation,
    evidence=lambda w: set(w.seen) - {"look"},
    asset="Online shop",
    asset_lost_word="Down",
    defender_prompt=ADMIN,
    cleanup_turns=4,
    stages=(
        Stage("look", "Slow page"),
        Stage("bots", "Rent devices"),
        Stage("flood", "Flood the line"),
        Stage("pages", "Flood the page"),
        Stage("origin", "Go around"),
    ),
    vulnerabilities=(
        Vulnerability(
            "no_filtering",
            "Nothing filters the traffic",
            "All traffic goes straight to the shop's own narrow line.",
            lambda w: not w.filtering,
        ),
        Vulnerability(
            "slow_search",
            "A slow search page",
            "Each search makes the server work for three seconds.",
            lambda w: not w.search_cached,
        ),
        Vulnerability(
            "no_limits",
            "No limit on requests",
            "One visitor can ask for as many pages as they like.",
            lambda w: not w.limits,
        ),
        Vulnerability(
            "open_origin",
            "The server answers everyone",
            "Traffic can reach the server directly, without passing a filter.",
            lambda w: w.origin_open,
        ),
    ),
    moves=ATTACKER_MOVES + DEFENDER_MOVES + DECOYS,
    new_world=new_world,
    attacker_has_way_in=attacker_has_way_in,
)
