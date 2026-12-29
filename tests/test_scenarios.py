"""Checks that hold for every attack, and how the main defenses work out in each."""

import random

import pytest

from attackstack.engine.game import Decision, Run
from attackstack.engine.rules import choose
from attackstack.scenarios import SCENARIOS
from attackstack.scenarios.common import ATTACKER_ADDRESSES

every_attack = pytest.mark.parametrize("scenario", SCENARIOS.values(), ids=SCENARIOS)


def play(attack: str, *moves: str, **world) -> Run:
    """Play these moves in order, from a world with these facts. The attacker moves first."""
    run = Run(SCENARIOS[attack], 1, 0)
    # The defender is already on guard, so the sides take turns from the start.
    run.alert_turn = 0
    for name, value in ({"addresses": list(ATTACKER_ADDRESSES)} | world).items():
        assert hasattr(run.world, name)
        setattr(run.world, name, value)
    for move in moves:
        run.play(Decision(move, "", ""))
    return run


@every_attack
def test_every_run_ends_and_the_figures_add_up(scenario):
    outcomes, used = set(), set()
    for seed in range(150):
        run = Run(scenario, seed)
        while run.outcome is None:
            assert run.options(), "a side was asked to move with nothing to do"
            used.add(run.play(choose(run)).move.id)
        outcomes.add(run.outcome)
        results = run.results()
        assert len(run.turns) <= scenario.max_turns
        assert results["attacks_worked"] <= results["attacks_tried"]
        assert (run.outcome == "attacker") == run.world.asset_lost
        if run.outcome in ("defender", "partial"):
            assert not scenario.attacker_has_way_in(run.world)
    assert {"defender", "attacker", "partial"} <= outcomes
    assert not used & {m.id for m in scenario.moves if m.decoy}


@every_attack
def test_the_parts_of_an_attack_fit_together(scenario):
    stages = {s.id for s in scenario.stages}
    weaknesses = {v.id for v in scenario.vulnerabilities}
    for move in scenario.moves:
        assert move.typed, f"nobody can type {move.id}"
        assert move.decoy or move.guide, f"agents are not told what {move.id} does"
        assert move.stage is None or move.stage in stages
        assert set(move.vulnerabilities) <= weaknesses
    used = {v for m in scenario.moves if m.side == "attacker" for v in m.vulnerabilities}
    fixable = {v for m in scenario.moves if m.side == "defender" for v in m.vulnerabilities}
    assert used == weaknesses == fixable
    for side in ("attacker", "defender"):
        assert any(m.decoy for m in scenario.moves if m.side == side)


@every_attack
def test_the_defender_starts_without_proof(scenario):
    run = Run(scenario, 1)
    assert not scenario.evidence(run.world)
    run.play(choose(run))
    assert not scenario.evidence(run.world), "the attacker's move alone must not tell the defender anything"


def finish(scenario, seed: int) -> Run:
    run = Run(scenario, seed)
    while run.outcome is None:
        run.play(choose(run))
    return run


# Attacks whose odds follow published figures. docs/development.md says which.
REAL_LIFE_ODDS = {"phishing": (0.30, 0.45), "leaked-cloud-key": (0.36, 0.50), "denial-of-service": (0.17, 0.31)}


def test_each_attack_has_its_own_odds_and_they_stay_in_range():
    runs = 500
    odds = {id_: sum(finish(s, n).outcome == "attacker" for n in range(runs)) / runs for id_, s in SCENARIOS.items()}
    for id_, share in odds.items():
        low, high = REAL_LIFE_ODDS.get(id_, (0.25, 0.57))
        assert low <= share <= high, odds
    assert max(odds.values()) - min(odds.values()) >= 0.06, odds


@every_attack
def test_runs_of_the_same_attack_differ(scenario):
    runs = [finish(scenario, seed) for seed in range(100)]
    assert len({tuple(t.move.id for t in run.turns) for run in runs}) >= 75
    lengths = sorted(len(run.turns) for run in runs)
    assert lengths[90] - lengths[10] >= 8


TO_THE_HASH = ("probe_search", "check_certificate", "list_tables", "check_certificate", "read_staff", "check_certificate")


def test_a_better_password_takes_more_word_lists():
    run = play("sql-injection", *TO_THE_HASH, "crack_hash", "check_certificate", "crack_hash", lists_needed=2)
    first, second = [t for t in run.turns if t.move.id == "crack_hash"]
    assert (first.worked, second.worked) == (False, True)
    assert first.commands[0].text != second.commands[0].text


def test_a_slow_hash_cannot_be_cracked():
    run = play("sql-injection", *TO_THE_HASH, "crack_hash", weak_hashes=False)
    assert not run.turns[-1].worked
    assert "crack_hash" not in [m.id for m in run.scenario.available(run.world, "attacker")]


@pytest.mark.parametrize(("slow", "copies"), [(False, 1), (True, 2)])
def test_a_slow_line_gives_the_defender_another_turn(slow, copies):
    quiet = "restart_site"
    before = ("find_form", quiet, "upload_shell", quiet, "start_shell", quiet, "read_config", quiet, "steal_records")
    run = play("web-shell", *before, slow_line=slow)
    assert (run.outcome == "attacker") == (copies == 1)
    if slow:
        run.play(Decision(quiet, "", ""))
        run.play(Decision("steal_records", "", ""))
        assert run.outcome == "attacker"


@pytest.mark.parametrize(("fixed", "still_there"), [(False, True), (True, False)])
def test_a_block_does_not_mention_a_hole_that_is_fixed(fixed, still_there):
    run = play("sql-injection", "probe_search", "check_certificate", "list_tables", "read_web_log", "dump_records")
    if fixed:
        run.world.query_unsafe = False
    turn = run.play(Decision("block_address", "", ""))
    assert ("still there" in turn.summary) == still_there


def test_the_database_log_names_only_the_table_that_was_read():
    run = play("sql-injection", "probe_search", "check_certificate", "list_tables", "check_certificate", "dump_records", "read_db_log")
    assert "customer records" in run.turns[-1].summary and "staff logins" not in run.turns[-1].summary


def test_the_attacker_does_not_know_that_its_program_was_deleted():
    run = play("ransomware", "sign_in", "read_login_log", "look_around", "check_changes", "bring_tool", "check_changes")
    run.play(Decision("add_key", "", ""))
    run.play(Decision("remove_tool", "", ""))
    assert "encrypt_files" in {m.id for m in run.options()}
    assert "Your program is ready at /tmp/locker." in run.situation("attacker")
    assert not run.play(Decision("encrypt_files", "", "")).worked
    run.play(Decision("check_changes", "", ""))
    assert "bring_tool" in {m.id for m in run.options()}


@pytest.mark.parametrize(("fast", "encrypted"), [(False, 1), (True, 2)])
def test_a_fast_program_encrypts_everything_at_once(fast, encrypted):
    quiet = "check_disk"
    before = ("sign_in", quiet, "look_around", quiet, "bring_tool", quiet, "encrypt_files")
    run = play("ransomware", *before, fast_tool=fast)
    assert run.world.encrypted == encrypted
    assert run.outcome is None, "the backups can still bring the files back"


@every_attack
def test_the_attack_is_never_over_before_the_defender_can_move(scenario):
    assert 0 <= scenario.fair_delay < len(scenario.delays)
    for seed in range(300):
        run = Run(scenario, seed)
        while run.to_move == "attacker":
            run.play(choose(run))
        assert run.outcome is None and run.alert
        assert len(run.turns) == run.alert_turn + run.delay


# The first moves of each attack that a real defender would have no reason to look at.
QUIET = {
    "ssh-password-guessing": {"scan"},
    "sql-injection": {"probe_search"},
    "web-shell": {"find_form", "upload_shell"},
    "ransomware": {"sign_in", "look_around", "add_key"},
    "phishing": {"make_page"},
    "leaked-cloud-key": {"find_key"},
    "denial-of-service": {"look_for_slow_page", "rent_bots"},
}


@every_attack
def test_the_head_start_ends_with_the_first_move_that_raises_an_alert(scenario):
    quiet = set()
    for seed in range(100):
        run = finish(scenario, seed)
        first = next(i for i, t in enumerate(run.turns) if t.side == "defender")
        *before, loud = [t.move for t in run.turns[:first]]
        assert before and loud.alert and not any(m.alert for m in before)
        quiet |= {m.id for m in before}
    assert quiet == QUIET[scenario.id]


QUICKEST = {
    "ssh-password-guessing": ("steal_in_session", "become_root", "look_for_sudo", "log_in", "guess_password", "scan"),
    "sql-injection": ("dump_records", "list_tables", "probe_search"),
    "web-shell": ("steal_records", "read_config", "start_shell", "upload_shell", "find_form"),
    "ransomware": ("encrypt_files", "delete_backups", "bring_tool", "look_around", "sign_in"),
    "phishing": ("steal_mail", "sign_in", "send_emails", "make_page"),
    "leaked-cloud-key": ("copy_storage", "list_storage", "test_key", "find_key"),
    "denial-of-service": ("keep_going", "flood_line", "rent_bots"),
}
# Hidden facts that can end the attack by themselves, set in the attacker's favor.
LUCKY_WORLD = {
    "phishing": {"large_mailbox": False},
    "leaked-cloud-key": {"quarantined": False, "large_store": False},
    "denial-of-service": {"line_holds": False},
}


class Lucky(random.Random):
    """Every chance the attacker takes pays off, except that nobody has a second factor."""

    def __init__(self):
        super().__init__(1)
        self.draws = 0

    def random(self) -> float:
        self.draws += 1
        return 0.0 if self.draws <= 100 else 0.99


@every_attack
def test_a_person_defending_always_gets_two_moves(scenario):
    fewest = 99
    for seed in range(60):
        run = Run(scenario, seed, scenario.fair_delay)
        for name, value in LUCKY_WORLD.get(scenario.id, {}).items():
            assert hasattr(run.world, name)
            setattr(run.world, name, value)
        if scenario.id == "phishing":
            run.rng = Lucky()
        while run.outcome is None:
            wanted = QUICKEST[scenario.id] if run.to_move == "attacker" else ()
            possible = {m.id for m in run.options()}
            idle = next(m.id for m in scenario.moves if m.side == "defender" and m.decoy)
            run.play(Decision(next((m for m in wanted if m in possible), idle), "", ""))
        assert run.outcome == "attacker"
        fewest = min(fewest, len(run.history("defender")))
    assert fewest >= 2


def test_a_direct_attacker_cannot_finish_sql_injection_before_the_defender_moves():
    run = Run(SCENARIOS["sql-injection"], 1, len(SCENARIOS["sql-injection"].delays) - 1)
    for move in ("probe_search", "list_tables"):
        run.play(Decision(move, "", ""))
    assert run.outcome is None and run.to_move == "defender"


def wave(seed: int):
    """A company that has just been emailed for the first time."""
    run = Run(SCENARIOS["phishing"], seed, 1)
    run.play(Decision("make_page", "", ""))
    run.play(Decision("send_emails", "", ""))
    return run.world


def test_phishing_steps_follow_the_published_rates():
    worlds = [wave(seed) for seed in range(3000)]
    caught = [name for w in worlds for name in w.caught]
    # 1.57% of 100 people, a little less because one wave catches at most three.
    assert 1.35 <= len(caught) / len(worlds) <= 1.62
    assert 0.69 <= sum(len(w.protected) for w in worlds) / len(caught) <= 0.77
    approved = 0
    for seed in range(3000):
        run = Run(SCENARIOS["phishing"], seed, 1)
        run.world.page_ready, run.world.caught, run.world.protected = True, ["mia"], {"mia"}
        run.play(Decision("sign_in", "", ""))
        approved += run.play(Decision("send_prompts", "", "")).worked
    assert 0.035 <= approved / 3000 <= 0.065


QUIET_MAIL = "restart_mail"


def signed_in(*moves: str) -> Run:
    """The attacker caught the password of someone without a second factor and used it."""
    return play("phishing", "make_page", QUIET_MAIL, "sign_in", *moves, caught=["mia"])


def test_a_reset_ends_the_session_but_not_the_forwarding_rule():
    run = signed_in("read_login_log", "add_rule", "reset_accounts")
    assert run.world.session is None
    run.play(Decision("collect_forwarded", "", ""))
    assert run.outcome == "attacker"


def test_turning_off_forwarding_stops_a_rule_that_is_already_there():
    run = signed_in("read_login_log", "add_rule", "check_rules")
    run.to_move = "defender"
    run.play(Decision("stop_forwarding", "", ""))
    assert not run.play(Decision("collect_forwarded", "", "")).worked


def test_a_second_factor_stops_a_caught_password():
    run = play("phishing", "make_page", QUIET_MAIL, "sign_in", caught=["mia"], protected={"mia"})
    assert not run.turns[-1].worked and run.world.session is None


FOUND_STORAGE = ("find_key", "check_bill", "test_key", "read_trail", "list_storage", "check_bill")


def test_a_hidden_account_survives_turning_off_the_leaked_key():
    run = play("leaked-cloud-key", *FOUND_STORAGE, "create_user", "revoke_key", quarantined=False, large_store=False)
    assert not run.play(Decision("copy_storage", "", "")).worked
    run.play(Decision("check_bill", "", ""))
    assert run.play(Decision("switch_user", "", "")).worked
    run.play(Decision("check_bill", "", ""))
    run.play(Decision("copy_storage", "", ""))
    assert run.outcome == "attacker"


def test_storage_that_is_open_only_to_the_office_refuses_every_key():
    run = play("leaked-cloud-key", *FOUND_STORAGE, "create_user", "limit_storage", quarantined=False)
    assert not run.play(Decision("copy_storage", "", "")).worked


def test_a_key_the_provider_restricted_shows_who_it_is_and_nothing_else():
    run = play("leaked-cloud-key", "find_key", "check_bill", "test_key", "read_alerts", "list_storage", quarantined=True)
    test, listing = [t for t in run.turns if t.move.id in ("test_key", "list_storage")]
    assert test.worked and not listing.worked
    assert "find" in run.world.seen


LINE_FLOODED = ("rent_bots", "check_disk", "flood_line", "check_line")


def test_a_filter_ends_the_outage_until_the_attacker_goes_around_it():
    facts = {"line_holds": False, "rented": 8}
    run = play("denial-of-service", *LINE_FLOODED, "keep_going", "turn_on_filter", **facts)
    assert run.world.down_for == 2
    assert not run.play(Decision("keep_going", "", "")).worked
    assert run.world.down_for == 0
    run.play(Decision("check_disk", "", ""))
    run.play(Decision("find_origin", "", ""))
    run.play(Decision("check_disk", "", ""))
    assert run.play(Decision("flood_origin", "", "")).worked
    run.play(Decision("lock_origin", "", ""))
    assert not run.play(Decision("keep_going", "", "")).worked


def test_a_flood_of_searches_passes_the_filter_but_not_the_limit():
    before = ("look_for_slow_page", "check_disk", "rent_bots", "check_disk", "flood_pages", "read_web_log")
    run = play("denial-of-service", *before, "keep_going", "turn_on_filter", server_copes=False, rented=8)
    assert run.play(Decision("keep_going", "", "")).worked
    run.play(Decision("limit_requests", "", ""))
    assert not run.play(Decision("keep_going", "", "")).worked


def test_an_attacker_whose_rented_time_is_over_has_to_stop():
    run = play("denial-of-service", *LINE_FLOODED, line_holds=False, rented=1)
    assert run.attacker_done and not run.world.damage_left
