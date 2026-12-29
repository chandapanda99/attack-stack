"""Checks that hold for every attack, and how the main defenses work out in each."""

import pytest
from playing import one_by_one

from attackstack.engine.game import Run
from attackstack.engine.rules import choose
from attackstack.scenarios import SCENARIOS
from attackstack.scenarios.common import ATTACKER_ADDRESSES

every_attack = pytest.mark.parametrize("scenario", SCENARIOS.values(), ids=SCENARIOS)


def play(attack: str, *moves: str, **world) -> Run:
    """Play these moves one after another, from a world with these facts."""
    run = Run(SCENARIOS[attack], 1, 0)
    for name, value in ({"addresses": list(ATTACKER_ADDRESSES)} | world).items():
        assert hasattr(run.world, name)
        setattr(run.world, name, value)
    one_by_one(run, *moves)
    return run


def possible(run: Run, side: str) -> set[str]:
    return {m.id for m in run.scenario.available(run.world, side)}


@every_attack
def test_every_run_ends_and_the_figures_add_up(scenario):
    outcomes, used = set(), set()
    for seed in range(150):
        run = Run(scenario, seed)
        while run.outcome is None:
            assert run.options(), "a side was asked to move with nothing to do"
            run.play(choose(run))
        used |= {t.move.id for t in run.turns}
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
    assert lengths[90] - lengths[10] >= 6


TO_THE_PASSWORD = ("find_form", "upload_shell", "start_shell", "read_config")
TO_THE_HASH = ("probe_search", "list_tables", "read_staff")


def test_a_better_password_takes_more_word_lists():
    run = play("sql-injection", *TO_THE_HASH, "crack_hash", "crack_hash", lists_needed=2)
    first, second = [t for t in run.turns if t.move.id == "crack_hash"]
    assert (first.worked, second.worked) == (False, True)
    assert first.commands[0].text != second.commands[0].text


def test_a_slow_hash_cannot_be_cracked():
    run = play("sql-injection", *TO_THE_HASH, "crack_hash", weak_hashes=False)
    assert not run.turns[-1].worked and "crack_hash" not in possible(run, "attacker")


@pytest.mark.parametrize(
    ("attack", "moves", "slow", "quick"),
    [
        ("web-shell", (*TO_THE_PASSWORD, "steal_records"), {"slow_line": True}, {"slow_line": False}),
        ("phishing", ("steal_mail",), {"session": "mia", "large_mailbox": True}, {"session": "mia", "large_mailbox": False}),
        ("ransomware", ("sign_in", "look_around", "bring_tool", "encrypt_files"), {"fast_tool": False}, {"fast_tool": True}),
    ],
)
def test_a_slow_line_a_large_mailbox_or_a_slow_program_gives_the_defender_more_time(attack, moves, slow, quick):
    long, short = (play(attack, *moves, **facts).turns[-1] for facts in (slow, quick))
    assert long.worked and short.worked
    assert long.clock - long.start > 1.3 * (short.clock - short.start)


@pytest.mark.parametrize(("fixed", "still_there"), [(False, True), (True, False)])
def test_a_block_does_not_mention_a_hole_that_is_fixed(fixed, still_there):
    run = play("sql-injection", "probe_search", "list_tables", "read_web_log")
    if fixed:
        run.world.query_unsafe = False
    assert ("still there" in one_by_one(run, "block_address").summary) == still_there


def test_the_database_log_names_only_the_table_that_was_read():
    run = play("sql-injection", "probe_search", "list_tables", "read_db_log")
    assert "staff logins" not in run.turns[-1].summary


def test_the_attacker_does_not_know_that_its_program_was_deleted():
    run = play("ransomware", "sign_in", "look_around", "bring_tool", "check_changes", "remove_tool")
    assert "encrypt_files" in possible(run, "attacker")
    assert "Your program is ready at /tmp/locker." in run.situation("attacker")
    assert not one_by_one(run, "encrypt_files").worked
    assert "bring_tool" in possible(run, "attacker")


def test_encrypted_files_come_back_from_a_backup():
    run = play("ransomware", "sign_in", "look_around", "bring_tool", "encrypt_files")
    assert run.world.encrypted == 1 and run.world.damage_left
    assert run.outcome is None, "the backups can still bring the files back"
    assert one_by_one(run, "restore_files").worked and not run.world.damage_left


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
        *before, loud = [t.move for t in run.turns[: run.alert_turn]]
        assert all(t.start >= run.looked_at >= run.alert_at for t in run.history("defender"))
        assert before and loud.alert and not any(m.alert for m in before)
        quiet |= {m.id for m in before}
    assert quiet == QUIET[scenario.id]


@every_attack
def test_the_attack_is_never_over_before_the_defender_can_move(scenario):
    for seed in range(300):
        run = Run(scenario, seed)
        while run.looked_at is None:
            assert run.outcome is None
            run.play(choose(run))
        assert run.outcome is None and run.alert


def wave(seed: int):
    """A company that has just been emailed for the first time."""
    run = Run(SCENARIOS["phishing"], seed, 1)
    one_by_one(run, "make_page", "send_emails")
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
        approved += one_by_one(run, "sign_in", "send_prompts").worked
    assert 0.035 <= approved / 3000 <= 0.065


def signed_in(*moves: str) -> Run:
    """The attacker caught the password of someone without a second factor and used it."""
    return play("phishing", "make_page", "sign_in", *moves, caught=["mia"])


def test_a_reset_ends_the_session_but_not_the_forwarding_rule():
    run = signed_in("read_login_log", "add_rule", "reset_accounts")
    assert run.world.session is None
    one_by_one(run, "collect_forwarded")
    assert run.outcome == "attacker"


def test_turning_off_forwarding_stops_a_rule_that_is_already_there():
    run = signed_in("read_login_log", "add_rule", "check_rules", "stop_forwarding")
    assert not one_by_one(run, "collect_forwarded").worked


def test_a_second_factor_stops_a_caught_password():
    run = play("phishing", "make_page", "sign_in", caught=["mia"], protected={"mia"})
    assert not run.turns[-1].worked and run.world.session is None


LINE_FLOODED = ("rent_bots", "flood_line", "check_line")


def test_the_shop_has_to_stay_down_for_half_an_hour():
    run = play("denial-of-service", *LINE_FLOODED, "keep_going", "keep_going", line_holds=False, rented=8)
    assert run.outcome is None and "20 minutes" in run.turns[-1].summary
    assert one_by_one(run, "keep_going").worked and run.outcome == "attacker"
    rounds = [t for t in run.turns if t.move.id == "keep_going"]
    assert {t.clock - t.start for t in rounds} == {600}, "ten minutes are always ten minutes"


def test_a_filter_ends_the_outage_until_the_attacker_goes_around_it():
    run = play("denial-of-service", *LINE_FLOODED, "keep_going", "turn_on_filter", line_holds=False, rented=8)
    assert run.world.down_for == 1 and not run.world.damage_left
    assert not one_by_one(run, "keep_going").worked
    assert run.world.down_for == 0
    assert one_by_one(run, "find_origin", "flood_origin").worked and run.world.damage_left
    assert not one_by_one(run, "lock_origin", "keep_going").worked


def test_a_flood_of_searches_passes_the_filter_but_not_the_limit():
    before = ("look_for_slow_page", "rent_bots", "flood_pages", "read_web_log")
    run = play("denial-of-service", *before, "keep_going", "turn_on_filter", server_copes=False, rented=8)
    assert one_by_one(run, "keep_going").worked
    assert not one_by_one(run, "limit_requests", "keep_going").worked


def test_a_second_look_still_shows_a_flood_that_is_running():
    run = play("denial-of-service", *LINE_FLOODED, line_holds=False)
    assert one_by_one(run, "check_line").worked


def test_an_attacker_whose_rented_time_is_over_has_to_stop():
    run = play("denial-of-service", *LINE_FLOODED, "keep_going", line_holds=False, rented=1)
    assert run.attacker_done and not run.world.damage_left
