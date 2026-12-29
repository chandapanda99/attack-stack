"""Checks that hold for every attack, and how the main defenses work out in each."""

import pytest

from attackstack.engine.game import Decision, Run
from attackstack.engine.rules import choose
from attackstack.scenarios import SCENARIOS
from attackstack.scenarios.common import ATTACKER_ADDRESSES

every_attack = pytest.mark.parametrize("scenario", SCENARIOS.values(), ids=SCENARIOS)


def play(attack: str, *moves: str, **world) -> Run:
    """Play these moves in order, from a world with these facts. The attacker moves first."""
    run = Run(SCENARIOS[attack], 1, 0)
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


def test_no_attack_is_lopsided_and_each_has_its_own_odds():
    runs = 500
    odds = {id_: sum(finish(s, n).outcome == "attacker" for n in range(runs)) / runs for id_, s in SCENARIOS.items()}
    assert all(0.25 <= share <= 0.57 for share in odds.values()), odds
    assert max(odds.values()) - min(odds.values()) >= 0.06, odds


@every_attack
def test_runs_of_the_same_attack_differ(scenario):
    runs = [finish(scenario, seed) for seed in range(100)]
    assert len({tuple(t.move.id for t in run.turns) for run in runs}) >= 85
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
    assert 0 <= scenario.fair_head_start < len(scenario.head_starts)
    for seed in range(300):
        run = Run(scenario, seed)
        while run.to_move == "attacker":
            run.play(choose(run))
        assert run.outcome is None and len(run.turns) <= run.head_start + 1


QUICKEST = {
    "ssh-password-guessing": ("steal_in_session", "become_root", "look_for_sudo", "log_in", "guess_password", "scan"),
    "sql-injection": ("dump_records", "list_tables", "probe_search"),
    "web-shell": ("steal_records", "read_config", "start_shell", "upload_shell", "find_form"),
    "ransomware": ("encrypt_files", "delete_backups", "bring_tool", "look_around", "sign_in"),
}


@every_attack
def test_a_person_defending_always_gets_two_moves(scenario):
    fewest = 99
    for seed in range(60):
        run = Run(scenario, seed, scenario.fair_head_start)
        while run.outcome is None:
            wanted = QUICKEST[scenario.id] if run.to_move == "attacker" else ()
            possible = {m.id for m in run.options()}
            idle = next(m.id for m in scenario.moves if m.side == "defender" and m.decoy)
            run.play(Decision(next((m for m in wanted if m in possible), idle), "", ""))
        assert run.outcome == "attacker"
        fewest = min(fewest, len(run.history("defender")))
    assert fewest >= 2


def test_a_direct_attacker_cannot_finish_sql_injection_before_the_defender_moves():
    run = Run(SCENARIOS["sql-injection"], 1, len(SCENARIOS["sql-injection"].head_starts) - 1)
    for move in ("probe_search", "list_tables", "dump_records"):
        run.play(Decision(move, "", ""))
    assert run.outcome is None and run.to_move == "defender"
