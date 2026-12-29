from dataclasses import replace

import pytest

from attackstack.engine.game import Decision, IllegalMove, Run
from attackstack.engine.rules import choose
from attackstack.scenarios import SCENARIOS
from attackstack.scenarios.ssh_password_guessing import KEY_LABEL

SSH = SCENARIOS["ssh-password-guessing"]


def start(seed: int = 1) -> Run:
    """A run where the password takes two rounds to guess and the attacker has two spare addresses."""
    run = Run(SSH, seed, 0)
    # The defender is already on guard, so the sides take turns from the start.
    run.alert_turn = 0
    run.world.attacker.addresses = ["192.0.2.10", "192.0.2.44", "192.0.2.91"]
    run.world.attacker.guesses_needed = 2
    return run


def play(run: Run, *moves: str):
    """Play the named moves in order and return the last turn."""
    turn = None
    for move in moves:
        turn = run.play(Decision(move, "", ""))
    return turn


INSIDE = ("scan", "list_sessions", "guess_password", "list_sessions") + (
    "guess_password",
    "list_sessions",
    "log_in",
)
ROOT = (*INSIDE, "read_ssh_log", "look_for_sudo", "read_ssh_log", "become_root")


def test_undefended_attack_steals_the_file():
    run = start()
    play(run, *ROOT, "read_ssh_log", "plant_key", "read_ssh_log")
    turn = play(run, "steal_with_key")
    assert turn.worked
    assert run.outcome == "attacker"
    assert run.results()["stages_blocked"] == 0
    assert all(v["exploited"] for v in run.snapshot()["vulnerabilities"])


def test_ban_cuts_the_session_but_a_new_address_gets_back_in():
    run = start()
    play(run, *INSIDE, "read_ssh_log", "look_for_sudo", "ban_address")
    assert run.world.attacker_session is None
    assert not play(run, "log_in").worked
    play(run, "read_ssh_log", "change_address", "read_ssh_log")
    assert play(run, "log_in").worked


def test_firewall_block_leaves_the_open_session_alone():
    run = start()
    play(run, *INSIDE, "read_ssh_log", "look_for_sudo", "firewall_block")
    assert run.world.attacker_session is not None


def test_turning_off_passwords_leaves_the_open_session_alone():
    run = start()
    turn = play(run, *INSIDE, "read_ssh_log", "look_for_sudo", "keys_only")
    assert set(turn.fixed) == {"weak_password", "password_only"}
    assert run.world.attacker_session is not None


def test_locking_the_account_does_not_stop_a_planted_key():
    run = start()
    play(run, *ROOT, "read_ssh_log", "plant_key", "lock_account")
    assert run.world.attacker_session is None
    assert play(run, "use_backdoor").worked


def test_removing_the_key_closes_the_backdoor():
    run = start()
    play(run, *ROOT, "read_sudo_log", "plant_key", "lock_account", "use_backdoor")
    play(run, "check_root_keys")
    # The defender acts twice, to look at the state before the attacker can move.
    run.to_move = "defender"
    play(run, "remove_key")
    assert run.world.attacker_session is None
    assert KEY_LABEL not in run.world.defender.root_keys
    assert not play(run, "use_backdoor").worked


def test_turning_off_root_logins_makes_the_planted_key_useless():
    run = start()
    play(run, *ROOT, "read_sudo_log", "plant_key", "no_root_login")
    assert not play(run, "steal_with_key").worked
    assert KEY_LABEL in run.world.defender.root_keys


@pytest.mark.parametrize("defense", ["office_only", "keys_only", "firewall_block"])
def test_an_open_root_session_can_still_take_the_file(defense):
    run = start()
    play(run, *ROOT, defense)
    logins = len(run.world.defender.logs)
    assert play(run, "steal_in_session").worked
    assert run.outcome == "attacker"
    assert len(run.world.defender.logs) == logins, "sharing a connection is not a new login"


@pytest.mark.parametrize("defense", ["lock_account", "ban_address"])
def test_closing_the_session_stops_the_theft_through_it(defense):
    run = start()
    play(run, *ROOT, defense)
    assert "steal_in_session" not in {m.id for m in run.options()}


def test_a_session_opened_with_the_planted_key_can_take_the_file_too():
    run = start()
    play(run, *ROOT, "read_sudo_log", "plant_key", "lock_account", "use_backdoor", "office_only")
    assert not run.world.defender.open_to_everyone()
    assert play(run, "steal_in_session").worked


def test_encrypting_the_backup_stops_the_theft():
    run = start()
    play(run, *ROOT, "read_ssh_log", "plant_key", "encrypt_backup")
    assert not play(run, "steal_with_key").worked
    assert run.outcome is None


def test_defender_only_learns_from_its_own_commands():
    run = start()
    play(run, "scan", "list_sessions", "guess_password")
    assert not run.world.defender_knows.attack_seen
    assert "ban_address" not in {m.id for m in run.options()}
    play(run, "read_ssh_log")
    assert run.world.defender_knows.hostile_addresses == {"192.0.2.10"}


def test_impossible_moves_are_refused_and_change_nothing():
    run = start()
    with pytest.raises(IllegalMove):
        play(run, "log_in")
    with pytest.raises(IllegalMove):
        play(run, "read_ssh_log")  # The attacker moves first.
    assert run.turns == [] and run.world.clock == 0


def test_same_seed_replays_exactly():
    def transcript(seed: int):
        run = start(seed)
        while run.outcome is None:
            run.play(choose(run))
        return [(t.move.id, t.commands) for t in run.turns], run.outcome

    assert transcript(42) == transcript(42)


def test_every_run_ends_and_the_figures_add_up():
    outcomes = set()
    for seed in range(400):
        run = start(seed)
        while run.outcome is None:
            assert run.options(), "a side was asked to move with nothing to do"
            run.play(choose(run))
        outcomes.add(run.outcome)
        results = run.results()
        assert len(run.turns) <= SSH.max_turns
        assert results["attacks_worked"] <= results["attacks_tried"]
        assert (run.outcome == "attacker") == run.world.attacker.stolen
        if run.outcome in ("defender", "partial"):
            assert not SSH.attacker_has_way_in(run.world)
        if run.outcome == "defender":
            still_open = {v["id"] for v in run.snapshot()["vulnerabilities"] if not v["fixed"]}
            assert not still_open & set(run.exploited)
    assert {"defender", "attacker", "partial"} <= outcomes


def test_the_attacker_works_alone_until_the_first_alert():
    run = Run(SSH, 1, 0)
    run.world.attacker.guesses_needed = 3
    play(run, "scan")
    assert run.to_move == "attacker" and not run.alert
    assert not any("alert" in fact for fact in run.situation("defender"))
    play(run, "guess_password")
    assert run.to_move == "defender" and run.alert_turn == 2
    assert f"The first alert: {run.alert}" in run.situation("defender")
    play(run, "read_ssh_log", "guess_password")
    assert run.to_move == "defender" and run.alert_turn == 2


def test_somebody_can_be_late_to_look_at_the_alert():
    run = Run(SSH, 1, 2)
    run.world.attacker.guesses_needed = 1
    play(run, "scan", "guess_password", "log_in", "look_for_sudo")
    assert run.to_move == "defender"
    play(run, "read_ssh_log", "become_root")
    assert run.to_move == "defender"


def test_a_weak_idea_that_wastes_time_also_brings_the_defender_in():
    run = Run(SSH, 1, 0)
    play(run, "look_up_owner")
    assert run.to_move == "defender" and run.alert


def test_the_delay_comes_from_the_seed_and_changes_nothing_else():
    slow = replace(SSH, delays=(1, 1, 1))
    runs = [Run(slow, seed) for seed in range(300)]
    assert {run.delay for run in runs} == {0, 1, 2}
    assert [run.delay for run in runs] == [Run(slow, seed).delay for seed in range(300)]
    assert all(run.world == Run(slow, run.seed, 0).world for run in runs)
