"""Playing a side: choices, typed commands, hints and the review."""

import pytest

from attackstack.engine import coach, shell
from attackstack.engine.game import Decision, Run
from attackstack.engine.rules import choose
from attackstack.scenarios import SCENARIOS

SSH = SCENARIOS["ssh-password-guessing"]
every_attack = pytest.mark.parametrize("scenario", SCENARIOS.values(), ids=SCENARIOS)


def test_a_line_is_split_into_commands():
    first, second = shell.read("sudo -u root /usr/bin/passwd -l deploy && ls -la")
    assert (first.words, first.sudo) == (("passwd", "-l", "deploy"), True)
    assert (second.words, second.sudo) == (("ls", "-la"), False)
    with pytest.raises(ValueError):
        shell.read("echo 'half")


@pytest.mark.parametrize(
    ("line", "fits"),
    [
        ("passwd -l deploy", True),
        ("passwd deploy --lock", True),
        ("passwd deploy", False),
        ("passwd -l root", False),
        ("echo passwd -l deploy", False),
    ],
)
def test_patterns_match_parts_in_any_order(line, fits):
    [command] = shell.read(line)
    assert shell.matches("passwd -l|--lock deploy", command) is fits


@every_attack
def test_typing_the_command_the_app_shows_makes_that_move(scenario):
    seen = set()
    for seed in range(120):
        run = Run(scenario, seed)
        while run.outcome is None:
            for move in coach.possible(run):
                if move.id not in seen:
                    seen.add(move.id)
                    command = coach._own_command(move, coach.preview(run, move)).text
                    found = coach.interpret(run, command)
                    assert found is move, f"{command!r} gave {found}"
            run.play(choose(run))
    assert len(seen) >= len(scenario.moves) - 1


@every_attack
def test_choices_include_a_strong_and_a_weaker_move(scenario):
    run = Run(scenario, 5)
    for _ in range(8):
        if run.outcome:
            break
        ratings = coach.rate(run)
        choices = coach.pick_choices(run, ratings)
        assert 3 <= len({m.id for m in choices}) == len(choices) <= 5
        assert any(coach.is_weaker(m, ratings) for m in choices)
        assert not all(coach.is_weaker(m, ratings) for m in choices)
        run.play(choose(run))


def test_trying_moves_out_does_not_touch_the_run():
    run, untouched = Run(SSH, 3), Run(SSH, 3)
    while run.outcome is None:
        coach.preview(run, run.options()[0])
        coach.hint(run, 2)
        if len(run.turns) < 3:
            coach.rate(run)
        turn, same = run.play(choose(run)), untouched.play(choose(untouched))
        assert (turn.move.id, turn.commands, turn.clock) == (same.move.id, same.commands, same.clock)


def defending() -> Run:
    """The attacker is in, and the defender has read the login log."""
    run = Run(SSH, 1, 0)
    run.alert_turn = 0
    run.world.attacker.guesses_needed = 2
    guessing = ("scan", "list_sessions", "guess_password", "list_sessions", "guess_password", "list_sessions")
    for move in (*guessing, "log_in", "read_ssh_log", "look_for_sudo"):
        run.play(Decision(move, "", ""))
    return run


@pytest.mark.parametrize("line", ["sudo passwd -l deploy", "sudo usermod -L deploy"])
def test_different_commands_with_the_same_effect_make_the_same_move(line):
    run = defending()
    move = coach.interpret(run, line)
    assert move.id == "lock_account"
    turn = coach.play_typed(run, move, line)
    assert line in [c.text for c in turn.commands]
    assert turn.decision.chosen_by == coach.YOU
    shown = "\n".join(c.output for c in turn.commands)
    assert "usermod" not in line or "passwd:" not in shown


@pytest.mark.parametrize(
    ("line", "answer"),
    [
        ("frobnicate now", "command not found"),
        ("passwd -l deploy", "administrator rights"),
        ("ls -la", "would not change anything"),
        ("echo 'half", "closing quote"),
        ("", "Type a command"),
    ],
)
def test_other_commands_get_an_answer(line, answer):
    reply = coach.interpret(defending(), line)
    assert isinstance(reply, coach.Reply)
    assert answer in f"{reply.output} {reply.note}"


def test_a_command_without_a_reason_yet_is_not_a_move():
    run = Run(SSH, 1, 0)
    run.alert_turn = 0
    run.play(Decision("scan", "", ""))
    reply = coach.interpret(run, "sudo passwd -l deploy")
    assert isinstance(reply, coach.Reply) and "not now" in reply.note


def test_a_hint_gives_the_idea_first_and_then_the_command():
    run = defending()
    assert coach.hint(run, 1)["command"] is None
    assert not isinstance(coach.interpret(run, coach.hint(run, 2)["command"]), coach.Reply)


def test_a_weak_idea_is_never_rated_best():
    run = Run(SCENARIOS["web-shell"], 5, 0)
    run.alert_turn = 0
    run.play(Decision("find_form", "", ""))
    run.play(Decision("read_programs", "", ""))
    ratings = coach.rate(run)
    decoys = {m.id for m in run.scenario.moves if m.decoy}
    assert max(ratings.values()) == max(v for k, v in ratings.items() if k not in decoys)
