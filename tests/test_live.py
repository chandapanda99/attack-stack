"""Both sides work at the same time on the simulated clock."""

import random

import pytest
from fastapi.testclient import TestClient
from playing import at_once, one_by_one, turn_of

from attackstack.ai.players import RULES, Players, turn_prompt
from attackstack.engine import coach
from attackstack.engine.game import REFUSED_AFTER, Decision, IllegalMove, Run
from attackstack.engine.rules import choose
from attackstack.engine.variation import at_pace
from attackstack.scenarios import SCENARIOS
from attackstack.server.app import create_app
from attackstack.variations import VARIATIONS, Picks, _varied, odds

CLOUD = SCENARIOS["leaked-cloud-key"]
every_attack = pytest.mark.parametrize("scenario", SCENARIOS.values(), ids=SCENARIOS)


def everything(scenario):
    """The attack with all of its obstacles."""
    return _varied(scenario, Picks(tuple(o.id for o in VARIATIONS[scenario.id].obstacles)))


def start(attack: str = CLOUD.id, delay: int = 0, seed: int = 1, **world) -> Run:
    run = Run(SCENARIOS[attack], seed, delay)
    for name, value in (({"quarantined": False, "large_store": False} if attack == CLOUD.id else {}) | world).items():
        assert hasattr(run.world, name)
        setattr(run.world, name, value)
    return run


def finish(run: Run) -> Run:
    while run.outcome is None:
        run.play(choose(run))
    return run


@every_attack
def test_results_come_in_the_order_of_the_clock_and_the_sides_overlap(scenario):
    overlaps = 0
    for seed in range(60):
        run = finish(Run(scenario, seed))
        assert [t.clock for t in run.turns] == sorted(t.clock for t in run.turns)
        for side in ("attacker", "defender"):
            own = run.history(side)
            assert all(a.clock <= b.start for a, b in zip(own, own[1:], strict=False)), "one side did two things at once"
        attacks = run.history("attacker")
        overlaps += any(a.start < d.clock and d.start < a.clock for a in attacks for d in run.history("defender"))
    assert overlaps > 45


# One thing in each attack that the defender can stop halfway, the defense that does it, and the facts it needs.
STOPPED = {
    "ssh-password-guessing": ("steal_in_session", "lock_account", {}),
    "sql-injection": ("dump_records", "fix_query", {}),
    "web-shell": ("steal_records", "delete_upload", {}),
    "ransomware": ("encrypt_files", "lock_account", {"fast_tool": False}),
    "phishing": ("steal_mail", "restrict_mailbox", {"caught": ["mia"], "page_ready": True}),
    "leaked-cloud-key": ("copy_storage", "revoke_key", {}),
    "denial-of-service": ("keep_going", "turn_on_filter", {"line_holds": False}),
}


# A move of the defender that changes nothing.
IDLE = {s.id: next(m.id for m in s.moves if m.side == "defender" and m.decoy) for s in SCENARIOS.values()}


def under_way(attack: str) -> Run:
    """The attacker has just started the last step, and the defender is free."""
    last, _, world = STOPPED[attack]
    for seed in range(400):
        run = start(attack, seed=seed, **world)
        while run.outcome is None and last not in {m.id for m in run.scenario.available(run.world, "attacker")}:
            run.play(choose(run)) if run.to_move == "attacker" else run.play(Decision(IDLE[attack], "", ""))
        if run.outcome is None:
            run.working.clear()
            run.looked_at, run.to_move = run.world.clock, "attacker"
            run.begin(Decision(last, "", ""))
            return run
    raise AssertionError("no such run")


@every_attack
def test_a_defense_cuts_off_what_the_attacker_is_doing(scenario):
    last, defense, _ = STOPPED[scenario.id]
    run = under_way(scenario.id)
    began, move = run.world.clock, scenario.move(defense)
    move.run(run.world, random.Random(1))
    run.world.clock += 30
    attack = run.working["attacker"]
    run._cut_off(attack)
    run.to_move = None
    turn = run.land()
    assert turn.move.id == last and turn.cut and not turn.worked and turn.clock == began + 30
    if scenario.id == "denial-of-service":
        assert run.world.down_for == 0 and not run.world.damage_left
        return
    assert 0 < run.world.part_lost < 1 and f"{run.world.part_lost:.0%}" in turn.summary
    state = run.snapshot()
    assert not state["asset_safe"] and state["asset_status"].startswith(f"{run.world.part_lost:.0%} ")


def test_a_hidden_account_carries_on_with_the_rest_of_the_copy():
    run = at_once(
        start(),
        "find_key test_key create_user list_storage copy_storage switch_user copy_storage",
        "read_trail revoke_key check_bill check_bill check_bill check_bill check_bill check_bill check_bill",
    )
    first, second = [t for t in run.turns if t.move.id == "copy_storage"]
    assert first.cut and second.worked and run.outcome == "attacker"
    assert second.clock - second.start < CLOUD.move("copy_storage").seconds


def test_the_office_rule_stops_every_account():
    run = at_once(start(), "find_key test_key create_user list_storage copy_storage", "read_trail limit_storage")
    assert turn_of(run, "copy_storage").cut
    assert "copy_storage" not in {m.id for m in CLOUD.available(run.world, "attacker")}


def test_a_refused_command_fails_quickly():
    run = at_once(start(quarantined=True), "find_key test_key list_storage", "read_alerts")
    listing = turn_of(run, "list_storage")
    assert turn_of(run, "test_key").worked and not listing.worked and not listing.cut
    assert listing.clock - listing.start <= REFUSED_AFTER
    assert "find" in run.world.seen


@every_attack
def test_the_defender_starts_within_minutes_of_the_alert(scenario):
    """Also in new scenarios. Nobody should watch an alert go unread for a quarter of an hour."""
    for varied in (scenario, everything(scenario)):
        assert (len(varied.delays) - 1) * varied.look_after <= 6 * 60
        for delay in range(len(varied.delays)):
            run = Run(varied, 3, delay)
            while run.to_move != "defender":
                assert run.outcome is None and run.looked_at is None
                run.play(choose(run))
            assert run.world.clock == run.looked_at == run.alert_at + delay * varied.look_after


# The quickest way through each attack, last step first, and hidden facts that make it quicker still.
QUICKEST = {
    "ssh-password-guessing": ("steal_in_session", "become_root", "look_for_sudo", "log_in", "guess_password", "scan"),
    "sql-injection": ("export_records", "sign_in", "crack_hash", "read_staff", "list_tables", "probe_search"),
    "web-shell": ("steal_records", "read_config", "start_shell", "upload_shell", "find_form"),
    "ransomware": ("encrypt_files", "delete_backups", "bring_tool", "look_around", "sign_in"),
    "phishing": ("steal_mail", "sign_in", "send_emails", "make_page"),
    "leaked-cloud-key": ("copy_storage", "list_storage", "test_key", "find_key"),
    "denial-of-service": ("keep_going", "flood_line", "rent_bots"),
}
LUCKY_WORLD = {
    "ransomware": {"fast_tool": True},
    "phishing": {"large_mailbox": False},
    "leaked-cloud-key": {"quarantined": False, "large_store": False},
    "denial-of-service": {"line_holds": False},
}
# What a person defending could do against it.
ANSWERS = {
    "ssh-password-guessing": ("read_ssh_log", "ban_address"),
    "sql-injection": ("read_web_log", "block_address"),
    "web-shell": ("check_uploads", "delete_upload"),
    "ransomware": ("list_sessions", "lock_account"),
    "phishing": ("read_login_log", "reset_accounts"),
    "leaked-cloud-key": ("read_trail", "revoke_key"),
    "denial-of-service": ("check_line", "turn_on_filter"),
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
@pytest.mark.parametrize("obstacles", [0, 2])
def test_a_person_defending_can_always_look_and_act_in_time(scenario, obstacles):
    variation = VARIATIONS[scenario.id]
    some = variation.obstacles[:obstacles]
    if some:
        picks = Picks(tuple(o.id for o in some))
        scenario = at_pace(_varied(scenario, picks), odds(scenario, picks).pace)
    first, *rest = QUICKEST[scenario.id]
    route = [first, *(o.around.id for o in some), *rest]
    for seed in range(60):
        run = Run(scenario, seed, scenario.fair_delay)
        for name, value in LUCKY_WORLD.get(scenario.id, {}).items():
            setattr(run.world, name, value)
        if scenario.id == "phishing":
            run.rng = Lucky()
        look, act = ANSWERS[scenario.id]
        while run.outcome is None and not any(t.move.id == act for t in run.turns):
            possible = [m.id for m in run.options()]
            wanted = route if run.to_move == "attacker" else (act, look)
            run.play(Decision(next((m for m in wanted if m in possible), possible[0]), "", ""))
        assert run.outcome is None, "it was over before the defender could act"


def test_following_every_result_gives_the_same_run():
    """The page goes from result to result, and the odds are worked out in one go. Both must agree."""
    for scenario in SCENARIOS.values():
        whole, steps = finish(Run(scenario, 7)), Run(scenario, 7)
        while steps.outcome is None:
            if steps.to_move:
                steps.begin(choose(steps))
            else:
                steps.land()
        assert [(t.move.id, t.start, t.clock, t.cut) for t in whole.turns] == [(t.move.id, t.start, t.clock, t.cut) for t in steps.turns]


def test_whoever_is_busy_cannot_choose():
    run = start()
    run.begin(Decision("find_key", "", ""))
    assert run.to_move is None
    with pytest.raises(IllegalMove):
        run.begin(Decision("find_key", "", ""))
    run.land()
    assert run.to_move == "attacker"
    with pytest.raises(IllegalMove):
        run.land()


def test_trying_moves_out_leaves_the_work_in_progress_alone():
    run = at_once(start(), "find_key test_key list_storage copy_storage")
    assert run.to_move == "defender"
    before = {side: (a.move.id, a.end, a.cut_at) for side, a in run.working.items()}
    coach.rate(run)
    assert before and before == {side: (a.move.id, a.end, a.cut_at) for side, a in run.working.items()}
    assert run.world.copied == 0


@every_attack
def test_a_move_that_cannot_go_on_never_works(scenario):
    """`stops` and `run` have to agree in every state, also in ones that the built-in rules never reach."""
    cut = 0
    for varied in (scenario, everything(scenario)):
        for seed in range(150):
            run, rng = Run(varied, seed), random.Random(seed)
            while run.outcome is None:
                if run.to_move:
                    run.begin(Decision(rng.choice(run.options()).id, "", ""))
                    continue
                due = {side: bool(a.move.stops and a.move.stops(run.world)) for side, a in run.working.items()}
                landed = run.land()
                if landed:
                    assert not (landed.worked and (landed.cut or due[landed.side])), landed.move.id
                    cut += landed.cut
    assert cut > 15


@every_attack
def test_every_move_takes_a_believable_time(scenario):
    for move in everything(scenario).moves:
        assert 20 <= move.seconds <= 20 * 60, move.id


def test_agents_are_told_how_both_sides_work():
    run = at_once(start(), "find_key test_key list_storage")
    prompt = turn_prompt(run, "defender")
    assert "The attacker may be in the middle of something" in prompt and "Takes about 4 minutes." in prompt
    assert "same time" in RULES and "copy" not in prompt.lower().split("moves possible now")[0]


def test_a_defender_sees_files_being_encrypted_before_it_is_done():
    run = start("ransomware", fast_tool=False)
    one_by_one(run, "sign_in", "look_around", "bring_tool")
    run.looked_at, run.to_move = run.world.clock, "attacker"
    run.begin(Decision("encrypt_files", "", ""))
    assert any("stop opening, one after another" in fact for fact in run.situation("defender"))
    assert "at this moment" in run.scenario.move("check_changes").run(run.world, run.rng).summary


# In the app


@pytest.fixture
def client(store):
    app = create_app(store, Players(store))
    with TestClient(app, base_url="http://127.0.0.1", headers={"X-Attack-Stack": "1"}) as client:
        yield client


def begin(client, **body):
    reply = client.post("/api/runs", json={"scenario": CLOUD.id, "seed": 3} | body).json()
    return f"/api/runs/{reply['id']}", reply["state"]


def test_watching_shows_what_both_sides_are_doing(client):
    run, _ = begin(client)
    both, step = 0, {"results": None}
    while not step["results"]:
        step = client.post(f"{run}/turn").json()
        assert step["turn"] and step["turn"]["start"] <= step["turn"]["clock"] == step["state"]["clock"]
        both += len(step["state"]["working"]) == 2
    assert both and step["state"]["working"] == {}


@pytest.mark.parametrize("side", ["attacker", "defender"])
@pytest.mark.parametrize("shown", [False, True])
def test_playing_a_side_from_start_to_results(client, side, shown):
    run, state = begin(client, mode="choice", side=side, show_opponent=shown)
    step, known, mine = {"results": None}, [], 0
    while not step["results"]:
        body = None
        if state["to_move"] == side:
            assert all(choice["usual"] > 0 for choice in state["choices"])
            body, mine = {"move": state["choices"][0]["id"]}, mine + 1
        step = client.post(f"{run}/turn", json=body).json()
        state = step["state"]
        if step["turn"]:
            known.append(step["turn"])
            assert step["results"] or step["turn"]["number"] == len(known)
        if not step["results"] and not shown:
            assert all(t["side"] == side for t in known) and set(state["working"]) <= {side}
            assert state["to_move"] == side or state["attacker_out"], "the clock stops only when the user has to choose"
            assert side == "attacker" or state["asset_status"] == "No known loss"
    # The run can end while the user is still busy with their last move.
    assert mine - 1 <= len(step["results"]["review"]) <= mine
    assert [t["number"] for t in step["turns"]] == list(range(1, len(step["turns"]) + 1))
    assert {t["side"] for t in step["turns"]} == {"attacker", "defender"}


def test_the_defender_is_not_told_how_long_the_attacker_has_been_at_work(client):
    run, _ = begin(client, mode="manual", side="defender")
    step = client.post(f"{run}/turn").json()
    assert step["turn"] is None and step["state"]["to_move"] == "defender"
    assert step["state"]["clock"] <= 6 * 60
    assert step["state"]["situation"][0].startswith("The first alert: ")
    step = client.post(f"{run}/turn", json={"command": "aws   cloudtrail lookup-events --max-results 5"}).json()
    assert step["turn"]["number"] == 1 and step["turn"]["commands"][0]["text"] == "aws cloudtrail lookup-events --max-results 5"
    assert client.post(f"{run}/turns/1/explanation").json()["explanation"]["what_happened"] == step["turn"]["summary"]
    assert client.post(f"{run}/turns/2/explanation").status_code == 404
    reply = client.post(f"{run}/turn", json={"command": "ls"}).json()
    assert reply["reply"] and reply["state"]["clock"] == step["state"]["clock"], "a useless command takes no time"
