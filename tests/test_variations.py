"""New scenarios: every obstacle works, names leave nothing behind, the odds stay fair, and an AI cannot break them."""

import random
import re
from collections import Counter
from dataclasses import replace

import pytest
from fastapi.testclient import TestClient
from test_ai import ModelRequestRejected, answering
from test_scenarios import LUCKY_WORLD, QUICKEST, Lucky

from attackstack.ai.players import Players
from attackstack.ai.writer import NO_GUARDRAIL, Writer
from attackstack.engine import coach
from attackstack.engine.game import Decision, Run
from attackstack.engine.rename import Renamer, align, rename
from attackstack.engine.rules import choose
from attackstack.engine.variation import MARGIN, MOST_COMMON, vary
from attackstack.scenarios import SCENARIOS
from attackstack.server.app import create_app
from attackstack.variations import OBSTACLES, VARIATIONS, Picks, build, build_fair, pick
from attackstack.variations.kit import check_setting

every_attack = pytest.mark.parametrize("attack", VARIATIONS)
every_obstacle = pytest.mark.parametrize(("attack", "obstacle"), [(a, o.id) for a, v in VARIATIONS.items() for o in v.obstacles])


def varied(attack: str, seed: int, names: bool = True):
    """A new scenario without the balancing, which takes longer. Also its names."""
    variation, rng = VARIATIONS[attack], random.Random(seed)
    picks = pick(variation, rng)
    scenario = vary(
        SCENARIOS[attack],
        [o for o in variation.obstacles if o.id in picks.obstacles],
        [g for g in variation.guardrails if g.id in picks.guardrails],
        variation.make_up,
    )
    if not names:
        return scenario, {}
    new = variation.names(variation.prepared[seed % len(variation.prepared)].words, rng)
    return rename(scenario, new), new


def with_obstacle(attack: str, obstacle: str):
    variation = VARIATIONS[attack]
    return vary(SCENARIOS[attack], [o for o in variation.obstacles if o.id == obstacle], [], variation.make_up)


def finish(scenario, seed: int, head_start: int | None = None) -> Run:
    run = Run(scenario, seed, head_start)
    while run.outcome is None:
        assert run.options(), "a side was asked to move with nothing to do"
        run.play(choose(run))
    return run


def test_every_attack_can_vary():
    assert VARIATIONS.keys() == SCENARIOS.keys()
    for variation in VARIATIONS.values():
        assert len(variation.obstacles) > OBSTACLES and variation.guardrails and len(variation.prepared) >= 3


@every_attack
def test_the_parts_fit_together(attack):
    variation, base = VARIATIONS[attack], SCENARIOS[attack]
    everything = vary(base, variation.obstacles, variation.guardrails)
    ids = [m.id for m in everything.moves]
    assert len(ids) == len(set(ids)) and len({s.id for s in everything.stages}) == len(everything.stages)
    weaknesses = {v.id for v in everything.vulnerabilities}
    assert {g.closes for g in variation.guardrails} - {None} <= {v.id for v in base.vulnerabilities}
    for side in ("attacker", "defender"):
        assert {v for m in everything.moves if m.side == side for v in m.vulnerabilities} == weaknesses


@every_obstacle
def test_an_obstacle_can_be_beaten_and_closed(attack, obstacle):
    scenario = with_obstacle(attack, obstacle)
    seen = Counter()
    for seed in range(250):
        run = finish(scenario, seed)
        state = run.world.obstacles
        seen["met"] += obstacle in state.met
        seen["won after beating it"] += obstacle in state.beaten and run.outcome == "attacker"
        seen["fixed"] += obstacle in state.fixed
        if obstacle in state.met and obstacle not in state.beaten:
            part = next(o for o in VARIATIONS[attack].obstacles if o.id == obstacle)
            assert run.outcome != "attacker" or not part.unavoidable, "the attacker won without getting past it"
    assert all(seen[k] for k in ("met", "won after beating it", "fixed")), seen


@every_attack
def test_random_play_never_breaks_a_new_scenario(attack):
    """Any legal order of moves must work, also the ones that the built-in rules never choose."""
    for seed in range(60):
        scenario, new = varied(attack, seed)
        gone = [old for old in new if len(old) > 2 and old.lower() not in " ".join(new.values()).lower()]
        gone += [old[0].upper() + old[1:] for old in gone]
        whole = re.compile("|".join(rf"(?<![A-Za-z]){re.escape(old)}(?![A-Za-z])" for old in gone))
        run, rng = Run(scenario, seed), random.Random(seed)
        texts = [scenario.summary, scenario.attacker_goal, scenario.defender_goal, scenario.asset]
        texts += [scenario.attacker_brief, scenario.defender_brief]
        texts += [t for v in scenario.vulnerabilities for t in (v.name, v.detail)]
        texts += [t for m in scenario.moves for t in (m.title, m.lesson, m.prevention, m.why, m.next_step, m.guide)]
        while run.outcome is None:
            texts += run.situation("attacker") + run.situation("defender")
            turn = run.play(Decision(rng.choice(run.options()).id, "", ""))
            texts += [turn.summary, *(t for c in turn.commands for t in (c.prompt, c.text, c.output))]
        left = {match[0] for text in texts for match in whole.finditer(text)}
        assert not left, f"old names are still there: {left}"
        assert run.world.asset_lost == (run.outcome == "attacker")


@every_attack
def test_the_commands_of_a_new_scenario_can_be_typed(attack):
    """Whatever the app would type for a move is understood as that move."""
    wrong = {}
    for seed in range(12):
        scenario, _ = varied(attack, seed)
        run = Run(scenario, seed)
        while run.outcome is None:
            move = scenario.move(choose(run).move_id)
            text = coach._own_command(move, coach.preview(run, move)).text
            understood = coach.interpret(run, text)
            if getattr(understood, "id", None) != move.id:
                wrong[move.id] = (text, getattr(understood, "id", understood))
            run.play(Decision(move.id, "", ""))
    assert not wrong


@every_attack
def test_the_attack_is_never_over_before_the_defender_can_move(attack):
    for seed in range(120):
        scenario, _ = varied(attack, seed, names=False)
        run = Run(scenario, seed, len(scenario.head_starts) - 1)
        while run.to_move == "attacker" and run.outcome is None:
            run.play(choose(run))
        assert run.outcome is None


@every_attack
def test_a_person_defending_still_gets_two_moves(attack):
    variation = VARIATIONS[attack]
    ways = tuple(o.around.id for o in variation.obstacles)
    fewest = 99
    for seed in range(60):
        scenario, _ = varied(attack, seed, names=False)
        run = Run(scenario, seed, scenario.fair_head_start)
        for name, value in LUCKY_WORLD.get(attack, {}).items():
            setattr(run.world, name, value)
        if attack == "phishing":
            run.rng = Lucky()
        idle = next(m.id for m in scenario.moves if m.side == "defender" and m.decoy)
        while run.outcome is None and len(run.history("defender")) < 2:
            possible = [m.id for m in run.options()]
            wanted = (*QUICKEST[attack][:1], *ways, *QUICKEST[attack][1:]) if run.to_move == "attacker" else (idle,)
            run.play(Decision(next((m for m in wanted if m in possible), possible[0]), "", ""))
        fewest = min(fewest, len(run.history("defender")))
    assert fewest >= 2


@every_attack
def test_a_new_scenario_is_fair_and_its_opening_varies(attack):
    variation, rng = VARIATIONS[attack], random.Random(attack)
    scenario, picks = build_fair(SCENARIOS[attack], variation.prepared[0], [], rng, "new")
    assert len(picks.obstacles) == OBSTACLES
    assert max(scenario.head_starts) <= MOST_COMMON
    wins = sum(finish(scenario, seed).outcome == "attacker" for seed in range(1000, 1400)) / 400
    # A little more room than the balancing leaves, because these are other games.
    assert abs(wins - variation.target) <= MARGIN + 0.07


@every_attack
def test_prepared_settings_pass_the_check_that_an_ai_has_to_pass(attack):
    variation, base = VARIATIONS[attack], SCENARIOS[attack]
    for setting in variation.prepared:
        check_setting(setting, variation, base)
        assert setting.words.keys() == {w.id for w in variation.words}


@pytest.mark.parametrize(
    "changes",
    [
        {"organization": "<b>Bold</b>"},
        {"story": "Too short."},
        {"story": "Read more about this small library at https://library.example before you start."},
        {"server": "two words"},
        {"server": "$(reboot)"},
        {"place": "admin"},
        {"items": "loans"},
    ],
)
def test_a_setting_that_does_not_fit_is_refused(changes):
    variation = VARIATIONS["sql-injection"]
    good = variation.prepared[0]
    outer = {k: v for k, v in changes.items() if k in ("organization", "story")}
    words = good.words | {k: v for k, v in changes.items() if k not in outer}
    with pytest.raises(ValueError):
        check_setting(replace(good, words=words, **outer), variation, SCENARIOS["sql-injection"])


def test_names_change_once_and_keep_the_grammar():
    say = Renamer({"company": "agency", "shop": "company", "customers": "owners", "customer": "owner"})
    assert say("A company runs a shop. Customers like the company.") == "An agency runs a company. Owners like the agency."
    assert say("the shopkeeper's workshop") == "the shopkeeper's workshop"
    assert say.reversed()("an agency's company") == "a company's shop"
    assert align("| a | long |\n| bbb | c |") == "| a   | long |\n| bbb | c    |"


def test_new_scenarios_leave_the_standard_one_alone():
    base = SCENARIOS["web-shell"]
    before = (base.stages, base.moves, base.head_starts, base.attacker_brief)
    build(base, VARIATIONS["web-shell"].prepared[0], Picks(("upload_scanner", "old_settings")), random.Random(1), "new")
    assert before == (base.stages, base.moves, base.head_starts, base.attacker_brief)


# Written by an AI


def reply(**changes) -> dict:
    setting = VARIATIONS["sql-injection"].prepared[1]
    return {
        "organization": "Copper Kettle Tours",
        "story": setting.story,
        "words": dict(setting.words) | {"place": "tours", "items": "walks"},
        "obstacles": ["secret_salt", "request_limit"],
        "guardrail": NO_GUARDRAIL,
    } | changes


async def test_an_ai_writes_the_setting_and_picks_the_obstacles(store, local_ai):
    client, seen = answering(reply())
    written = await Writer(store, client).write(SCENARIOS["sql-injection"])
    assert (written.written_by, written.fallback) == ("Test AI", None)
    scenario = written.scenario
    assert scenario.name == "SQL injection: Copper Kettle Tours"
    assert {"secret_salt", "request_limit"} <= {s.id for s in scenario.stages}
    assert "tours" in scenario.attacker_brief + scenario.defender_brief
    fields = seen[0][1].output_tools[0].parameters_json_schema["properties"]
    assert set(fields["obstacles"]["items"]["enum"]) == {o.id for o in VARIATIONS["sql-injection"].obstacles}


async def test_an_answer_that_does_not_fit_is_asked_for_again(store, local_ai):
    client, seen = answering(reply(obstacles=["made_up", "secret_salt"]), reply(organization="<script>"), reply())
    written = await Writer(store, client).write(SCENARIOS["sql-injection"])
    assert written.written_by == "Test AI" and len(seen) == 3


async def test_the_next_scenario_is_steered_away_from_the_last_one(store, local_ai):
    client, seen = answering(reply())
    writer = Writer(store, client)
    await writer.write(SCENARIOS["sql-injection"])
    await writer.write(SCENARIOS["sql-injection"])
    first, second = (str(messages) for messages, _ in seen)
    assert "Copper Kettle Tours" not in first and "Copper Kettle Tours" in second


async def test_a_useless_ai_leads_to_a_prepared_setting(store, local_ai):
    client, _ = answering("I would rather not.")
    written = await Writer(store, client).write(SCENARIOS["ransomware"])
    assert "Test AI" in written.fallback and written.written_by == "Built-in rules"
    assert written.scenario.story in {s.story for s in VARIATIONS["ransomware"].prepared}


async def test_a_blocked_request_is_never_sent_again(store, local_ai):
    client, seen = answering(ModelRequestRejected(400, "test", {"error": {"code": "cyber_policy"}}))
    writer = Writer(store, client)
    for attack in ("ransomware", "ransomware", "web-shell"):
        assert "safety check" in (await writer.write(SCENARIOS[attack])).fallback
    assert len(seen) == 1


async def test_prepared_settings_and_obstacles_do_not_repeat_at_once(store):
    writer = Writer(store, answering("unused")[0], random.Random(3))
    first, second = [(await writer.write(SCENARIOS["ransomware"])).scenario for _ in range(2)]
    assert first.name != second.name
    assert {s.id for s in first.stages} != {s.id for s in second.stages}


# In the app


@pytest.fixture
def client(store):
    app = create_app(store, Players(store))
    with TestClient(app, base_url="http://127.0.0.1", headers={"X-Attack-Stack": "1"}) as client:
        yield client


@every_attack
@pytest.mark.parametrize("mode", ["automatic", "choice", "manual"])
def test_a_new_scenario_can_be_played_in_every_mode(client, attack, mode):
    new = client.post(f"/api/scenarios/{attack}/new")
    assert new.status_code == 201, new.text
    scenario = new.json()["scenario"]
    assert scenario["base"] == attack and scenario["story"] and scenario["can_vary"]
    assert new.json()["fallback"] is None
    side = None if mode == "automatic" else "attacker"
    started = client.post("/api/runs", json={"scenario": scenario["id"], "seed": 5, "mode": mode, "side": side}).json()
    run, state, step = f"/api/runs/{started['id']}", started["state"], {"results": None}
    for _ in range(80):
        if step["results"]:
            break
        body = None
        if side and state["to_move"] == side:
            if mode == "choice":
                body = {"move": state["choices"][0]["id"]}
            else:
                client.post(f"{run}/hint")
                body = {"command": client.post(f"{run}/hint").json()["command"]}
        reply = client.post(f"{run}/turn", json=body)
        assert reply.status_code == 200, reply.text
        step, state = reply.json(), reply.json()["state"]
        assert body is None or step["turn"], f"{body} was not understood: {step['reply']}"
    assert step["results"]


def test_unknown_attacks_have_no_new_scenarios(client):
    assert client.post("/api/scenarios/nothing/new").status_code == 404
