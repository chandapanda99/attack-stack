"""Scenarios that the user builds: what is refused, how they are saved and shared, and that they can be played."""

import itertools
import json
import random

import pytest
from fastapi.testclient import TestClient
from test_ai import answering
from test_variations import reply

from attackstack.ai.players import Players
from attackstack.engine.game import Decision, Run
from attackstack.engine.variation import vary
from attackstack.scenarios import SCENARIOS
from attackstack.server.app import create_app
from attackstack.variations import VARIATIONS, Picks, odds, parts
from attackstack.variations.custom import CustomScenario

every_attack = pytest.mark.parametrize("attack", VARIATIONS)


@pytest.fixture
def client(store):
    with TestClient(create_app(store, Players(store)), base_url="http://127.0.0.1", headers={"X-Attack-Stack": "1"}) as client:
        yield client


def example(attack="sql-injection", **changes) -> dict:
    variation = VARIATIONS[attack]
    setting = variation.prepared[0]
    return {
        "attack": attack,
        "organization": setting.organization,
        "story": setting.story,
        "words": dict(setting.words),
        "obstacles": [variation.obstacles[0].id],
        "guardrails": [],
    } | changes


@every_attack
def test_the_usual_names_can_stay(attack):
    """The page starts with them, so a user only has to change what they care about."""
    usual = {w.id: w.usual for w in VARIATIONS[attack].words}
    custom = CustomScenario(**example(attack, words=usual, obstacles=[]))
    assert custom.problems() == {}
    scenario = custom.build(random.Random(1))
    run = Run(scenario, 1)
    while run.outcome is None:
        run.play(Decision(run.options()[0].id, "", ""))


@every_attack
def test_every_part_has_its_own_label(attack):
    variation = VARIATIONS[attack]
    for group in (variation.words, (*variation.obstacles, *variation.guardrails)):
        assert all(part.label for part in group) and len({part.label for part in group}) == len(group)


@every_attack
def test_every_mix_that_is_allowed_can_be_played(attack):
    """The defender always gets to move, and no order of moves gets stuck."""
    variation = VARIATIONS[attack]
    ids = [[p.id for p in group] for group in (variation.obstacles, variation.guardrails)]
    obstacles, guardrails = ([c for n in range(len(x) + 1) for c in itertools.combinations(x, n)] for x in ids)
    for number, (some, others) in enumerate(itertools.product(obstacles, guardrails)):
        try:
            chosen = parts(attack, Picks(some, others))
        except ValueError:
            continue
        scenario, rng = vary(SCENARIOS[attack], *chosen, variation.make_up), random.Random(number)
        run = Run(scenario, number, 0)
        while run.outcome is None:
            run.play(Decision(rng.choice(run.options()).id, "", ""))
        assert run.history("defender"), f"{some} with {others} is over before the defender moves"


def test_a_pair_that_leaves_no_attack_is_refused(client):
    pair = ["hidden_errors", "web_filter"]
    refused = client.post("/api/custom", json=example(guardrails=pair))
    assert refused.status_code == 422 and "nothing to try" in refused.json()["fields"]["guardrails"]
    assert client.post("/api/builder/odds", json={"attack": "sql-injection", "guardrails": pair}).status_code == 422


def test_an_unfair_mix_is_allowed_and_says_who_it_favors(client, monkeypatch):
    # Every mix there is can be made fair, so this keeps the attacker from working faster.
    monkeypatch.setattr("attackstack.engine.variation.FASTEST", 0.98)
    monkeypatch.setattr("attackstack.variations._odds", {})
    mix = {"obstacles": ["copying_off"], "guardrails": ["no_root_logins"]}
    shown = client.post("/api/builder/odds", json={"attack": "ssh-password-guessing"} | mix).json()
    assert shown["favors"] == "defender" and shown["attacker"] < 0.3
    saved = client.post("/api/custom", json=example("ssh-password-guessing", **mix)).json()
    assert client.post(f"/api/custom/{saved['id']}/play").status_code == 201


def test_the_usual_mixes_are_close_to_the_usual_odds():
    found = odds(SCENARIOS["denial-of-service"], Picks(("visitor_puzzle", "spare_server")))
    assert found.favors is None and abs(found.attacker - VARIATIONS["denial-of-service"].target) <= 0.1


def test_save_change_play_and_delete(client):
    saved = client.post("/api/custom", json=example())
    assert saved.status_code == 201, saved.text
    id_ = saved.json()["id"]
    changed = client.put(f"/api/custom/{id_}", json=example(organization="Westmoor Library", obstacles=[]))
    assert changed.json()["organization"] == "Westmoor Library"
    assert [s["organization"] for s in client.get("/api/custom").json()["scenarios"]] == ["Westmoor Library"]

    scenario = client.post(f"/api/custom/{id_}/play").json()["scenario"]
    assert (scenario["base"], scenario["name"]) == ("sql-injection", "SQL injection: Westmoor Library")
    run = client.post("/api/runs", json={"scenario": scenario["id"], "seed": 1}).json()["id"]
    step = {"results": None}
    while step["results"] is None:
        step = client.post(f"/api/runs/{run}/turn").json()

    assert client.delete(f"/api/custom/{id_}").json()["scenarios"] == []
    for gone in (client.post(f"/api/custom/{id_}/play"), client.put(f"/api/custom/{id_}", json=example())):
        assert gone.status_code == 404


def test_the_start_page_can_describe_a_saved_scenario(client):
    """It would otherwise show the standard people and steps next to the user's own organization."""
    body = example("web-shell")
    client.post("/api/custom", json=body)
    [saved] = client.get("/api/custom").json()["scenarios"]
    standard = SCENARIOS["web-shell"]
    assert body["words"]["people"] in saved["preview"]["attacker_goal"]
    assert saved["preview"]["attacker_goal"] != standard.attacker_goal
    assert len(saved["preview"]["stages"]) == len(standard.stages) + 1


def test_each_wrong_field_is_named(client):
    words = example()["words"] | {"server": "Two Words", "place": "admin", "items": "loans"}
    wrong = example(organization="", story="Short.", words=words)
    fields = client.post("/api/custom", json=wrong).json()["fields"]
    assert fields.keys() == {"organization", "story", "server", "place", "other_table"}
    assert "What visitors search for" in fields["other_table"]
    assert client.post("/api/builder/check", json=wrong).json() == fields
    assert client.post("/api/builder/check", json=example()).json() == {}
    assert client.get("/api/custom").json()["scenarios"] == []


def test_a_shared_file_comes_back_the_same(client):
    id_ = client.post("/api/custom", json=example()).json()["id"]
    file = client.get(f"/api/custom/{id_}/file").json()
    assert client.post("/api/custom/file", json=file).json()["id"] == id_, "the same file twice keeps one copy"
    client.delete(f"/api/custom/{id_}")
    opened = client.post("/api/custom/file", json=file)
    assert opened.status_code == 201 and opened.json() == example() | {"id": opened.json()["id"]}


@pytest.mark.parametrize(
    ("changes", "says"),
    [
        ({"format": "something else"}, "not an Attack Stack scenario"),
        ({"version": 2}, "newer Attack Stack"),
        ({"obstacles": "all"}, "damaged"),
        ({"obstacles": ["made_up"]}, "does not have"),
        ({"attack": "made-up"}, "does not have that attack"),
        ({"story": "See <script>alert(1)</script> for the story of this small library in the hills."}, "story"),
    ],
)
def test_a_file_that_does_not_fit_is_refused(client, changes, says):
    file = {"format": "attack-stack-scenario", "version": 1} | example() | changes
    refused = client.post("/api/custom/file", json=file)
    assert refused.status_code == 422 and says in refused.json()["detail"]
    assert client.get("/api/custom").json()["scenarios"] == []


def test_damaged_and_outside_files_are_left_alone(client, store):
    client.post("/api/custom", json=example())
    folder = store.path.parent / "scenarios"
    (folder / "notes.json").write_text("not a scenario")
    shown = client.get("/api/custom").json()
    assert len(shown["scenarios"]) == 1 and shown["unreadable"] == 1 and (folder / "notes.json").exists()
    store.path.write_text(json.dumps({"format": "attack-stack-scenario"}))
    assert client.get("/api/custom/..%2Fsettings/file").status_code == 404
    assert client.delete("/api/custom/notes").status_code == 404


def test_the_page_gets_everything_it_can_offer(client):
    shown = {a["id"]: a for a in client.get("/api/builder").json()["attacks"]}
    assert shown.keys() == VARIATIONS.keys()
    for attack in shown.values():
        stages = {s["id"] for s in attack["stages"]}
        assert {o["before"] for o in attack["obstacles"]} <= stages


def test_an_ai_fills_in_the_page_from_a_description(store, local_ai):
    ai, seen = answering(reply())
    with TestClient(create_app(store, Players(store, ai)), base_url="http://127.0.0.1", headers={"X-Attack-Stack": "1"}) as client:
        shown = client.post("/api/builder/sql-injection/draft", json={"description": "a walking tour company in the hills"})
        assert shown.status_code == 200, shown.text
        shown = shown.json()
        assert shown["written_by"] == "Test AI" and set(shown["obstacles"]) == {"secret_salt", "request_limit"}
        assert "a walking tour company in the hills" in str(seen[0][0])
        del shown["written_by"]
        assert client.post("/api/builder/check", json={"attack": "sql-injection"} | shown).json() == {}


def test_without_an_ai_the_page_says_what_to_do(client):
    refused = client.post("/api/builder/sql-injection/draft", json={"description": "a small library"})
    assert refused.status_code == 503 and "AI settings" in refused.json()["detail"]
