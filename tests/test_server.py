from dataclasses import replace

import pytest
from fastapi.testclient import TestClient

from attackstack.ai.players import Players
from attackstack.engine.game import Run
from attackstack.engine.rules import choose
from attackstack.scenarios import SCENARIOS
from attackstack.server.app import create_app

KEY = "sk-not-a-real-key"
CONNECTION = {"name": "My AI", "kind": "openai", "model": "some-model", "key": KEY}


@pytest.fixture
def client(store):
    app = create_app(store, Players(store))
    with TestClient(app, base_url="http://127.0.0.1", headers={"X-Attack-Stack": "1"}) as client:
        yield client


def test_a_run_from_start_to_results(client):
    scenario = client.get("/api/scenarios").json()[0]
    started = client.post("/api/runs", json={"scenario": scenario["id"], "seed": 3})
    assert started.status_code == 201
    run = started.json()["id"]
    turns, results = 0, None
    while results is None:
        step = client.post(f"/api/runs/{run}/turn").json()
        turns += 1
        assert step["turn"]["number"] == turns
        results = step["results"]
    assert step["state"]["outcome"] == results["outcome"]
    assert client.post(f"/api/runs/{run}/turn").status_code == 409
    explanation = client.post(f"/api/runs/{run}/turns/1/explanation").json()
    assert explanation["explanation"]["prevention"]
    assert client.post(f"/api/runs/{run}/turns/{turns + 1}/explanation").status_code == 404


def test_the_key_never_comes_back(client):
    replies = [client.post("/api/connections", json=CONNECTION), client.get("/api/settings")]
    connection = replies[0].json()["id"]
    changed = CONNECTION | {"key": "", "name": "Renamed"}
    replies.append(client.put(f"/api/connections/{connection}", json=changed))
    # A rejected form must not echo it either.
    rejected = client.post("/api/connections", json=CONNECTION | {"model": ""})
    assert rejected.status_code == 422
    replies.append(rejected)
    assert all(KEY not in reply.text for reply in replies)
    assert replies[2].json()["settings"]["connections"][0]["has_key"]


def test_errors_are_written_for_people(client):
    reply = client.post("/api/connections", json=CONNECTION | {"key": None})
    assert reply.json()["detail"] == "Enter the key for this service."
    reply = client.post("/api/connections", json=CONNECTION | {"kind": "ollama"})
    assert reply.json()["detail"] == "Enter the address of the AI service."


def test_roles_need_a_real_connection(client):
    reply = client.put("/api/roles", json={"roles": {"attacker": "missing"}})
    assert reply.status_code == 404
    connection = client.post("/api/connections", json=CONNECTION).json()["id"]
    roles = {"attacker": connection, "defender": None, "explainer": None, "writer": None}
    assert client.put("/api/roles", json={"roles": roles}).json()["roles"] == roles


def test_other_websites_cannot_use_the_app(client, store):
    assert client.get("/api/settings", headers={"Host": "evil.example"}).status_code == 403
    with TestClient(create_app(store), base_url="http://127.0.0.1") as outsider:
        assert outsider.get("/api/settings").status_code == 403
        assert outsider.post("/api/connections", json=CONNECTION).status_code == 403
        assert outsider.get("/").status_code == 200


def start(client, **changes):
    body = {"scenario": "ransomware", "seed": 3, "mode": "choice", "side": "defender"} | changes
    reply = client.post("/api/runs", json=body)
    assert reply.status_code == 201, reply.text
    return f"/api/runs/{reply.json()['id']}", reply.json()["state"]


@pytest.mark.parametrize("side", ["attacker", "defender"])
def test_multiple_choice_from_start_to_results(client, side):
    run, state = start(client, side=side)
    mine = 0
    while state["outcome"] is None:
        body = {}
        if state["to_move"] == side:
            assert 3 <= len(state["choices"]) <= 5
            assert client.post(f"{run}/turn", json={"move": "no-such-move"}).status_code == 409
            body, mine = {"move": state["choices"][0]["id"]}, mine + 1
        step = client.post(f"{run}/turn", json=body).json()
        state = step["state"]
        if step["turn"]["side"] != side and state["outcome"] is None:
            assert step["turn"] == {"number": step["turn"]["number"], "side": step["turn"]["side"], "clock": state["clock"], "hidden": True}
            assert client.post(f"{run}/turns/{step['turn']['number']}/explanation").status_code == 409
    assert len(step["results"]["review"]) == mine
    assert all("title" in turn for turn in step["turns"]), "every move is shown once the run is over"


def test_the_path_shows_the_defender_only_what_they_found(client):
    run, _ = start(client)
    state = client.post(f"{run}/turn").json()["state"]
    assert state["stages_reached"] == [] and state["stage_index"] == -1
    assert "attacker_done" not in state
    assert not any(v["exploited"] for v in state["vulnerabilities"])
    shown, _ = start(client, show_opponent=True)
    step = client.post(f"{shown}/turn").json()
    assert step["turn"]["commands"] and step["state"]["stages_reached"] == ["login"]


def test_manual_play_and_hints(client):
    run, _ = start(client, mode="manual")
    assert client.post(f"{run}/turn", json={"command": "ls"}).status_code == 409
    assert client.post(f"{run}/hint").status_code == 409
    client.post(f"{run}/turn")
    reply = client.post(f"{run}/turn", json={"command": "frobnicate"}).json()
    assert reply["turn"] is None and "command not found" in reply["reply"]["output"]
    assert reply["state"]["to_move"] == "defender"
    assert client.post(f"{run}/hint").json()["command"] is None
    command = client.post(f"{run}/hint").json()["command"]
    step = client.post(f"{run}/turn", json={"command": command}).json()
    assert step["turn"]["number"] == 2 and step["turn"]["chosen_by"] == "You"


def test_playing_needs_a_side(client):
    reply = client.post("/api/runs", json={"scenario": "ransomware", "mode": "manual"})
    assert (reply.status_code, reply.json()["detail"]) == (422, "Choose a side to play...")


def seed_with_opening(scenario: str, length: int) -> int:
    """A run where the attacker makes this many moves before the defender starts."""
    for seed in range(1000):
        run = Run(SCENARIOS[scenario], seed)
        while run.to_move == "attacker":
            run.play(choose(run))
        if len(run.turns) == length:
            return seed
    raise AssertionError("no such run")


def test_a_defender_is_not_told_about_the_head_start(client):
    replies = []
    for length in (3, 4):
        run, _ = start(client, seed=seed_with_opening("ransomware", length))
        replies.append(client.post(f"{run}/turn").json())
    for step in replies:
        assert step["turn"] == {"number": 1, "side": "attacker", "clock": step["state"]["clock"], "hidden": True}
        assert step["state"]["to_move"] == "defender"
        assert step["state"]["clock"] < 60
    assert replies[0]["state"].keys() == replies[1]["state"].keys()
    # The defender's own turn is number 2, and its explanation is about that turn.
    step = client.post(f"{run}/turn", json={"move": replies[1]["state"]["choices"][0]["id"]}).json()
    assert step["turn"]["number"] == 2
    assert client.post(f"{run}/turns/2/explanation").status_code == 200
    assert client.post(f"{run}/turns/1/explanation").status_code == 409
    assert client.post(f"{run}/turns/3/explanation").status_code == 404
    while step["results"] is None:
        choices = step["state"].get("choices")
        step = client.post(f"{run}/turn", json={"move": choices[0]["id"]} if choices else {}).json()
    assert [t["side"] for t in step["turns"][:5]] == ["attacker"] * 4 + ["defender"]
    assert [t["number"] for t in step["turns"]] == list(range(1, len(step["turns"]) + 1))


def test_the_defender_learns_what_the_alert_was_and_the_attacker_does_not(client):
    run, _ = start(client, scenario="sql-injection")
    state = client.post(f"{run}/turn").json()["state"]
    assert state["to_move"] == "defender" and state["situation"][0].startswith("The first alert: ")
    run, state = start(client, scenario="sql-injection", side="attacker")
    while state["to_move"] == "attacker":
        step = client.post(f"{run}/turn", json={"move": state["choices"][0]["id"]}).json()
        state = step["state"]
        assert step["turn"]["alert"] == ""
    watched, _ = start(client, scenario="sql-injection", mode="automatic", side=None)
    alerts = [client.post(f"{watched}/turn").json()["turn"]["alert"] for _ in range(2)]
    assert not alerts[0] and alerts[1]


def test_a_person_defending_waits_no_longer_than_is_fair(client, monkeypatch):
    late = replace(SCENARIOS["sql-injection"], delays=(0, 0, 0, 1), fair_delay=1)
    monkeypatch.setitem(SCENARIOS, late.id, late)
    run, _ = start(client, scenario=late.id, show_opponent=True)
    sides = []
    while "defender" not in sides:
        sides.append(client.post(f"{run}/turn").json()["state"]["to_move"])
    assert sides == ["attacker", "attacker", "defender"]
