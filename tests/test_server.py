import pytest
from fastapi.testclient import TestClient

from attackstack.ai.players import Players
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
    roles = {"attacker": connection, "defender": None, "explainer": None}
    assert client.put("/api/roles", json={"roles": roles}).json()["roles"] == roles


def test_other_websites_cannot_use_the_app(client, store):
    assert client.get("/api/settings", headers={"Host": "evil.example"}).status_code == 403
    with TestClient(create_app(store), base_url="http://127.0.0.1") as outsider:
        assert outsider.get("/api/settings").status_code == 403
        assert outsider.post("/api/connections", json=CONNECTION).status_code == 403
        assert outsider.get("/").status_code == 200
