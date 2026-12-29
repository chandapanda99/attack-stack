import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from pydantic_ai.exceptions import ContentFilterError, ModelHTTPError, ModelRequestRejectedError
from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart
from pydantic_ai.models.function import FunctionModel

from attackstack.ai.client import AIClient, azure_address, build_model, describe, ollama_address
from attackstack.ai.connections import Connection, ConnectionInput
from attackstack.ai.players import Players, prepared_explanation, turn_prompt, turn_record
from attackstack.engine.game import Decision, Run
from attackstack.scenarios import SCENARIOS

SSH = SCENARIOS["ssh-password-guessing"]


class ModelRequestRejected(ModelHTTPError, ModelRequestRejectedError):
    """What a real service raises for a refused request."""


def answering(*answers):
    """A stand-in model that gives these answers in turn and records what it was sent."""
    queue, seen = list(answers), []

    def reply(messages, info):
        seen.append((messages, info))
        answer = queue.pop(0) if len(queue) > 1 else queue[0]
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, str):
            return ModelResponse([TextPart(answer)])
        return ModelResponse([ToolCallPart(info.output_tools[0].name, answer)])

    return AIClient(lambda connection, key: FunctionModel(reply)), seen


def pick(move, plan="Next, guess the password."):
    return {"assessment": "Nothing is known yet.", "move_id": move, "reason": "It is the obvious start.", "plan": plan}


async def test_the_ai_chooses_and_its_plan_comes_back_next_turn(store, local_ai):
    client, _ = answering(pick("scan"))
    run = Run(SSH, 1, 0)
    run.alert_turn = 0
    decision = await Players(store, client).choose(run)
    assert (decision.move_id, decision.chosen_by, decision.fallback) == ("scan", "Test AI", None)
    run.play(decision)
    run.play(Decision("read_ssh_log", "", "A secret defender plan."))
    prompt = turn_prompt(run, "attacker")
    assert "Next, guess the password." in prompt


async def test_each_side_is_only_told_what_it_has_seen():
    run = Run(SSH, 1, 0)
    run.play(Decision("scan", "", "A secret attacker plan."))
    prompt = turn_prompt(run, "defender")
    assert "secret attacker plan" not in prompt
    assert "nmap" not in prompt


def test_the_agent_is_told_what_moves_do_and_what_came_of_them():
    run = Run(SSH, 1, 0)
    run.alert_turn = 0
    prompt = turn_prompt(run, "attacker")
    assert SSH.move("scan").guide in prompt and SSH.move("scan").lesson not in prompt
    run.play(Decision("scan", "", ""))
    turn = run.play(Decision("read_ssh_log", "", ""))
    run.play(Decision("guess_password", "", ""))
    prompt = turn_prompt(run, "defender")
    assert f"You did this on your last move: {turn.summary}" in prompt
    assert "You have made 1 of about 20 moves." in prompt


async def test_the_answer_format_lists_only_the_possible_moves(store, local_ai):
    client, seen = answering(pick("scan"))
    await Players(store, client).choose(Run(SSH, 1, 0))
    fields = seen[0][1].output_tools[0].parameters_json_schema["properties"]
    assert list(fields) == ["assessment", "move_id", "reason", "plan"]
    assert fields["move_id"]["enum"] == ["scan"]


def test_a_failed_attack_is_not_explained_as_if_it_had_worked():
    run = Run(SCENARIOS["web-shell"], 1, 0)
    run.alert_turn = 0
    run.play(Decision("find_form", "", ""))
    run.play(Decision("restart_site", "", ""))
    run.world.any_file_type = False
    turn = run.play(Decision("upload_shell", "", ""))
    assert not turn.worked
    for text in (prepared_explanation(turn).why_it_matters, turn_record(turn, run)):
        assert "The form took it" not in text
        assert turn.move.guide in text


async def test_an_impossible_move_is_sent_back_for_another_try(store, local_ai):
    client, seen = answering(pick("steal_with_key"), pick("scan"))
    decision = await Players(store, client).choose(Run(SSH, 1, 0))
    assert decision.move_id == "scan" and decision.fallback is None
    assert len(seen) == 2


async def test_rules_take_over_when_the_ai_keeps_failing(store, local_ai):
    client, _ = answering(pick("steal_with_key"))
    run = Run(SSH, 1, 0)
    decision = await Players(store, client).choose(run)
    assert decision.chosen_by == "Built-in rules"
    assert "Test AI" in decision.fallback
    run.play(decision)


async def test_models_without_tools_still_work(store, local_ai):
    """Small local models often answer in text instead of using the fixed format."""
    text = json.dumps(pick("scan"))
    client, seen = answering("I would scan.", "Scan it.", "Scan.", text)
    players = Players(store, client)
    assert (await players.choose(Run(SSH, 1, 0))).fallback is None
    # Next time it goes straight to the way that worked.
    before = len(seen)
    assert (await players.choose(Run(SSH, 1, 0))).fallback is None
    assert len(seen) == before + 1


async def test_explanations_fall_back_to_the_prepared_text(store, local_ai):
    client, _ = answering(RuntimeError("boom sk-secret"))
    run = Run(SSH, 1, 0)
    turn = run.play(Decision("scan", "", ""))
    reply = await Players(store, client).explain(run, turn, "learning")
    assert reply.written_by == "Built-in rules"
    assert reply.explanation.why_it_matters == turn.move.lesson
    assert "sk-secret" not in reply.fallback


@pytest.mark.parametrize("scenario", SCENARIOS.values(), ids=SCENARIOS)
async def test_two_agents_can_play_every_attack(store, local_ai, scenario):
    def reply(messages, info):
        prompt = str(messages[0].parts[-1].content)
        side = "attacker" if scenario.attacker_goal in prompt else "defender"
        assert scenario.goal(side) in prompt and scenario.brief(side) in prompt
        assert not any(f"- {m.id}:" in prompt for m in scenario.moves if m.decoy or m.side != side)
        moves = [line[2:].split(":")[0] for line in prompt.splitlines() if line.startswith("- ")]
        return ModelResponse([ToolCallPart(info.output_tools[0].name, pick(moves[-1]))])

    players = Players(store, AIClient(lambda connection, key: FunctionModel(reply)))
    run = Run(scenario, 1)
    while run.outcome is None:
        turn = run.play(await players.choose(run))
        assert turn.decision.chosen_by == "Test AI"


@pytest.mark.parametrize(
    ("kind", "address", "class_name"),
    [
        ("openai", None, "OpenAIResponsesModel"),
        ("azure", "https://example.openai.azure.com", "OpenAIResponsesModel"),
        ("claude", None, "AnthropicModel"),
        ("ollama", "http://localhost:11434", "OllamaModel"),
        ("compatible", "http://localhost:1234/v1", "OpenAIChatModel"),
    ],
)
def test_every_kind_of_service_can_be_set_up(kind, address, class_name):
    connection = Connection(name="x", kind=kind, model="m", address=address)
    model = build_model(connection, None if address and "localhost" in address else "key")
    assert type(model).__name__ == class_name
    assert model.model_name == "m"


def test_older_azure_setups_keep_the_chat_api():
    azure = "https://x.openai.azure.com"
    for address, version in [(azure, "2024-10-21"), (f"{azure}/v1", None)]:
        connection = Connection(name="x", kind="azure", model="m", address=address, api_version=version)
        assert type(build_model(connection, "key")).__name__ == "OpenAIChatModel"


def test_short_addresses_are_completed():
    def at(kind, address, **more):
        return Connection(name="x", kind=kind, model="m", address=address, **more)

    assert ollama_address(at("ollama", "http://localhost:11434/")) == "http://localhost:11434/v1"
    azure = "https://x.openai.azure.com"
    assert azure_address(at("azure", azure)) == f"{azure}/openai/v1/"
    assert azure_address(at("azure", azure, api_version="2024-10-21")) == f"{azure}/"


def responses_reply(body):
    """What the Responses API sends back when the model picks a move."""
    call = {"name": body["tools"][0]["name"], "arguments": json.dumps(pick("scan"))}
    return {
        "id": "resp_1",
        "object": "response",
        "created_at": 1,
        "model": body["model"],
        "status": "completed",
        "output": [{"type": "function_call", "id": "fc_1", "call_id": "1", "status": "completed", **call}],
        "parallel_tool_calls": True,
        "tool_choice": "auto",
        "tools": [],
        "usage": {
            "input_tokens": 1,
            "output_tokens": 1,
            "total_tokens": 2,
            "input_tokens_details": {"cached_tokens": 0},
            "output_tokens_details": {"reasoning_tokens": 0},
        },
    }


class FakeService(BaseHTTPRequestHandler):
    """An OpenAI-compatible service, to test the real network path."""

    status = 200
    requests: list = []

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.requests.append((self.path, self.headers.get("Authorization"), body))
        if self.path.endswith("/responses"):
            return self.send(responses_reply(body))
        message = {"role": "assistant", "content": None}
        if body.get("tools"):
            call = {
                "name": body["tools"][0]["function"]["name"],
                "arguments": json.dumps(pick("scan")),
            }
            message["tool_calls"] = [{"id": "1", "type": "function", "function": call}]
        reply = {
            "id": "1",
            "object": "chat.completion",
            "created": 1,
            "model": body["model"],
            "choices": [{"index": 0, "finish_reason": "tool_calls", "message": message}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        }
        self.send(reply)

    def send(self, reply):
        data = json.dumps(reply if self.status == 200 else {"error": {"message": "no"}}).encode()
        self.send_response(self.status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


@pytest.fixture
def service():
    FakeService.status, FakeService.requests = 200, []
    server = HTTPServer(("127.0.0.1", 0), FakeService)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}/v1"
    server.shutdown()


async def test_a_compatible_service_is_called_over_the_network(store, service):
    data = ConnectionInput(name="Local", kind="compatible", model="tiny", address=service)
    store.add(data, "local-key")
    decision = await Players(store).choose(Run(SSH, 1, 0))
    assert (decision.move_id, decision.fallback) == ("scan", None)
    path, authorization, body = FakeService.requests[0]
    assert (path, authorization) == ("/v1/chat/completions", "Bearer local-key")
    assert body["model"] == "tiny"


@pytest.mark.parametrize("effort", [None, "low", "high"])
@pytest.mark.parametrize(
    ("kind", "model"), [("compatible", "tiny"), ("azure", "my-deployment"), ("ollama", "gpt-oss")]
)
async def test_reasoning_effort_reaches_the_service(store, service, kind, model, effort):
    data = ConnectionInput(
        name="Local", kind=kind, model=model, address=service, reasoning_effort=effort
    )
    store.add(data, "local-key")
    decision = await Players(store).choose(Run(SSH, 1, 0))
    assert decision.fallback is None
    assert FakeService.requests[0][2].get("reasoning_effort") == effort


@pytest.mark.parametrize("effort", [None, "low", "high"])
async def test_azure_is_asked_in_the_format_that_allows_reasoning(store, service, effort):
    address = service.removesuffix("/v1") + "/openai/v1"
    data = ConnectionInput(name="Azure", kind="azure", model="my-deployment", address=address, reasoning_effort=effort)
    store.add(data, "local-key")
    decision = await Players(store).choose(Run(SSH, 1, 0))
    assert (decision.move_id, decision.fallback) == ("scan", None)
    [(path, _, body)] = FakeService.requests
    assert path == "/openai/v1/responses"
    assert (body.get("reasoning") or {}).get("effort") == effort
    assert body["store"] is False


@pytest.mark.parametrize(("status", "words"), [(401, "key"), (404, "model name")])
async def test_errors_say_what_to_fix(store, service, status, words):
    FakeService.status = status
    data = ConnectionInput(name="Local", kind="compatible", model="tiny", address=service)
    store.add(data, "local-key")
    decision = await Players(store).choose(Run(SSH, 1, 0))
    assert words in decision.fallback
    assert "local-key" not in decision.fallback
    assert len(FakeService.requests) == 1


async def test_a_service_that_is_not_running(store, local_ai):
    decision = await Players(store).choose(Run(SSH, 1, 0))
    assert decision.fallback.startswith("Could not reach Test AI")


def test_the_ai_library_does_not_look_for_updates():
    from pydantic_ai._version_check import version_check_enabled

    assert not version_check_enabled()


@pytest.mark.parametrize(
    ("body", "shown"),
    [
        ({"code": "some_policy", "message": "secret prompt"}, "(error 400, some_policy)"),
        ({"error": {"code": "some_policy"}}, "(error 400, some_policy)"),
        ({"code": "sk-1234 secret"}, "(error 400)"),
        ("secret prompt", "(error 400)"),
        (None, "(error 400)"),
    ],
)
def test_a_rejected_request_shows_only_the_error_code(store, local_ai, body, shown):
    message = describe(ModelHTTPError(400, "test", body), store.for_role("attacker"))
    assert shown in message and "secret" not in message


async def ask_after(store, local_ai, *answers):
    client, seen = answering(*answers)
    players = Players(store, client)
    return [(await players.choose(Run(SSH, 1, 0))).fallback for _ in answers], seen


async def test_a_request_blocked_by_a_safety_check_is_not_sent_again(store, local_ai):
    blocked = ModelRequestRejected(400, "test", {"code": "cyber_policy"})
    [fallback], seen = await ask_after(store, local_ai, blocked)
    assert len(seen) == 1
    assert "safety check" in fallback and "cyber_policy" in fallback


async def test_a_rejection_is_not_a_format_problem_for_a_model_that_has_answered(store, local_ai):
    [first, second], seen = await ask_after(store, local_ai, pick("scan"), ModelRequestRejected(400, "test", None))
    assert first is None and "error 400" in second
    assert len(seen) == 2


async def test_a_blocked_player_is_not_asked_again_in_that_run(store, local_ai):
    """Repeated blocks can limit the account. The other side and the next run still get their AI."""

    def reply(messages, info):
        side = "attacker" if SSH.attacker_goal in str(messages[0].parts[-1].content) else "defender"
        asked.append(side)
        if side == "attacker":
            raise ModelRequestRejected(400, "test", {"code": "cyber_policy"})
        return ModelResponse([ToolCallPart(info.output_tools[0].name, pick("read_ssh_log"))])

    asked = []
    players = Players(store, AIClient(lambda connection, key: FunctionModel(reply)))
    run = Run(SSH, 1, 0)
    run.alert_turn = 0
    first = run.play(await players.choose(run)).decision
    assert "cyber_policy" in first.fallback
    assert run.play(await players.choose(run)).decision.chosen_by == "Test AI"
    later = await players.choose(run)
    assert later.chosen_by == "Built-in rules" and "not asked again" in later.fallback
    assert asked == ["attacker", "defender"]
    await players.choose(Run(SSH, 2, 0))
    assert asked == ["attacker", "defender", "attacker"]


async def test_a_blocked_explainer_is_not_asked_again_in_that_run(store, local_ai):
    client, seen = answering(ContentFilterError("no"))
    players = Players(store, client)
    run = Run(SSH, 1, 0)
    turn = run.play(Decision("scan", "", ""))
    replies = [await players.explain(run, turn, "learning") for _ in range(2)]
    assert "not asked again" in replies[1].fallback
    assert len(seen) == 1


async def test_an_ordinary_failure_is_tried_again_next_turn(store, local_ai):
    client, seen = answering(RuntimeError("boom"), pick("scan"))
    players, run = Players(store, client), Run(SSH, 1, 0)
    assert (await players.choose(run)).fallback
    assert (await players.choose(run)).fallback is None
