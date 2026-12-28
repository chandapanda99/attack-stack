"""HTTP API and web page. It listens on this computer only."""

from __future__ import annotations

import asyncio
import random
from collections import OrderedDict
from pathlib import Path
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, SecretStr

from .. import __version__
from ..ai.client import AIUnavailable
from ..ai.connections import (
    Connection,
    ConnectionInput,
    Role,
    SettingsError,
    SettingsStore,
    is_loopback,
)
from ..ai.players import ExplanationReply, Level, Players
from ..ai.settings_file import FileProblem, describe_place, find_file, read_file
from ..engine.game import Run, Turn, technique_dict
from ..scenarios import SCENARIOS

WEB = Path(__file__).resolve().parent.parent / "web"
APP_HEADER = "x-attack-stack"
RUNS_KEPT = 20


class StartRun(BaseModel):
    scenario: str
    seed: int | None = None


class SaveConnection(ConnectionInput):
    key: SecretStr | None = None

    def split(self) -> tuple[ConnectionInput, str | None]:
        key = self.key.get_secret_value().strip() if self.key else ""
        return ConnectionInput(**self.model_dump(exclude={"key"})), key or None


class SaveRoles(BaseModel):
    roles: dict[Role, str | None]


class LiveRun:
    """A run in progress. It lives in memory and is gone when the app closes."""

    def __init__(self, run: Run) -> None:
        self.run = run
        self.lock = asyncio.Lock()
        self.explanations: dict[tuple[int, Level], ExplanationReply] = {}


def turn_dict(turn: Turn, run: Run) -> dict[str, Any]:
    stage = next((s.name for s in run.scenario.stages if s.id == turn.move.stage), None)
    return {
        "number": turn.number,
        "side": turn.side,
        "clock": turn.clock,
        "move": turn.move.id,
        "title": turn.move.title,
        "stage": stage,
        "technique": technique_dict(turn.move),
        "vulnerabilities": list(turn.move.vulnerabilities),
        "worked": turn.worked,
        "summary": turn.summary,
        "commands": [
            {"prompt": c.prompt, "text": c.text, "output": c.output} for c in turn.commands
        ],
        "exploited": turn.exploited,
        "fixed": turn.fixed,
        "reason": turn.decision.reason,
        "plan": turn.decision.plan,
        "chosen_by": turn.decision.chosen_by,
        "fallback": turn.decision.fallback,
    }


def open_settings() -> SettingsStore:
    path = find_file()
    if path is None:
        return SettingsStore()
    try:
        return SettingsStore(file=read_file(path))
    except FileProblem as problem:
        return SettingsStore(file_problem=f"{describe_place(path)} was not used. {problem}")


def create_app(store: SettingsStore | None = None, players: Players | None = None) -> FastAPI:
    store = store or open_settings()
    players = players or Players(store)
    runs: OrderedDict[str, LiveRun] = OrderedDict()
    api = APIRouter(prefix="/api")

    def connection_dict(connection: Connection) -> dict[str, Any]:
        """Never includes the key or what a settings file says about it."""
        shown = {
            **connection.model_dump(),
            "has_key": store.keys.get(connection.id) is not None,
            "from_file": False,
            "key_problem": None,
        }
        if store.file and connection in store.file.connections:
            # The page cannot edit these, so it does not need to know where they are.
            shown |= {
                "address": None,
                "api_version": None,
                "from_file": True,
                "key_problem": store.file.key_problems.get(connection.id),
            }
        return shown

    def settings_dict() -> dict[str, Any]:
        return {
            "connections": [connection_dict(c) for c in store.connections],
            "roles": store.roles,
            "file": store.file.place if store.file else None,
            "file_problem": store.file_problem,
            "remembers_keys": store.keys.remembers,
        }

    def find_connection(connection_id: str) -> Connection:
        try:
            return store.connection(connection_id)
        except KeyError:
            raise HTTPException(404, "That AI connection no longer exists.") from None

    def find_run(run_id: str) -> LiveRun:
        if run_id not in runs:
            raise HTTPException(404, "This run is no longer available. Start a new one.")
        return runs[run_id]

    @api.get("/scenarios")
    def list_scenarios() -> list[dict[str, Any]]:
        return [
            {
                "id": s.id,
                "name": s.name,
                "summary": s.summary,
                "asset": s.asset,
                "stages": [{"id": stage.id, "name": stage.name} for stage in s.stages],
                "attacker_goal": s.attacker_goal,
                "defender_goal": s.defender_goal,
            }
            for s in SCENARIOS.values()
        ]

    @api.post("/runs", status_code=201)
    def start_run(body: StartRun) -> dict[str, Any]:
        scenario = SCENARIOS.get(body.scenario)
        if scenario is None:
            raise HTTPException(404, "That attack does not exist.")
        seed = random.randrange(1_000_000) if body.seed is None else body.seed
        run_id = uuid4().hex
        runs[run_id] = LiveRun(Run(scenario, seed))
        while len(runs) > RUNS_KEPT:
            runs.popitem(last=False)
        return {"id": run_id, "seed": seed, "state": runs[run_id].run.snapshot()}

    @api.post("/runs/{run_id}/turn")
    async def next_turn(run_id: str) -> dict[str, Any]:
        live = find_run(run_id)
        async with live.lock:
            run = live.run
            if run.outcome is not None:
                raise HTTPException(409, "This run has already finished.")
            turn = run.play(await players.choose(run))
            return {
                "turn": turn_dict(turn, run),
                "state": run.snapshot(),
                "results": run.results() if run.outcome else None,
            }

    @api.post("/runs/{run_id}/turns/{number}/explanation")
    async def explain(run_id: str, number: int, level: Level = "learning") -> ExplanationReply:
        live = find_run(run_id)
        if not 1 <= number <= len(live.run.turns):
            raise HTTPException(404, "That turn has not happened.")
        known = live.explanations.get((number, level))
        if known is None:
            known = await players.explain(live.run, live.run.turns[number - 1], level)
            # After a failure, ask again next time: the service may be back.
            if known.fallback is None:
                live.explanations[number, level] = known
        return known

    @api.get("/settings")
    def get_settings() -> dict[str, Any]:
        return settings_dict()

    @api.post("/connections", status_code=201)
    def add_connection(body: SaveConnection) -> dict[str, Any]:
        connection = store.add(*body.split())
        return {"id": connection.id, "settings": settings_dict()}

    @api.put("/connections/{connection_id}")
    def update_connection(connection_id: str, body: SaveConnection) -> dict[str, Any]:
        find_connection(connection_id)
        store.update(connection_id, *body.split())
        return {"id": connection_id, "settings": settings_dict()}

    @api.delete("/connections/{connection_id}")
    def delete_connection(connection_id: str) -> dict[str, Any]:
        find_connection(connection_id)
        store.delete(connection_id)
        return settings_dict()

    @api.post("/connections/{connection_id}/test")
    async def test_connection(connection_id: str) -> dict[str, Any]:
        connection = find_connection(connection_id)
        try:
            decision, explanation = await players.test(connection)
        except AIUnavailable as problem:
            return {"ok": False, "message": str(problem)}
        return {
            "ok": True,
            "message": f"{connection.name} can play and explain.",
            "sample": {"reason": decision.reason, "explanation": explanation.what_happened},
        }

    @api.put("/roles")
    def save_roles(body: SaveRoles) -> dict[str, Any]:
        for connection_id in body.roles.values():
            if connection_id is not None:
                find_connection(connection_id)
        store.set_roles(body.roles)
        return settings_dict()

    app = FastAPI(title="Attack Stack", version=__version__, docs_url=None, redoc_url=None)
    app.include_router(api)
    app.mount("/", StaticFiles(directory=WEB, html=True), name="web")

    @app.exception_handler(SettingsError)
    async def settings_error(_: Request, problem: SettingsError) -> JSONResponse:
        return JSONResponse({"detail": str(problem)}, 422)

    @app.exception_handler(RequestValidationError)
    async def invalid(_: Request, problem: RequestValidationError) -> JSONResponse:
        # The default reply echoes the input, which could include a key.
        first = problem.errors()[0]
        message = str(first["msg"]).removeprefix("Value error, ")
        if first["type"] != "value_error":
            message = f"Check the {str(first['loc'][-1]).replace('_', ' ')} field."
        return JSONResponse({"detail": message}, 422)

    @app.middleware("http")
    async def this_computer_only(request: Request, call_next):
        # Refuse other host names (a hostile page can point its own name at this computer)
        # and API calls without our header (which other sites are not allowed to add).
        if not is_loopback(request.url.hostname or ""):
            return JSONResponse({"detail": "Open Attack Stack at 127.0.0.1."}, 403)
        if request.url.path.startswith("/api/") and APP_HEADER not in request.headers:
            return JSONResponse({"detail": "This address is for the Attack Stack page."}, 403)
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    return app
