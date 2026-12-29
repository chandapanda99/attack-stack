"""HTTP API and web page. It listens on this computer only."""

from __future__ import annotations

import asyncio
import random
from collections import OrderedDict
from pathlib import Path
from typing import Any, Literal, Self
from uuid import uuid4

from fastapi import APIRouter, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, SecretStr, model_validator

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
from ..ai.writer import Writer
from ..engine import coach
from ..engine.game import Decision, Run, Turn, technique_dict
from ..engine.scenario import Scenario
from ..engine.world import Side
from ..scenarios import SCENARIOS
from ..variations import VARIATIONS, Picks, odds, parts
from ..variations.custom import BadFile, CustomScenario, Library, NotReady, as_file
from ..variations.kit import MAX_PHRASE, STORY_LENGTH

WEB = Path(__file__).resolve().parent.parent / "web"
APP_HEADER = "x-attack-stack"
RUNS_KEPT = 20
NEW_SCENARIOS_KEPT = 20


Mode = Literal["automatic", "choice", "manual"]


class StartRun(BaseModel):
    scenario: str
    seed: int | None = None
    mode: Mode = "automatic"
    # The side the user plays, in every mode but automatic.
    side: Side | None = None
    show_opponent: bool = False

    @model_validator(mode="after")
    def _check_side(self) -> Self:
        if self.mode == "automatic":
            self.side = None
        elif self.side is None:
            raise ValueError("Choose a side to play...")
        return self


class Play(BaseModel):
    """The user's own move. Empty when an agent is to move."""

    move: str | None = None
    command: str | None = Field(default=None, max_length=1000)


class SaveConnection(ConnectionInput):
    key: SecretStr | None = None

    def split(self) -> tuple[ConnectionInput, str | None]:
        key = self.key.get_secret_value().strip() if self.key else ""
        return ConnectionInput(**self.model_dump(exclude={"key"})), key or None


class SaveRoles(BaseModel):
    roles: dict[Role, str | None]


class Describe(BaseModel):
    description: str = Field(min_length=3, max_length=300)


class Mix(BaseModel):
    attack: str
    obstacles: list[str] = Field(default=[], max_length=40)
    guardrails: list[str] = Field(default=[], max_length=40)


class LiveRun:
    """A run in progress. It lives in memory and is gone when the app closes"""

    def __init__(self, run: Run, mode: Mode = "automatic", side: Side | None = None, show_opponent: bool = False) -> None:
        self.run = run
        self.mode = mode
        self.side = side
        self.hides_opponent = side is not None and not show_opponent
        # For the user's next move: how good each one is, and which ones to offer.
        self.ratings: dict[str, float] = {}
        self.choices: list[str] = []
        self.hints_given = 0
        self.judged: list[coach.Judged] = []
        # The ratings from when the user began their move, and the command they typed for it.
        self.begun: tuple[dict[str, float], str | None] = ({}, None)
        self.lock = asyncio.Lock()
        self.explanations: dict[tuple[int, Level], ExplanationReply] = {}

    @property
    def users_turn(self) -> bool:
        return self.side is not None and self.run.outcome is None and self.run.to_move == self.side

    def shown_clock(self, clock: int) -> int:
        """The time that the user knows. A defender knows when the alert went off, and not how long the attack took before it."""
        return clock - (self.run.alert_at if self.defends_blind else 0)

    def hides(self, turn: Turn) -> bool:
        """The other side's moves stay secret until the run is over."""
        return self.hides_opponent and self.run.outcome is None and turn.side != self.side

    @property
    def defends_blind(self) -> bool:
        return self.hides_opponent and self.side == "defender" and self.run.outcome is None

    def page_turns(self) -> list[Turn]:
        """The turns the page knows of. It is not even told that the other side finished something."""
        return [t for t in self.run.turns if not self.hides(t)]

    def number(self, turn: Turn) -> int:
        return 1 + [t.number for t in self.page_turns()].index(turn.number)

    def prepare(self) -> None:
        """Rate the moves the user has now. Takes up to a second, so run it in a thread."""
        self.ratings, self.choices, self.hints_given = {}, [], 0
        if self.users_turn:
            self.ratings = coach.rate(self.run)
            if self.mode == "choice":
                self.choices = [m.id for m in coach.pick_choices(self.run, self.ratings)]

    def begin_for_user(self, body: Play) -> coach.Reply | None:
        """Start the user's move. `land` gives its result later."""
        if self.mode == "choice":
            if body.move not in self.choices:
                raise HTTPException(409, "Pick one of the moves on the screen.")
            chosen, typed = body.move, None
        else:
            if body.command is None:
                raise HTTPException(409, "Type a command first.")
            move = coach.interpret(self.run, body.command)
            if isinstance(move, coach.Reply):
                return move
            chosen, typed = move.id, " ".join(body.command.split())
        self.run.begin(Decision(chosen, "", "", chosen_by=coach.YOU))
        self.begun = self.ratings, typed
        return None

    def land(self) -> Turn | None:
        """Run the clock to the next result. Returns it if the user may see it."""
        turn = self.run.land()
        if turn is None:
            return None
        if turn.side == self.side:
            ratings, typed = self.begun
            if typed:
                coach.show_typed(turn, typed)
            self.judged.append(coach.judge(turn, ratings, self.run))
        return None if self.hides(turn) else turn

    def working(self) -> dict[Side, dict[str, Any]]:
        """What each side is busy with, as far as the user may know."""
        shown = {}
        for side, action in self.run.working.items():
            if self.hides_opponent and side != self.side:
                continue
            command = action.move.first_command(self.run.world)
            typed = self.begun[1] if side == self.side else None
            shown[side] = {
                "title": action.move.title,
                "prompt": command.prompt,
                "command": typed or command.text,
                "start": self.shown_clock(action.start),
                "usual": action.usual,
            }
        return shown

    def state(self) -> dict[str, Any]:
        """What the page may show now. It never includes what the user has yet to find out."""
        run, side = self.run, self.side
        state = run.snapshot()
        state["working"] = self.working()
        # Only an attacker can know that they have nothing left to try.
        state["attacker_out"] = run.attacker_done and side == "attacker"
        # An attacker cannot see the alerts of the machine they attack, or when somebody looks at them.
        if run.alert and (side != "attacker" or not self.hides_opponent or run.outcome):
            state["alert_at"] = self.shown_clock(run.alert_at)
            state["looked_at"] = None if run.looked_at is None else self.shown_clock(run.looked_at)
        if side is None or run.outcome is not None:
            return state
        if self.hides_opponent:
            del state["attacker_done"]
            state["clock"] = self.shown_clock(run.world.clock)
            if self.defends_blind and not run.world.harm_shows:
                state |= {"asset_safe": True, "asset_status": "No known loss"}
            if side == "defender":
                known = run.scenario.evidence(run.world)
                order = [s.id for s in run.scenario.stages]
                state["stages_reached"] = [s for s in order if s in known]
                state["stage_index"] = max((order.index(s) for s in known), default=-1)
                for weakness in state["vulnerabilities"]:
                    weakness["exploited"] = weakness["stage"] in known
            else:
                for weakness in state["vulnerabilities"]:
                    weakness["fixed"] = False
        if self.users_turn:
            state["situation"] = run.situation(side)
            state["choices"] = [{"id": id_, "title": run.scenario.move(id_).title} for id_ in self.choices]
            for shown in state["choices"]:
                shown["usual"] = run.scenario.move(shown["id"]).usual_seconds(run.world)
        return state

    def results(self) -> dict[str, Any] | None:
        if self.run.outcome is None:
            return None
        results = self.run.results()
        if self.side:
            results["review"] = [
                {
                    "turn": j.turn.number,
                    "title": j.turn.move.title,
                    "summary": j.turn.summary,
                    "lesson": j.turn.background,
                    "better": {"title": j.better.title, "lesson": j.better.lesson} if j.better else None,
                }
                for j in self.judged
            ]
        return results


def turn_dict(turn: Turn, live: LiveRun) -> dict[str, Any]:
    run = live.run
    stage = next((s.name for s in run.scenario.stages if s.id == turn.move.stage), None)
    return {
        "number": live.number(turn),
        "side": turn.side,
        "clock": live.shown_clock(turn.clock),
        "start": live.shown_clock(turn.start),
        "cut": turn.cut,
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
        # An attacker cannot see the alerts of the machine they attack.
        "alert": run.alert if turn.number == run.alert_turn and (live.side != "attacker" or run.outcome) else "",
        "exploited": turn.exploited,
        "fixed": turn.fixed,
        "reason": turn.decision.reason,
        "plan": turn.decision.plan,
        "chosen_by": turn.decision.chosen_by,
        "fallback": turn.decision.fallback,
    }


def scenario_dict(scenario: Scenario, base: str) -> dict[str, Any]:
    """`base` is the attack that this scenario belongs to."""
    return {
        "id": scenario.id,
        "base": base,
        "name": scenario.name,
        "summary": scenario.summary,
        "story": scenario.story,
        "asset": scenario.asset,
        "stages": [{"id": stage.id, "name": stage.name} for stage in scenario.stages],
        "attacker_goal": scenario.attacker_goal,
        "defender_goal": scenario.defender_goal,
        "attacker_brief": scenario.attacker_brief,
        "defender_brief": scenario.defender_brief,
        "attacker_prompt": scenario.attacker_prompt,
        "defender_prompt": scenario.defender_prompt,
        "can_vary": base in VARIATIONS,
    }


def attack_parts(scenario: Scenario) -> dict[str, Any]:
    """Everything a user can choose when they build a scenario for this attack."""
    variation = VARIATIONS[scenario.id]
    stage_of = {o.id: o.before or scenario.move(o.blocks[0]).stage for o in variation.obstacles}
    return {
        "id": scenario.id,
        "name": scenario.name,
        "summary": scenario.summary,
        "stages": [{"id": stage.id, "name": stage.name} for stage in scenario.stages],
        "words": [
            {"id": w.id, "label": w.label, "meaning": w.meaning, "usual": w.usual, "one_word": w.one_word}
            for w in variation.words
        ],
        "obstacles": [
            {"id": o.id, "label": o.label, "idea": o.idea, "stage": o.stage, "before": stage_of[o.id]}
            for o in variation.obstacles
        ],
        "guardrails": [
            {"id": g.id, "label": g.label, "idea": g.idea, "not_with": g.not_with, "never_with": g.never_with}
            for g in variation.guardrails
        ],
        "examples": [{"organization": s.organization, "story": s.story, "words": s.words} for s in variation.prepared],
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
    writer = Writer(store, players.client)
    runs: OrderedDict[str, LiveRun] = OrderedDict()
    new_scenarios: OrderedDict[str, Scenario] = OrderedDict()
    library = Library(store.path.parent / "scenarios")
    odds_lock = asyncio.Lock()
    odds_asked = 0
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

    def keep(scenario: Scenario) -> None:
        """Runs can use this scenario until many newer ones have been made."""
        new_scenarios[scenario.id] = scenario
        while len(new_scenarios) > NEW_SCENARIOS_KEPT:
            new_scenarios.popitem(last=False)

    def find_custom(custom_id: str) -> CustomScenario:
        try:
            return library.get(custom_id)
        except KeyError:
            raise HTTPException(404, "That scenario is no longer on this computer.") from None

    def custom_dict(custom_id: str, scenario: CustomScenario) -> dict[str, Any]:
        return {**scenario.model_dump(include=set(CustomScenario.model_fields)), "id": custom_id}

    @api.get("/scenarios")
    def list_scenarios() -> list[dict[str, Any]]:
        return [scenario_dict(s, s.id) for s in SCENARIOS.values()]

    @api.post("/scenarios/{scenario_id}/new", status_code=201)
    async def new_scenario(scenario_id: str) -> dict[str, Any]:
        """Write another scenario for this attack, with other names and other obstacles."""
        if scenario_id not in VARIATIONS:
            raise HTTPException(404, "There are no other scenarios for that attack.")
        written = await writer.write(SCENARIOS[scenario_id])
        keep(written.scenario)
        return {
            "scenario": scenario_dict(written.scenario, scenario_id),
            "written_by": written.written_by,
            "fallback": written.fallback,
        }

    @api.get("/builder")
    def builder() -> dict[str, Any]:
        """What the page needs to build a scenario."""
        return {
            "attacks": [attack_parts(SCENARIOS[id_]) for id_ in VARIATIONS],
            "story_length": STORY_LENGTH,
            "longest_phrase": MAX_PHRASE,
        }

    @api.post("/builder/{attack}/draft")
    async def draft(attack: str, body: Describe) -> dict[str, Any]:
        """Let an AI fill in the page from the user's description. Nothing is saved."""
        if attack not in VARIATIONS:
            raise HTTPException(404, "There are no other scenarios for that attack.")
        try:
            setting, picks, by = await writer.draft(SCENARIOS[attack], " ".join(body.description.split()))
        except AIUnavailable as problem:
            raise HTTPException(503, str(problem)) from None
        return {
            "organization": setting.organization,
            "story": setting.story,
            "words": setting.words,
            "obstacles": picks.obstacles,
            "guardrails": picks.guardrails,
            "written_by": by,
        }

    @api.post("/builder/check")
    def check_custom(body: CustomScenario) -> dict[str, str]:
        """What to change in each field that is not right yet."""
        return body.problems()

    @api.post("/builder/odds")
    async def find_odds(body: Mix) -> dict[str, Any]:
        """How often each side wins with this mix. It plays hundreds of games, so only the newest question is answered."""
        nonlocal odds_asked
        if body.attack not in VARIATIONS:
            raise HTTPException(404, "There are no other scenarios for that attack.")
        picks = Picks(tuple(body.obstacles), tuple(body.guardrails))
        try:
            parts(body.attack, picks)
        except ValueError as problem:
            raise HTTPException(422, f"{problem}.") from None
        odds_asked += 1
        mine = odds_asked
        async with odds_lock:
            if mine != odds_asked:
                raise HTTPException(409, "The scenario has changed since.")
            found = await asyncio.to_thread(odds, SCENARIOS[body.attack], picks)
        return {"attacker": round(found.attacker, 2), "favors": found.favors, "usual": VARIATIONS[body.attack].target}

    @api.get("/custom")
    def list_custom() -> dict[str, Any]:
        saved, unreadable = library.all()
        scenarios = []
        for id_, scenario in saved.items():
            preview = scenario.preview()
            about = scenario_dict(preview, scenario.attack) if preview else None
            scenarios.append(
                {
                    **custom_dict(id_, scenario),
                    "preview": about and {part: about[part] for part in ("summary", "attacker_goal", "defender_goal", "stages")},
                }
            )
        return {"scenarios": scenarios, "unreadable": unreadable}

    @api.post("/custom", status_code=201)
    def add_custom(body: CustomScenario) -> dict[str, Any]:
        return custom_dict(library.save(body), body)

    @api.post("/custom/file", status_code=201)
    def add_shared(body: dict[str, Any]) -> dict[str, Any]:
        """Save a scenario from a file that somebody shared."""
        custom_id = library.add_shared(body)
        return custom_dict(custom_id, library.get(custom_id))

    @api.get("/custom/{custom_id}/file")
    def custom_file(custom_id: str) -> dict[str, Any]:
        return as_file(find_custom(custom_id)).model_dump()

    @api.put("/custom/{custom_id}")
    def update_custom(custom_id: str, body: CustomScenario) -> dict[str, Any]:
        find_custom(custom_id)
        return custom_dict(library.save(body, custom_id), body)

    @api.delete("/custom/{custom_id}")
    def delete_custom(custom_id: str) -> dict[str, Any]:
        find_custom(custom_id)
        library.delete(custom_id)
        return list_custom()

    @api.post("/custom/{custom_id}/play", status_code=201)
    async def play_custom(custom_id: str) -> dict[str, Any]:
        """Get a saved scenario ready for a run."""
        custom = find_custom(custom_id)
        if custom.problems():
            raise HTTPException(409, "This scenario needs a change before you can play it. Edit it under Your scenarios.")
        scenario = await asyncio.to_thread(custom.build, random.Random())
        keep(scenario)
        return {"scenario": scenario_dict(scenario, custom.attack), "written_by": None, "fallback": None}

    @api.post("/runs", status_code=201)
    def start_run(body: StartRun) -> dict[str, Any]:
        scenario = SCENARIOS.get(body.scenario) or new_scenarios.get(body.scenario)
        if scenario is None:
            raise HTTPException(404, "That scenario is no longer available. Start a new one.")
        seed = random.randrange(1_000_000) if body.seed is None else body.seed
        run_id = uuid4().hex
        run = Run(scenario, seed)
        if body.side == "defender" and run.delay > scenario.fair_delay:
            run = Run(scenario, seed, scenario.fair_delay)
        live = LiveRun(run, body.mode, body.side, body.show_opponent)
        live.prepare()
        runs[run_id] = live
        while len(runs) > RUNS_KEPT:
            runs.popitem(last=False)
        return {"id": run_id, "seed": seed, "state": live.state()}

    @api.post("/runs/{run_id}/turn")
    async def next_turn(run_id: str, body: Play | None = None) -> dict[str, Any]:
        """Start the user's own move when they are free, and run the clock to the next result."""
        live = find_run(run_id)
        async with live.lock:
            run = live.run
            if run.outcome is not None:
                raise HTTPException(409, "This run has already finished.")
            if live.users_turn:
                note = live.begin_for_user(body or Play())
                if note:
                    return {"turn": None, "reply": {"output": note.output, "note": note.note}, "state": live.state(), "results": None}
            elif body and (body.move is not None or body.command is not None):
                raise HTTPException(409, "You are still busy with your last move.")
            turn = await next_result(live)
            await asyncio.to_thread(live.prepare)
            reply = {"turn": turn and turn_dict(turn, live), "reply": None, "state": live.state(), "results": live.results()}
            if live.side and run.outcome:
                # Now the other side's moves can be shown too.
                reply["turns"] = [turn_dict(t, live) for t in run.turns]
            return reply

    async def next_result(live: LiveRun) -> Turn | None:
        """Run the clock until there is a result to show, and everybody who can has begun something new.

        It stops earlier, without a result, when the user is free to choose. How long an AI thinks makes no difference to
        the clock.
        """
        run, shown = live.run, None
        while run.outcome is None and not live.users_turn:
            if run.to_move:
                run.begin(await players.choose(run))
            elif shown and not live.defends_blind:
                break
            else:
                # A defender must not notice that what they did just cut the attacker off, so that is settled first.
                shown = live.land() or shown
                if live.side == "attacker" and run.attacker_done:
                    # The user has nothing left to try, so show how the clock runs while the defender cleans up.
                    break
        return shown

    @api.post("/runs/{run_id}/hint")
    async def hint(run_id: str) -> dict[str, Any]:
        live = find_run(run_id)
        async with live.lock:
            if live.mode != "manual" or not live.users_turn:
                raise HTTPException(409, "Hints are for your own turn in manual mode.")
            live.hints_given = min(live.hints_given + 1, 2)
            return coach.hint(live.run, live.hints_given)

    @api.post("/runs/{run_id}/turns/{number}/explanation")
    async def explain(run_id: str, number: int, level: Level = "learning") -> ExplanationReply:
        live = find_run(run_id)
        turns = live.page_turns()
        if not 1 <= number <= len(turns):
            raise HTTPException(404, "That turn has not happened.")
        number = turns[number - 1].number
        if live.hides(live.run.turns[number - 1]):
            raise HTTPException(409, "You will see this move when the run ends.")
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

    @app.exception_handler(NotReady)
    async def not_ready(_: Request, problem: NotReady) -> JSONResponse:
        return JSONResponse({"detail": str(problem), "fields": problem.fields}, 422)

    @app.exception_handler(BadFile)
    async def bad_file(_: Request, problem: BadFile) -> JSONResponse:
        return JSONResponse({"detail": str(problem)}, 422)

    @app.exception_handler(RequestValidationError)
    async def invalid(_: Request, problem: RequestValidationError) -> JSONResponse:
        # The default reply echoes the input, which could include a key
        first = problem.errors()[0]
        message = str(first["msg"]).removeprefix("Value error, ")
        if first["type"] != "value_error":
            message = f"Check the {str(first['loc'][-1]).replace('_', ' ')} field."
        return JSONResponse({"detail": message}, 422)

    @app.middleware("http")
    async def this_computer_only(request: Request, call_next):
        # Refuse other host names (a hostile page can point its own name at this computer)
        # & API calls without our header (which other sites are not allowed to add)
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
