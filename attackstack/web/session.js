import { api } from "./api.js";

/** The run on screen. It is not saved, so closing or reloading the page ends it. */
export const session = {
  run: null,
  /**
   * What was chosen on the start screen. `source` is new, standard or own, and `own` is the id of one of the user's
   * scenarios. `mode` is automatic, choice or manual.
   */
  setup: { scenario: null, source: "new", own: null, mode: "automatic", side: "defender", showOpponent: false },
  /** The user's scenario on the builder page: its id, or "new". */
  editing: "new",
  /** The attack that a new scenario starts with. */
  newAttack: null,
  /** Unsaved changes by scenario, so that visiting another page does not lose them. */
  drafts: new Map(),
};

/** Write another scenario for this attack. `by` says who wrote it, or why the chosen AI did not. */
export async function newScenario(attack) {
  const { scenario, written_by, fallback } = await api("POST", `/scenarios/${attack}/new`);
  return { scenario, by: { written_by, fallback } };
}

/** Get one of the user's own scenarios ready to play. */
export async function ownScenario(id) {
  const { scenario, written_by, fallback } = await api("POST", `/custom/${id}/play`);
  return { scenario, by: { written_by, fallback } };
}

/** `by` comes from newScenario. The standard scenarios have none. */
export async function startRun(scenario, by = null) {
  const { mode, side, showOpponent } = session.setup;
  const { id, state } = await api("POST", "/runs", {
    scenario: scenario.id,
    mode,
    side: mode === "automatic" ? null : side,
    show_opponent: showOpponent,
  });
  session.run = {
    id,
    scenario,
    by,
    mode,
    /** The side the user plays, or null when they watch. */
    side: mode === "automatic" ? null : side,
    /** The side whose moves are secret until the run ends, if any. */
    secret: mode === "automatic" || showOpponent ? null : side === "attacker" ? "defender" : "attacker",
    state,
    players: null,
    turns: [],
    results: null,
    explanations: new Map(),
  };
}

/** Run the clock to the next result. `move` is what the user starts now, as { move } or { command }. */
export async function playTurn(run, move) {
  const { turn, reply, state, results, turns } = await api("POST", `/runs/${run.id}/turn`, move);
  if (turn) run.turns.push(turn);
  // The other side's moves are revealed when the run ends.
  let renumber = (number) => number;
  if (turns) {
    // Turns that the user did not know of can come before theirs, so theirs can get new numbers.
    const known = run.turns;
    const own = turns.filter((t) => t.side === run.side);
    const before = (number) => known.slice(0, number).filter((t) => t.side === run.side).length;
    renumber = (number) => (known[number - 1].side === run.side ? own[before(number) - 1].number : number);
    if (turns.length !== known.length) run.explanations.clear();
    run.turns = turns;
  }
  run.state = state;
  run.results = results;
  return { turn, reply, renumber };
}

export const getHint = (run) => api("POST", `/runs/${run.id}/hint`);

export function explanation(run, number, level) {
  const key = `${number}/${level}`;
  if (!run.explanations.has(key)) {
    const request = api("POST", `/runs/${run.id}/turns/${number}/explanation?level=${level}`);
    run.explanations.set(key, request);
    const forget = () => run.explanations.delete(key);
    // After a failure, ask again next time: the service may be back.
    request.then((reply) => reply.fallback && forget(), forget);
  }
  return run.explanations.get(key);
}
