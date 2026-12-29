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
    state,
    players: null,
    turns: [],
    results: null,
    explanations: new Map(),
  };
}

/** Play one turn. `move` is the user's own, as { move } or { command }. */
export async function playTurn(run, move) {
  const { turn, reply, state, results, turns } = await api("POST", `/runs/${run.id}/turn`, move);
  if (turn) run.turns.push(turn);
  // The other side's moves are revealed when the run ends.
  let shift = 0;
  if (turns) {
    // A defender sees the attacker's opening as one move until now, so later turns can get new numbers.
    shift = turns.length - run.turns.length;
    if (shift) run.explanations.clear();
    run.turns = turns;
  }
  run.state = state;
  run.results = results;
  return { turn, reply, shift };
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
