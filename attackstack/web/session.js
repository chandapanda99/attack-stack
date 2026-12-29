import { api } from "./api.js";

/** The run on screen. It is not saved, so closing or reloading the page ends it. */
export const session = {
  run: null,
  /** What was chosen on the start screen. `mode` is automatic, choice or manual. */
  setup: { scenario: null, mode: "automatic", side: "defender", showOpponent: false },
};

export async function startRun(scenario) {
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
