import { api } from "./api.js";

/** The run on screen. It is not saved, so closing or reloading the page ends it. */
export const session = { run: null };

export async function startRun(scenario) {
  const { id, state } = await api("POST", "/runs", { scenario: scenario.id });
  session.run = {
    id,
    scenario,
    state,
    players: null,
    turns: [],
    results: null,
    explanations: new Map(),
  };
}

export async function playTurn(run) {
  const { turn, state, results } = await api("POST", `/runs/${run.id}/turn`);
  run.turns.push(turn);
  run.state = state;
  run.results = results;
  return turn;
}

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
