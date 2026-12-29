import { duration, h } from "./dom.js";
import { RULES } from "./players.js";

/** The kind of attack, its standard name and the weaknesses involved. */
export function turnFacts(turn, run) {
  const names = new Map(run.state.vulnerabilities.map((v) => [v.id, v.name]));
  const list = (ids) => ids.map((id) => names.get(id)).join(", ");
  const failed = turn.side === "attacker" ? "Failed" : "Nothing found";
  const facts = [
    ["Result", turn.worked ? "Worked" : turn.cut ? "Cut off before it was done" : failed],
    ["When", when(turn)],
  ];
  if (turn.technique) {
    const { id, name, kind, url } = turn.technique;
    facts.push(["Kind of attack", kind]);
    facts.push([
      "Technique",
      h("a", { href: url, target: "_blank", rel: "noreferrer" }, `${name} (${id})`),
    ]);
    if (turn.vulnerabilities.length) facts.push(["Weakness", list(turn.vulnerabilities)]);
  }
  if (turn.alert) facts.push(["First alert", turn.alert]);
  if (turn.fixed.length) facts.push(["Weakness fixed", list(turn.fixed)]);
  return h(
    "dl",
    { class: "facts" },
    facts.map(([name, value]) => h("div", {}, h("dt", {}, name), h("dd", {}, value))),
  );
}

/** When a move began and ended. */
export function when(turn) {
  return `${duration(turn.start)} to ${duration(turn.clock)}`;
}

export function explanationParts(turn, { explanation, written_by, fallback }) {
  const attacking = turn.side === "attacker";
  const part = (title, text) => h("div", {}, h("h3", {}, title), h("p", {}, text));
  return [
    h(
      "div",
      { class: "explain-columns" },
      part("What happened", explanation.what_happened),
      part("Why it matters", explanation.why_it_matters),
      part(attacking ? "How to prevent it" : "How to go further", explanation.prevention),
    ),
    reasoning(turn),
    turn.fallback && problem(turn.fallback, "chose this move"),
    fallback && problem(fallback, "wrote this explanation"),
    written_by !== RULES && h("p", { class: "soft small" }, `Explanation written by ${written_by}.`),
  ].filter(Boolean);
}

function reasoning(turn) {
  if (!turn.reason) return null;
  return h(
    "p",
    { class: "reasoning" },
    h("strong", {}, `Why the ${turn.side} chose this: `),
    turn.reason,
    turn.plan && [h("strong", {}, " Plan: "), turn.plan],
  );
}

function problem(message, what) {
  return h("p", { class: "notice small" }, `${message} The built-in rules ${what} instead.`);
}
