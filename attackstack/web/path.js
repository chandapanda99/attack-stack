import { h, svg } from "./dom.js";

/**
 * The stages from the first scan to the attacker's prize, and who holds each one. `sure` is false when a stage that was not
 * reached may only be one that nobody has noticed.
 */
export function path(stages, state, sure = true) {
  return h(
    "ol",
    { class: "path", vars: { "--stages": stages.length } },
    stages.map((stage, index) => {
      const weakness = state?.vulnerabilities.find((v) => v.stage === stage.id);
      const reached = Boolean(state?.stages_reached.includes(stage.id));
      const fixed = Boolean(weakness?.fixed);
      const passed = state != null && index < state.stage_index;
      return h(
        "li",
        { class: [reached && "reached", fixed && "fixed", passed && "passed"].filter(Boolean).join(" ") },
        marker(reached, fixed),
        h("span", { class: "name" }, stage.name),
        h("span", { class: "state" }, describe(weakness, reached, fixed, sure)),
      );
    }),
  );
}

function describe(weakness, reached, fixed, sure) {
  if (!weakness || (!reached && !fixed)) return "";
  if (fixed) return `${weakness.name}, ${reached ? "used, now fixed" : sure ? "fixed in time" : "fixed"}`;
  return `${weakness.name}, used`;
}

/** A filled hexagon means the attacker got here. A shield with a tick means it is fixed. */
function marker(reached, fixed) {
  const shape = fixed
    ? [
        svg("path", { class: "shield", d: "M12 1.5l9 3.5v7c0 5.25-3.75 8.75-9 10.5C6.75 20.75 3 17.25 3 12V5z" }),
        svg("path", { class: "sign", d: "M7.5 12l3.25 3.25L16.5 9" }),
      ]
    : [
        svg("path", { class: "node", d: "M12 1.75l8.9 5.125v10.25L12 22.25l-8.9-5.125V6.875z" }),
        ...(reached ? [svg("path", { class: "sign", d: "M10 8l4 4-4 4" })] : []),
      ];
  return svg("svg", { class: "marker", viewBox: "0 0 24 24", "aria-hidden": "true" }, ...shape);
}
