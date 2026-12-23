import { h, svg } from "./dom.js";

/** The stages from the first scan to the attacker's prize, and who holds each one. */
export function path(stages, state) {
  return h(
    "ol",
    { class: "path", vars: { "--stages": stages.length } },
    stages.map((stage, index) => {
      const weakness = state?.vulnerabilities.find((v) => v.stage === stage.id);
      const reached = state != null && index <= state.stage_index;
      const fixed = Boolean(weakness?.fixed);
      const passed = state != null && index < state.stage_index;
      return h(
        "li",
        { class: [reached && "reached", fixed && "fixed", passed && "passed"].filter(Boolean).join(" ") },
        marker(reached, fixed),
        h("span", { class: "name" }, stage.name),
        h("span", { class: "state" }, describe(weakness, reached, fixed)),
      );
    }),
  );
}

function describe(weakness, reached, fixed) {
  if (!weakness || (!reached && !fixed)) return "";
  if (fixed) return `${weakness.name}, ${reached ? "used, now fixed" : "fixed in time"}`;
  return `${weakness.name}, used`;
}

/** A filled circle means the attacker got here. A square with a tick means it is fixed. */
function marker(reached, fixed) {
  const shape = fixed
    ? [
        svg("rect", { x: 2, y: 2, width: 20, height: 20, rx: 4 }),
        svg("path", { d: "M7 12.5l3.5 3.5L17 9" }),
      ]
    : [
        svg("circle", { cx: 12, cy: 12, r: 10 }),
        ...(reached ? [svg("path", { d: "M10 8l4 4-4 4" })] : []),
      ];
  return svg("svg", { class: "marker", viewBox: "0 0 24 24", "aria-hidden": "true" }, ...shape);
}
