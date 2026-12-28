import { api, level } from "../api.js";
import { choice, field, h, select, topbar } from "../dom.js";
import { path } from "../path.js";
import { playerName, rolePicker } from "../players.js";
import { session, startRun } from "../session.js";

export async function startScreen() {
  const [scenarios, settings] = await Promise.all([api("GET", "/scenarios"), api("GET", "/settings")]);
  let scenario = scenarios[0];

  const problem = h("p", { class: "notice", role: "alert", hidden: true });
  const showProblem = (message) => {
    problem.textContent = message;
    problem.hidden = !message;
  };

  const summary = h("p", {});
  const goals = { attacker: h("p", { class: "goal" }), defender: h("p", { class: "goal" }) };
  const stages = h("div", {});
  const describe = () => {
    summary.textContent = scenario.summary;
    goals.attacker.textContent = scenario.attacker_goal;
    goals.defender.textContent = scenario.defender_goal;
    stages.replaceChildren(path(scenario.stages));
  };
  describe();

  const corner = (side, title) =>
    h(
      "section",
      { class: `corner ${side}` },
      h("h2", {}, title),
      goals[side],
      field("Played by", rolePicker(settings, side, showProblem)),
    );

  const start = h(
    "button",
    {
      class: "button main",
      onclick: async () => {
        start.disabled = true;
        try {
          await startRun(scenario);
          session.run.players = {
            attacker: playerName(settings, "attacker"),
            defender: playerName(settings, "defender"),
            explainer: playerName(settings, "explainer"),
          };
          location.hash = "#/run";
        } catch (error) {
          showProblem(error.message);
          start.disabled = false;
        }
      },
    },
    "Start the attack",
  );

  const element = h(
    "div",
    { class: "page" },
    topbar(h("a", { href: "#/ai" }, "AI settings")),
    h(
      "main",
      { class: "start" },
      h(
        "div",
        { class: "intro" },
        h("h1", {}, "Watch a cyberattack from both sides"),
        summary,
        h("p", { class: "soft small" }, "Both machines are simulated. Nothing on your computer or network is touched."),
      ),
      h("div", { class: "versus" }, corner("attacker", "Attacker"), corner("defender", "Defender")),
      h(
        "section",
        { class: "section" },
        h("h2", {}, "What the attacker has to get through"),
        stages,
      ),
      problem,
      settings.file_problem &&
        h("p", { class: "notice" }, "Your AI settings file has a mistake, so it was not used. ", h("a", { href: "#/ai" }, "See what to fix")),
      h(
        "div",
        { class: "setup" },
        field(
          "Attack",
          select(
            scenarios.map((s) => [s.id, s.name]),
            scenario.id,
            (id) => {
              scenario = scenarios.find((s) => s.id === id);
              describe();
            },
          ),
        ),
        h(
          "div",
          { class: "field" },
          h("span", { "aria-hidden": "true" }, h("strong", {}, "Explanations")),
          choice("Explanations", level.options, level.get(), level.set),
        ),
        start,
      ),
      settings.connections.length === 0 &&
        h(
          "p",
          { class: "soft" },
          "The built-in rules play both sides until you add an AI service. ",
          h("a", { href: "#/ai" }, "Add an AI service"),
        ),
    ),
  );
  return { element };
}
