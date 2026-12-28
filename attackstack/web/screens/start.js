import { api, level } from "../api.js";
import { choice, field, h, select, topbar } from "../dom.js";
import { path } from "../path.js";
import { playerName, rolePicker } from "../players.js";
import { session, startRun } from "../session.js";

export async function startScreen() {
  const [scenarios, settings] = await Promise.all([api("GET", "/scenarios"), api("GET", "/settings")]);
  const { setup } = session;
  let scenario = scenarios.find((s) => s.id === setup.scenario) ?? scenarios[0];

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

  const players = { attacker: h("div", {}), defender: h("div", {}) };
  const choiceField = (label, options, value, onchange) =>
    h("div", { class: "field" }, h("strong", { "aria-hidden": "true" }, label), choice(label, options, value, onchange));
  const sideField = choiceField(
    "Your side",
    [
      ["attacker", "Attacker"],
      ["defender", "Defender"],
    ],
    setup.side,
    (side) => {
      setup.side = side;
      drawPlayers();
    },
  );
  const opponentField = choiceField(
    "The other side's moves",
    [
      ["hidden", "Secret until the end"],
      ["shown", "Shown"],
    ],
    setup.showOpponent ? "shown" : "hidden",
    (value) => {
      setup.showOpponent = value === "shown";
    },
  );

  const corner = (side, title) =>
    h(
      "section",
      { class: `corner ${side}` },
      h("h2", {}, title),
      goals[side],
      players[side],
    );

  const drawPlayers = () => {
    const playing = setup.mode !== "automatic";
    for (const side of ["attacker", "defender"]) {
      players[side].replaceChildren(
        playing && setup.side === side
          ? h("p", { class: "you" }, "You play this side")
          : field("Played by", rolePicker(settings, side, showProblem)),
      );
    }
    sideField.hidden = opponentField.hidden = !playing;
  };

  const start = h(
    "button",
    {
      class: "button main",
      onclick: async () => {
        start.disabled = true;
        try {
          await startRun(scenario);
          session.run.players = {
            attacker: session.run.side === "attacker" ? "you" : playerName(settings, "attacker"),
            defender: session.run.side === "defender" ? "you" : playerName(settings, "defender"),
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

  const versus = h("div", { class: "versus" }, corner("attacker", "Attacker"), corner("defender", "Defender"));
  drawPlayers();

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
        h("h1", {}, "Watch a cyberattack, or play one side"),
        summary,
        h("p", { class: "soft small" }, "Both machines are simulated. Nothing on your computer or network is touched."),
      ),
      versus,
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
              setup.scenario = id;
              describe();
            },
          ),
        ),
        field(
          "How to play",
          select(
            [
              ["automatic", "Automatic: watch both sides"],
              ["choice", "Multiple choice: pick each move"],
              ["manual", "Manual: type each command"],
            ],
            setup.mode,
            (mode) => {
              setup.mode = mode;
              drawPlayers();
            },
          ),
        ),
        sideField,
        opponentField,
        choiceField("Explanations", level.options, level.get(), level.set),
        start,
      ),
      settings.connections.length === 0 &&
        h(
          "p",
          { class: "soft" },
          "The built-in rules play for the agents until you add an AI service. ",
          h("a", { href: "#/ai" }, "Add an AI service"),
        ),
    ),
  );
  return { element };
}
