import { ApiError, api, level } from "../api.js";
import { announce, choice, field, h, select, topbar } from "../dom.js";
import { path } from "../path.js";
import { playerName, rolePicker } from "../players.js";
import { newScenario, ownScenario, session, startRun } from "../session.js";

export async function startScreen() {
  const [scenarios, settings, custom] = await Promise.all([
    api("GET", "/scenarios"),
    api("GET", "/settings"),
    api("GET", "/custom"),
  ]);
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
  const extra = h("p", { class: "soft small" });
  const own = () => custom.scenarios.filter((s) => s.attack === scenario.id);
  const chosen = () => own().find((s) => s.id === setup.own) ?? own()[0];
  const ownField = h("div", {});
  const describe = () => {
    // The user's own scenario has its own people, goals and steps.
    const about = (scenario.can_vary && setup.source === "own" && chosen()?.preview) || scenario;
    summary.textContent = about.summary;
    goals.attacker.textContent = about.attacker_goal;
    goals.defender.textContent = about.defender_goal;
    stages.replaceChildren(path(about.stages));
    scenarioField.hidden = !scenario.can_vary;
    ownField.hidden = !scenario.can_vary || setup.source !== "own";
    ownField.replaceChildren(
      chosen()
        ? field(
            "Your scenario",
            select(
              own().map((s) => [s.id, s.organization]),
              chosen().id,
              (id) => {
                setup.own = id;
                describe();
              },
            ),
          )
        : h("p", {}, "You have none for this attack yet. ", h("a", { href: "#/scenario", onclick: startNew }, "Create a scenario")),
    );
    extra.hidden = !scenario.can_vary || setup.source === "standard" || (setup.source === "own" && !chosen());
    extra.textContent =
      setup.source === "own" && chosen()
        ? `${chosen().organization}: ${chosen().story}`
        : "A new scenario adds two more obstacles, and has its own organization, names and protections.";
  };

  /** Open the builder on this attack, unless a new scenario is already half done. */
  function startNew() {
    session.editing = "new";
    if (!session.drafts.has("new")) session.newAttack = scenario.id;
  }

  const players = { attacker: h("div", {}), defender: h("div", {}) };
  const choiceField = (label, options, value, onchange) =>
    h("div", { class: "field" }, h("strong", { "aria-hidden": "true" }, label), choice(label, options, value, onchange));
  const scenarioField = choiceField(
    "Scenario",
    [
      ["new", "New each time"],
      ["standard", "Standard"],
      ["own", "My own"],
    ],
    setup.source,
    (value) => {
      setup.source = value;
      describe();
    },
  );
  describe();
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
      h("div", { class: "corner-heading" }, h("h2", {}, title), players[side]),
      goals[side],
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
        showProblem("");
        try {
          if (setup.source !== "standard" && scenario.can_vary) {
            const mine = setup.source === "own" ? chosen() : null;
            if (setup.source === "own" && !mine) {
              throw new ApiError("Create a scenario for this attack first, or choose New each time or Standard.");
            }
            start.textContent = mine ? "Preparing your scenario…" : "Writing a new scenario…";
            announce(start.textContent);
            const { scenario: written, by } = await (mine ? ownScenario(mine.id) : newScenario(scenario.id));
            // The user went to another page in the meantime.
            if (!start.isConnected) return;
            await startRun(written, by);
          } else {
            await startRun(scenario);
          }
          session.run.players = {
            attacker: session.run.side === "attacker" ? "you" : playerName(settings, "attacker"),
            defender: session.run.side === "defender" ? "you" : playerName(settings, "defender"),
            explainer: playerName(settings, "explainer"),
          };
          location.hash = "#/run";
        } catch (error) {
          showProblem(error.message);
          start.disabled = false;
          start.textContent = "Start the attack";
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
    topbar(h("nav", { class: "links" }, h("a", { href: "#/scenarios" }, "Your scenarios"), h("a", { href: "#/ai" }, "AI settings"))),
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
        scenarioField,
        ownField,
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
      h(
        "section",
        { class: "section" },
        h("h2", {}, "What the attacker has to get through"),
        stages,
        extra,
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
