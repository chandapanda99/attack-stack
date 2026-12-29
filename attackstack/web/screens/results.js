import { announce, download, duration, h, spokenDuration, topbar } from "../dom.js";
import { path } from "../path.js";
import { newScenario, session, startRun } from "../session.js";
import { turnFacts } from "../turn.js";
import { VERDICT } from "../verdict.js";
import { startScreen } from "./start.js";

export async function resultsScreen() {
  const run = session.run;
  if (!run?.results) return startScreen();
  const { results, state, scenario } = run;
  const verdict = VERDICT[results.outcome];

  const problem = h("p", { class: "notice", role: "alert", hidden: true });
  const again = h("button", { class: "button main", onclick: () => play(async () => ({ scenario, by: run.by })) }, "Play again");
  const another = h("button", { class: "button", onclick: writeAnother }, "Play a new scenario");
  another.hidden = !scenario.can_vary;

  async function writeAnother() {
    another.textContent = "Writing a new scenario…";
    announce(another.textContent);
    await play(() => newScenario(scenario.base));
    another.textContent = "Play a new scenario";
  }

  async function play(choose) {
    again.disabled = another.disabled = true;
    problem.hidden = true;
    try {
      const { players } = run;
      const next = await choose();
      // The user went to another page in the meantime.
      if (!again.isConnected) return;
      Object.assign(session.setup, { mode: run.mode, side: run.side ?? session.setup.side });
      await startRun(next.scenario, next.by);
      session.run.players = players;
      location.hash = "#/run";
    } catch (error) {
      problem.textContent = error.message;
      problem.hidden = false;
      again.disabled = another.disabled = false;
    }
  }

  const element = h(
    "div",
    { class: "page" },
    topbar(h("a", { href: "#/run" }, "Back to the terminals")),
    h(
      "main",
      { class: "results" },
      h(
        "div",
        { class: `verdict ${verdict.side}` },
        h("h1", {}, verdict.title),
        h("p", {}, verdict.text),
        h(
          "div",
          { class: "actions" },
          again,
          another,
          h("a", { class: "button", href: "#/" }, "Change the setup"),
          h("button", { class: "button", onclick: () => downloadHistory(run) }, "Download the command history"),
        ),
        problem,
      ),
      h("section", { class: "section" }, h("h2", {}, "How far the attacker got"), path(scenario.stages, state)),
      h("section", { class: "section" }, h("h2", {}, "The run in figures"), figures(results, scenario)),
      results.review?.length > 0 && h("section", { class: "section" }, h("h2", {}, "Your choices"), ...choices(results.review)),
      h("section", { class: "section" }, h("h2", {}, "Weaknesses"), weaknesses(state)),
      h("section", { class: "section" }, h("h2", {}, "Attacks tried"), attacks(results)),
      h("section", { class: "section" }, h("h2", {}, "Every move"), review(run)),
    ),
  );
  return { element };
}

function figures(results, scenario) {
  const last = scenario.stages[results.stage_index]?.name ?? "None";
  const contained =
    results.time_to_contain == null
      ? "Not contained"
      : results.time_to_contain === 0
        ? "At once"
        : spokenDuration(results.time_to_contain);
  const figure = (name, value) => h("div", {}, h("dt", {}, name), h("dd", {}, value));
  return h(
    "dl",
    { class: "figures" },
    figure("Time until the attack was noticed", results.time_to_detect == null ? "Never noticed" : spokenDuration(results.time_to_detect)),
    figure("Time from noticing to locking out", contained),
    figure("Last stage reached", last),
    figure("Attacks that worked", `${results.attacks_worked} of ${results.attacks_tried}`),
    figure("Defender actions", results.defender_actions),
    figure("Length of the attack", spokenDuration(results.seconds)),
  );
}

function table(headings, rows) {
  return h(
    "div",
    { class: "table-frame", tabindex: "0" },
    h(
      "table",
      {},
      h("thead", {}, h("tr", {}, headings.map((text) => h("th", { scope: "col" }, text)))),
      h("tbody", {}, rows),
    ),
  );
}

/** The user's moves beside stronger ones. */
function choices(moves) {
  const strong = moves.filter((move) => !move.better).length;
  return [
    h(
      "p",
      {},
      `${strong} of your ${moves.length} moves were strong. `,
      "To judge a move, the app played on from it many times with the built-in rules on both sides. That is hindsight, so a weaker move may still have looked sensible.",
    ),
    table(
      ["Turn", "Your move", "Stronger move"],
      moves.map((move) =>
        h(
          "tr",
          {},
          h("td", { class: "number" }, move.turn),
          h("td", {}, h("strong", {}, move.title), h("br"), move.better ? move.lesson : move.summary),
          move.better
            ? h("td", {}, h("strong", {}, move.better.title), h("br"), move.better.lesson)
            : h("td", {}, "Yours was a strong choice"),
        ),
      ),
    ),
  ];
}

function weaknesses(state) {
  return table(
    ["Weakness", "Attacker", "Now"],
    state.vulnerabilities.map((v) =>
      h(
        "tr",
        {},
        h("td", {}, h("strong", {}, v.name), h("br"), v.detail),
        h("td", { class: v.exploited && "lost" }, v.exploited ? "Used it" : "Did not use it"),
        h("td", { class: v.fixed && "held" }, v.fixed ? "Fixed" : "Still open"),
      ),
    ),
  );
}

function attacks(results) {
  return table(
    ["Turn", "Attack", "Kind of attack", "Result"],
    results.attacks.map((attack) =>
      h(
        "tr",
        {},
        h("td", { class: "number" }, attack.turn),
        h("td", {}, h("strong", {}, attack.title), h("br"), attack.summary),
        h(
          "td",
          {},
          attack.technique.kind,
          h("br"),
          h("a", { href: attack.technique.url, target: "_blank", rel: "noreferrer" }, attack.technique.id),
        ),
        h("td", { class: attack.worked ? "lost" : "held" }, attack.worked ? "Worked" : "Failed"),
      ),
    ),
  );
}

function review(run) {
  return h(
    "ol",
    { class: "review table-frame" },
    run.turns.map((turn) =>
      h(
        "li",
        {},
        h(
          "details",
          {},
          h(
            "summary",
            {},
            h("span", { class: `who ${turn.side}` }, turn.side === "attacker" ? "Attacker" : "Defender"),
            h("span", { class: "what" }, h("strong", {}, turn.title), `. ${turn.summary}`),
          ),
          h(
            "div",
            { class: "body" },
            turnFacts(turn, run),
            turn.reason && h("p", {}, h("strong", {}, "Why: "), turn.reason),
            h("pre", {}, transcript(turn)),
          ),
        ),
      ),
    ),
  );
}

function transcript(turn) {
  return turn.commands
    .map((c) => [`${c.prompt} ${c.text}`, c.output].filter(Boolean).join("\n"))
    .join("\n");
}

function downloadHistory(run) {
  const lines = [
    `Attack Stack: ${run.scenario.name}`,
    VERDICT[run.results.outcome].title,
    "Both machines were simulated.",
  ];
  for (const turn of run.turns) {
    lines.push("", `Turn ${turn.number}, ${turn.side}, ${duration(turn.clock)}: ${turn.title}`);
    lines.push(transcript(turn), `Result: ${turn.summary}`);
  }
  download("attack-stack-commands.txt", lines.join("\n") + "\n");
}
