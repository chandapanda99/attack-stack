import { level } from "../api.js";
import { announce, choice, duration, h, topbar } from "../dom.js";
import { path } from "../path.js";
import { RULES } from "../players.js";
import { explanation, playTurn, session } from "../session.js";
import { explanationParts, turnFacts } from "../turn.js";
import { VERDICT } from "../verdict.js";
import { startScreen } from "./start.js";

const MANUAL = "manual";
const PAUSE_AFTER_TURN = { slow: 9000, normal: 4500, fast: 1500 };
const SIDES = { attacker: "Attacker", defender: "Defender" };

export async function runScreen() {
  const run = session.run;
  if (!run) return startScreen();

  let playing = false;
  let speed = MANUAL;
  let skipping = false;
  let busy = false;
  let gone = false;
  let timer = null;
  let selected = run.turns.length || null;
  let following = true;

  // Fixed parts

  const clock = h("p", { class: "clock" });
  const stages = h("div", {});
  const problem = h("p", { class: "notice", role: "alert", hidden: true });
  const explain = h("section", { class: "panel explain", tabindex: "0", "aria-label": "Explanation" });
  const score = h("dl", { class: "score" });
  const main = h("button", { class: "button main", onclick: togglePlaying });
  const next = h("button", { class: "button", onclick: playNext }, "Next turn");
  const skip = h("button", { class: "button wide", onclick: skipToEnd }, "Skip to the end");
  const results = h("a", { class: "button main wide", href: "#/results" }, "See the results");
  const speeds = h(
    "div",
    { class: "speed" },
    h("span", { "aria-hidden": "true" }, "Speed"),
    choice(
      "Speed",
      [
        [MANUAL, "Manual"],
        ["slow", "Slow"],
        ["normal", "Normal"],
        ["fast", "Fast"],
      ],
      speed,
      changeSpeed,
    ),
  );
  const playback = h("div", { class: "actions" }, main, next);
  const terminals = { attacker: terminal("attacker"), defender: terminal("defender") };

  const element = h(
    "main",
    { class: "run" },
    topbar(
      h("div", { class: "run-title" }, h("h1", {}, run.scenario.name), clock),
      h(
        "div",
        { class: "detail" },
        h("span", { "aria-hidden": "true" }, "Explanations"),
        choice("Explanations", level.options, level.get(), (value) => {
          level.set(value);
          renderExplanation();
        }),
      ),
    ),
    stages,
    h("div", { class: "terminals" }, terminals.attacker.element, terminals.defender.element),
    h(
      "div",
      { class: "lower" },
      explain,
      h("section", { class: "panel controls", "aria-label": "Playback" }, score, problem, playback, speeds, skip, results),
    ),
  );

  // Keep the newest commands in view when the terminals change size.
  const resized = new ResizeObserver(() => {
    if (following) for (const { screen } of Object.values(terminals)) screen.scrollTop = screen.scrollHeight;
  });
  for (const { screen } of Object.values(terminals)) resized.observe(screen);

  run.turns.forEach(addToTerminal);
  render();
  renderExplanation();
  schedule();

  // Playing

  function togglePlaying() {
    playing = !playing;
    if (playing) {
      follow();
      advance();
    } else {
      clearTimeout(timer);
      skipping = false;
    }
    render();
  }

  /** Manual waits for "Next turn". Leaving it starts the timed playback. */
  function changeSpeed(value) {
    if (value === MANUAL) {
      playing = skipping = false;
    } else if (speed === MANUAL) {
      playing = true;
      follow();
    }
    speed = value;
    render();
    schedule();
  }

  function playNext() {
    if (busy) return;
    following = true;
    advance();
  }

  function skipToEnd() {
    skipping = true;
    playing = true;
    follow();
    render();
    advance();
  }

  async function advance() {
    clearTimeout(timer);
    if (busy || gone || run.results) return;
    busy = true;
    problem.hidden = true;
    render();
    try {
      const turn = await playTurn(run);
      addToTerminal(turn);
      if (following) selected = turn.number;
      announce(`${SIDES[turn.side]}: ${turn.title}. ${turn.summary}`);
    } catch (error) {
      playing = skipping = false;
      problem.textContent = error.message;
      problem.hidden = false;
    }
    busy = false;
    if (run.results) playing = skipping = false;
    render();
    if (gone) return;
    if (skipping) return advance();
    await renderExplanation();
    schedule();
  }

  /** Wait long enough to read, then play the next turn. */
  function schedule() {
    clearTimeout(timer);
    if (playing && !busy && !gone && !run.results) {
      timer = setTimeout(advance, run.turns.length ? PAUSE_AFTER_TURN[speed] : 800);
    }
  }

  // Looking back at a turn

  function selectTurn(number) {
    selected = number;
    following = number === run.turns.length;
    if (!following) {
      playing = skipping = false;
      clearTimeout(timer);
    }
    render();
    renderExplanation();
  }

  function follow() {
    if (following) return;
    following = true;
    selected = run.turns.length;
    renderExplanation();
  }

  // Drawing

  function terminal(side) {
    const screen = h("div", { class: "screen", tabindex: "0", role: "log", "aria-live": "off", "aria-label": `${SIDES[side]} terminal` });
    const waiting = h("p", { class: "waiting" });
    screen.append(waiting);
    const player = run.players?.[side] ?? RULES;
    return {
      screen,
      waiting,
      element: h(
        "section",
        { class: `terminal ${side}` },
        h("header", {}, h("h2", {}, SIDES[side]), h("p", {}, `Played by ${player}`)),
        screen,
      ),
    };
  }

  function addToTerminal(turn) {
    const { screen, waiting } = terminals[turn.side];
    waiting.before(
      h(
        "article",
        { class: "entry", "data-turn": turn.number },
        h(
          "button",
          { onclick: () => selectTurn(turn.number) },
          h("span", {}, `Turn ${turn.number}: ${turn.title}`),
          h("span", { class: "time" }, duration(turn.clock)),
        ),
        turn.commands.map((command) => [
          h("pre", { class: "command" }, h("span", { class: "prompt" }, `${command.prompt} `), command.text),
          command.output && h("pre", {}, command.output),
        ]),
      ),
    );
    screen.scrollTop = screen.scrollHeight;
  }

  function render() {
    const { state } = run;
    clock.textContent = `Turn ${run.turns.length}, ${duration(state.clock)} on the simulated clock`;
    stages.replaceChildren(path(run.scenario.stages, state));

    for (const side of Object.keys(terminals)) {
      const { waiting, screen, element: box } = terminals[side];
      waiting.textContent = busy && state.to_move === side ? "Choosing the next move…" : "";
      if (waiting.textContent) screen.scrollTop = screen.scrollHeight;
      for (const entry of box.querySelectorAll(".entry")) {
        entry.classList.toggle("selected", Number(entry.dataset.turn) === selected);
      }
    }

    const fixed = state.vulnerabilities.filter((v) => v.fixed).length;
    score.replaceChildren(
      figure("Weaknesses fixed", `${fixed} of ${state.vulnerabilities.length}`),
      figure(run.scenario.asset, state.asset_safe ? "Safe" : "Stolen", state.asset_safe ? "held" : "lost"),
    );

    const over = Boolean(run.results);
    main.textContent = playing ? "Pause" : "Play";
    // In manual there is nothing to pause, except while it plays to the end.
    main.hidden = speed === MANUAL && !playing;
    next.classList.toggle("main", main.hidden);
    next.disabled = playing;
    // Not `disabled`, which would take the keyboard focus away after every turn.
    next.setAttribute("aria-disabled", busy);
    playback.hidden = speeds.hidden = skip.hidden = over;
    skip.disabled = skipping;
    skip.textContent = skipping ? "Playing to the end…" : "Skip to the end";
    results.hidden = !over;
  }

  function figure(name, value, tone) {
    return h("div", {}, h("dt", {}, name), h("dd", { class: tone }, value));
  }

  async function renderExplanation() {
    const turn = run.turns[selected - 1];
    if (!turn) {
      explain.replaceChildren(
        h("h2", {}, "The attacker moves first"),
        h("p", {}, "Select Next turn to play each move, or choose a speed to let the run play by itself."),
        h("p", {}, "Each move appears in a terminal above and is explained here. Select any move to read about it again."),
      );
      return;
    }
    const wanted = level.get();
    const isCurrent = () => !gone && selected === turn.number && level.get() === wanted;
    const body = h("div", { class: "explain-body" }, h("p", { class: "soft" }, "Writing the explanation…"));
    explain.className = `panel explain ${turn.side}`;
    explain.scrollTop = 0;
    explain.replaceChildren(
      ...[
        run.results && turn.number === run.turns.length && h("p", {}, h("strong", {}, VERDICT[run.results.outcome].title)),
        h(
          "div",
          { class: "explain-heading" },
          h("h2", {}, `${SIDES[turn.side]}: ${turn.title}`),
          selected !== run.turns.length &&
            h("button", { class: "link-button", onclick: () => selectTurn(run.turns.length) }, "Back to the latest turn"),
        ),
        turnFacts(turn, run),
        body,
      ].filter(Boolean),
    );
    try {
      const reply = await explanation(run, turn.number, wanted);
      if (isCurrent()) body.replaceChildren(...explanationParts(turn, reply));
    } catch (error) {
      if (isCurrent()) body.replaceChildren(h("p", { class: "notice" }, error.message));
    }
  }

  return {
    element,
    leave() {
      gone = true;
      resized.disconnect();
      clearTimeout(timer);
    },
  };
}
