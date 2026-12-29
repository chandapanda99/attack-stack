import { level } from "../api.js";
import { announce, choice, duration, h, topbar } from "../dom.js";
import { path } from "../path.js";
import { RULES } from "../players.js";
import { explanation, getHint, playTurn, session } from "../session.js";
import { explanationParts, turnFacts } from "../turn.js";
import { VERDICT } from "../verdict.js";
import { startScreen } from "./start.js";

const MANUAL = "manual";
const AUTO = "auto";
const PAUSE_AFTER_TURN = 4500;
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
  let selected = latest();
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
    h("span", { "aria-hidden": "true" }, "Turns"),
    choice(
      "Turns",
      [
        [MANUAL, "Manual"],
        [AUTO, "Auto-play"],
      ],
      speed,
      changeSpeed,
    ),
  );
  const playback = h("div", { class: "actions" }, main, next);
  const moves = h("div", { class: "moves" });
  const helpButton = h("button", { class: "button wide", onclick: showHint }, "Give me a hint");
  const hintText = h("div", { class: "hint", "aria-live": "polite" });
  const commandInput = h("input", {
    type: "text",
    "aria-label": "Your command",
    autocomplete: "off",
    autocapitalize: "off",
    spellcheck: "false",
    maxlength: 1000,
    onkeydown: recall,
  });
  const commandForm = h(
    "form",
    { class: "command-line", onsubmit: sendCommand },
    h("span", { class: "prompt", "aria-hidden": "true" }, run.side && run.scenario[`${run.side}_prompt`]),
    commandInput,
  );
  const typed = [];
  let recalled = 0;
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
      h("section", { class: "panel controls", "aria-label": run.side ? "Your move" : "Playback" }, score, problem, moves, hintText, helpButton, playback, speeds, skip, results),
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
  if (run.side) playOpponent();
  else schedule();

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

  function usersTurn() {
    return run.side != null && !run.results && run.state.to_move === run.side;
  }

  /** The last turn that can be shown. The other side's turns may be secret. */
  function latest() {
    return run.turns.findLast((turn) => !turn.hidden)?.number ?? null;
  }

  /** Let the other side move until it is the user's turn again. */
  async function playOpponent() {
    while (!usersTurn() && !run.results && !gone) {
      if (!(await play())) return;
    }
  }

  async function playOwn(move) {
    if (busy || !usersTurn()) return false;
    following = true;
    const result = await play(move);
    if (result?.turn) playOpponent();
    return result;
  }

  /** Play one turn when the user has a side. Returns null when it could not be played. */
  async function play(move) {
    busy = true;
    problem.hidden = true;
    render();
    let result = null;
    try {
      result = await playTurn(run, move);
    } catch (error) {
      problem.replaceChildren(
        error.message,
        ...(move ? [] : [" ", h("button", { class: "link-button", onclick: playOpponent }, "Try again")]),
      );
      problem.hidden = false;
    }
    busy = false;
    if (gone || !result) {
      render();
      return null;
    }
    const { turn, reply, shift } = result;
    if (selected) selected += shift;
    if (turn) {
      hintText.replaceChildren();
      if (run.results) redrawTerminals();
      else addToTerminal(turn);
      if (following) selected = latest();
      announce(
        turn.hidden
          ? `The ${turn.side} made a move.${usersTurn() ? " Your turn." : ""}`
          : `${SIDES[turn.side]}: ${turn.title}. ${turn.summary}`,
      );
    } else if (reply) {
      addReply(move.command, reply);
    }
    render();
    renderExplanation();
    return result;
  }

  async function sendCommand(event) {
    event.preventDefault();
    const command = commandInput.value.trim();
    if (!command || busy || !usersTurn()) return;
    if (typed.at(-1) !== command) typed.push(command);
    recalled = typed.length;
    commandInput.value = "";
    if (!(await playOwn({ command })) && !gone) commandInput.value = command;
  }

  /** The up and down keys bring back earlier commands, as in a real terminal. */
  function recall(event) {
    const step = { ArrowUp: -1, ArrowDown: 1 }[event.key];
    if (!step || !typed.length) return;
    event.preventDefault();
    recalled = Math.min(typed.length, Math.max(0, recalled + step));
    commandInput.value = typed[recalled] ?? "";
  }

  async function showHint() {
    if (busy || !usersTurn()) return;
    const turn = run.turns.length;
    try {
      const { text, command } = await getHint(run);
      if (gone || turn !== run.turns.length) return;
      hintText.replaceChildren(h("p", {}, text), ...(command ? [h("pre", {}, command)] : []));
      helpButton.textContent = command ? "Show the hint again" : "Show me the command";
    } catch (error) {
      hintText.replaceChildren(h("p", { class: "notice" }, error.message));
    }
  }

  async function advance() {
    clearTimeout(timer);
    if (busy || gone || run.results) return;
    busy = true;
    problem.hidden = true;
    render();
    try {
      const { turn } = await playTurn(run);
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
      timer = setTimeout(advance, run.turns.length ? PAUSE_AFTER_TURN : 800);
    }
  }

  // Looking back at a turn

  function selectTurn(number) {
    selected = number;
    following = number === latest();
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
    selected = latest();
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
        run.mode === "manual" && run.side === side && commandForm,
      ),
    };
  }

  function redrawTerminals() {
    for (const { element: box } of Object.values(terminals)) {
      for (const entry of box.querySelectorAll(".entry")) entry.remove();
    }
    run.turns.forEach(addToTerminal);
  }

  /** A typed command that did not count as a turn. */
  function addReply(command, { output, note }) {
    const { screen, waiting } = terminals[run.side];
    waiting.before(
      h(
        "div",
        { class: "entry" },
        h("pre", { class: "command" }, h("span", { class: "prompt" }, `${run.scenario[`${run.side}_prompt`]} `), command),
        output && h("pre", {}, output),
        h("p", { class: "note" }, note),
      ),
    );
    screen.scrollTop = screen.scrollHeight;
    announce([output, note].filter(Boolean).join(". "));
  }

  function addToTerminal(turn) {
    const { screen, waiting } = terminals[turn.side];
    if (turn.hidden) {
      waiting.before(h("p", { class: "entry secret" }, `Turn ${turn.number}: secret until the run ends`));
      screen.scrollTop = screen.scrollHeight;
      return;
    }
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
      waiting.textContent = busy && state.to_move === side && side !== run.side ? "Choosing the next move…" : "";
      if (waiting.textContent) screen.scrollTop = screen.scrollHeight;
      for (const entry of box.querySelectorAll(".entry")) {
        entry.classList.toggle("selected", Number(entry.dataset.turn) === selected);
      }
    }

    const fixed = state.vulnerabilities.filter((v) => v.fixed).length;
    score.replaceChildren(
      // An attacker cannot see what the defender has fixed.
      run.side === "attacker" && !run.results
        ? figure("Stages reached", `${state.stages_reached.length} of ${run.scenario.stages.length}`)
        : figure("Weaknesses fixed", `${fixed} of ${state.vulnerabilities.length}`),
      figure(run.scenario.asset, state.asset_status, state.asset_safe ? "held" : "lost"),
    );

    const over = Boolean(run.results);
    main.textContent = playing ? "Pause" : "Play";
    // In manual there is nothing to pause, except while it plays to the end.
    main.hidden = speed === MANUAL && !playing;
    next.classList.toggle("main", main.hidden);
    next.disabled = playing;
    // Not `disabled`, which would take the keyboard focus away after every turn.
    next.setAttribute("aria-disabled", busy);
    playback.hidden = speeds.hidden = skip.hidden = over || run.side != null;
    skip.disabled = skipping;
    skip.textContent = skipping ? "Playing to the end…" : "Skip to the end";
    results.hidden = !over;
    renderOwnMove();
  }

  /** The controls of a user who plays a side. */
  function renderOwnMove() {
    const ready = usersTurn() && !busy;
    moves.hidden = run.mode !== "choice" || Boolean(run.results);
    commandForm.hidden = Boolean(run.results);
    helpButton.hidden = hintText.hidden = run.mode !== "manual" || Boolean(run.results);
    helpButton.setAttribute("aria-disabled", !ready);
    if (!hintText.childElementCount) helpButton.textContent = "Give me a hint";
    // Not `disabled`, which would take the keyboard focus away after every turn.
    commandInput.readOnly = !ready;
    commandInput.placeholder = usersTurn() ? "Type a command, then press Enter" : "Wait for the other side";
    if (moves.hidden) return;
    // Keep the space of the buttons while the other side moves, so the terminals do not change size.
    moves.style.minHeight = usersTurn() ? "" : `${moves.offsetHeight}px`;
    const hadFocus = moves.contains(document.activeElement);
    const heading = h("h2", { tabindex: "-1" }, usersTurn() ? "Choose your move" : `The ${other(run.side)} is moving…`);
    moves.replaceChildren(
      heading,
      ...(usersTurn() ? run.state.choices : []).map(({ id, title }) =>
        h("button", { class: "button wide", "aria-disabled": String(!ready), onclick: () => playOwn({ move: id }) }, title),
      ),
    );
    if (hadFocus) heading.focus({ preventScroll: true });
  }

  function other(side) {
    return side === "attacker" ? "defender" : "attacker";
  }

  /** What the user's side knows, so nobody has to remember it all. */
  function situation() {
    const facts = usersTurn() ? run.state.situation : [];
    if (!facts?.length) return null;
    return h("div", { class: "known" }, h("h3", {}, "What you know now"), h("ul", {}, facts.map((fact) => h("li", {}, fact))));
  }

  /** The story of a new scenario, and why the chosen AI did not write it if it could not. */
  function setting(story) {
    return [
      story && h("p", {}, story),
      run.by?.fallback && h("p", { class: "notice" }, `${run.by.fallback} This scenario uses a prepared setting instead.`),
    ].filter(Boolean);
  }

  function introduction() {
    if (!run.side) {
      return [
        ...setting(run.scenario.story),
        h("h2", {}, "The attacker moves first"),
        h("p", {}, "It works alone until it sets off an alert, and then the defender starts. Select Next turn to play each move, or choose Auto-play to let the run play by itself."),
        h("p", {}, "Each move appears in a terminal above and is explained here. Select any move to read about it again."),
      ];
    }
    return [
      h("h2", {}, `You are the ${run.side}`),
      ...setting(),
      h("p", {}, run.scenario[`${run.side}_brief`]),
      h("p", {}, h("strong", {}, "Your goal: "), run.scenario[`${run.side}_goal`]),
      run.side === "defender" && h("p", {}, "You start when the attacker sets off the first alert, so they may already have been at work for a while."),
      h(
        "p",
        {},
        run.mode === "choice"
          ? "Pick a move and the app types the command for you."
          : `Type commands in the ${run.side}'s terminal. There is often more than one right way to write them, and a command that does nothing here never costs you a turn.`,
      ),
      situation(),
    ].filter(Boolean);
  }

  function figure(name, value, tone) {
    return h("div", {}, h("dt", {}, name), h("dd", { class: tone }, value));
  }

  async function renderExplanation() {
    const turn = run.turns[selected - 1];
    if (!turn) {
      explain.replaceChildren(...introduction());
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
          selected !== latest() &&
            h("button", { class: "link-button", onclick: () => selectTurn(latest()) }, "Back to the latest turn"),
        ),
        selected === latest() && situation(),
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
