import { about, duration, h } from "./dom.js";
import { when } from "./turn.js";

const SIDES = { attacker: "Attacker", defender: "Defender" };
/** Seconds between the times under the bars. The first one that leaves enough room is used. */
const STEPS = [120, 300, 600, 900, 1800, 3600];
const MOST_TIMES = 8;
/** The room that one time needs, as a share of the width on a phone. */
const ROOM = 0.12;
/** The bars never cover less time than this, so that the first ones are not stretched. */
const SHORTEST = 900;

/**
 * Who did what, and when. Each side has a row, so work at the same moment lies
 * above each other. It repeats what the terminals say, so screen readers skip it and a click is only a shortcut.
 */
export function timeline(run, { selected = null, onselect = null } = {}) {
  const { clock, working = {} } = run.state;
  const over = Boolean(run.results);
  const ends = Object.values(working).map((w) => w.start + w.usual);
  const length = Math.max(clock, SHORTEST, ...ends);
  const at = (seconds) => `${(100 * seconds) / length}%`;
  const place = (start, end) => ({ "--from": at(start), "--width": at(end - start) });
  const { alert_at: alert = null, looked_at: looked = null } = run.state;

  function finished(turn) {
    const kind = turn.cut ? "cut" : turn.worked ? "" : "failed";
    const title = turn.cut ? `Cut off: ${turn.title}` : turn.title;
    return h(
      "div",
      {
        class: `bar ${kind} ${turn.number === selected ? "selected" : ""}`,
        title: `${title}, ${when(turn)}`,
        vars: place(turn.start, turn.clock),
        onclick: onselect && (() => onselect(turn.number)),
      },
      h("span", {}, title),
    );
  }

  function unfinished({ title, start, usual }) {
    const end = Math.max(start + usual, clock);
    return h(
      "div",
      {
        class: "bar working",
        title: `${title}, since ${duration(start)}, usually ${about(usual)}`,
        vars: { ...place(start, end), "--done": `${(100 * (clock - start)) / (end - start || 1)}%` },
      },
      h("span", {}, title),
    );
  }

  /** The time between the alert and the first person who looks at it, when the attacker still works alone. */
  function unseen() {
    const end = looked ?? clock;
    if (alert == null || end <= alert) return null;
    const note = looked == null ? "Nobody has looked at the alert yet" : "Nobody had looked at the alert yet";
    return h(
      "div",
      { class: "bar unseen", title: `${note}, ${duration(alert)} to ${duration(end)}`, vars: place(alert, end) },
      h("span", {}, "Alert not seen yet"),
    );
  }

  const step = STEPS.find((seconds) => length / seconds <= MOST_TIMES) ?? STEPS.at(-1);
  const times = Array.from({ length: Math.floor(length / step) + 1 }, (_, n) => n * step).filter(
    (time) => time <= length * (1 - ROOM) && (alert == null || Math.abs(time - alert) >= length * ROOM),
  );
  return h(
    "div",
    { class: `timeline ${onselect ? "selectable" : ""}`, "aria-hidden": "true" },
    Object.keys(SIDES).map((side) => [
      h("span", { class: `lane-name ${side}` }, SIDES[side]),
      h(
        "div",
        { class: `lane ${side}` },
        run.secret === side && !over
          ? h("span", { class: "lane-note" }, "Secret until the run ends")
          : [
              side === "defender" && unseen(),
              run.turns.filter((turn) => turn.side === side).map(finished),
              working[side] && unfinished(working[side]),
            ],
        alert != null && h("i", { class: "alert-line", vars: { "--from": at(alert) } }),
        !over && h("i", { class: "now-line", vars: { "--from": at(clock) } }),
      ),
    ]),
    h(
      "div",
      { class: "times" },
      times.map((time) => h("span", { vars: { "--from": at(time) } }, duration(time))),
      alert != null && h("span", { class: "alert-time", vars: { "--from": at(alert) } }, "Alert"),
    ),
  );
}
