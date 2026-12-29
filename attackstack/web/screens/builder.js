import { api } from "../api.js";
import { announce, check, field, h, select, topbar } from "../dom.js";
import { path } from "../path.js";
import { session } from "../session.js";

/** Wait this long after the last change, because working out the odds takes seconds. */
const SETTLE = 600;

/** Create or change one of the user's own scenarios. */
export async function builderScreen() {
  const [offer, settings, saved] = await Promise.all([api("GET", "/builder"), api("GET", "/settings"), api("GET", "/custom")]);
  const { drafts } = session;
  const stored = saved.scenarios.find((s) => s.id === session.editing);
  if (!stored) session.editing = "new";
  const id = session.editing;
  const draft = drafts.get(id) ?? begin();
  const original = JSON.stringify(stored ? content(begin()) : null);

  const writer = settings.connections.find((c) => c.id === settings.roles.writer);
  let attack; // What this attack offers.
  let parts; // What was chosen for it.
  let inputs = {}; // By field name: the control, and how to show or clear its problem.
  let timer = null;
  let asked = 0;
  let left = false;

  const problem = h("p", { class: "notice", role: "alert", hidden: true });
  const names = h("div", { class: "form-row" });
  const obstacles = h("div", { class: "checks" });
  const guardrails = h("div", { class: "checks" });
  const summary = h("p", { class: "soft" });
  const odds = h("div", { class: "odds", role: "status" });
  const stages = h("div", {});
  const filled = h("p", { role: "status" });

  function begin() {
    const start = { attack: stored?.attack ?? session.newAttack ?? offer.attacks[0].id, organization: "", story: "", description: "", parts: {} };
    if (stored) {
      Object.assign(start, { organization: stored.organization, story: stored.story });
      start.parts[stored.attack] = { words: { ...stored.words }, obstacles: [...stored.obstacles], guardrails: [...stored.guardrails] };
    }
    return start;
  }

  /** Every attack has its own names and protections, so each keeps its own while the user compares them. */
  function partsOf(from, attackId) {
    const words = offer.attacks.find((a) => a.id === attackId).words;
    return (from.parts[attackId] ??= { words: Object.fromEntries(words.map((w) => [w.id, w.usual])), obstacles: [], guardrails: [] });
  }

  function content(from = draft) {
    return { attack: from.attack, organization: from.organization, story: from.story, ...partsOf(from, from.attack) };
  }

  function changed() {
    drafts.set(id, draft);
    problem.hidden = true;
  }

  /* Fields */

  /** A field that says what to change once the user has left it, and stops saying so as soon as they type. */
  function checked(name, label, control, hint, foot) {
    const wrap = field(label, control, hint);
    const help = wrap.querySelector("p");
    const wrong = h("p", { class: "field-problem", id: `${control.id}-problem`, hidden: true });
    wrap.append(foot ? h("div", { class: "field-foot" }, h("div", {}, help, wrong), foot) : wrong);
    const show = (message) => {
      wrong.textContent = message ?? "";
      wrong.hidden = !message;
      help.hidden = Boolean(message);
      control.toggleAttribute("aria-invalid", Boolean(message));
      if (message) control.setAttribute("aria-invalid", "true");
      control.setAttribute("aria-describedby", message ? wrong.id : help.id);
    };
    control.addEventListener("input", () => show(null));
    control.addEventListener("blur", () => control.isConnected && checkOne(name));
    inputs[name] = { control, show };
    return wrap;
  }

  /** The server knows the rules, so ask it. It runs on this computer and answers at once. */
  async function checkOne(name) {
    const { control, show } = inputs[name];
    const value = control.value;
    // Leaving an untouched empty field is not a mistake yet.
    if (!value) return;
    try {
      const problems = await api("POST", "/builder/check", content());
      if (control.isConnected && control.value === value) show(problems[name]);
    } catch {
      // Saving checks everything again, and says so if the app has stopped.
    }
  }

  const organization = h("input", {
    value: draft.organization,
    maxlength: 50,
    autocomplete: "off",
    oninput: () => ((draft.organization = organization.value), changed()),
  });
  const story = h("textarea", {
    value: draft.story,
    rows: 4,
    oninput: () => ((draft.story = story.value), count(), changed()),
  });
  const counter = h("p", { class: "soft small" });
  const [shortest, longest] = offer.story_length;
  function count() {
    counter.textContent = `${story.value.trim().length} / ${longest}`;
  }

  function wordField(word) {
    const input = h("input", {
      value: parts.words[word.id] ?? word.usual,
      maxlength: word.one_word ? 14 : offer.longest_phrase,
      autocomplete: "off",
      autocapitalize: "none",
      spellcheck: word.one_word ? "false" : null,
      class: word.one_word ? "in-commands" : null,
      oninput: () => {
        // These end up in commands and file names, which are lower-case here.
        parts.words[word.id] = word.one_word && input.value !== word.usual ? input.value.toLowerCase().trim() : input.value;
        changed();
      },
      onchange: () => (input.value = parts.words[word.id]),
    });
    return checked(word.id, word.label, input, `${word.meaning[0].toUpperCase()}${word.meaning.slice(1)}.`);
  }

  /* What stands in the way */

  function toggle(list, partId, on) {
    parts[list] = on ? [...parts[list], partId] : parts[list].filter((other) => other !== partId);
    changed();
    // A choice here can change what fits with the others.
    const focused = document.activeElement?.closest(".check")?.dataset.id;
    drawParts();
    if (focused) document.querySelector(`.check[data-id="${focused}"] input`)?.focus();
    askForOdds();
  }

  const labels = (all, ids) => all.filter((part) => ids.includes(part.id)).map((part) => part.label);

  function drawParts() {
    const draw = (list, part, note, blocked) => {
      const detail = note ? [part.idea, h("span", { class: "note" }, note)] : part.idea;
      const row = check(part.label, detail, parts[list].includes(part.id), (on) => toggle(list, part.id, on));
      row.dataset.id = part.id;
      row.querySelector("input").disabled = blocked;
      return row;
    };
    obstacles.replaceChildren(...attack.obstacles.map((o) => draw("obstacles", o, null, false)));
    guardrails.replaceChildren(
      ...attack.guardrails.map((g) => {
        const never = attack.guardrails.filter(
          (other) => parts.guardrails.includes(other.id) && (g.never_with.includes(other.id) || other.never_with.includes(g.id)),
        );
        const hard = labels(attack.obstacles, g.not_with.filter((o) => parts.obstacles.includes(o)));
        if (never.length && !parts.guardrails.includes(g.id)) {
          return draw("guardrails", g, `Turn off ${never[0].label} to use this. With both on, the attacker has nothing to try.`, true);
        }
        const note = hard.length ? `Together with ${hard.join(" and ")}, this makes the attack much harder.` : null;
        return draw("guardrails", g, note, false);
      }),
    );
    const order = attack.stages.map((s) => ({ ...s }));
    for (const o of attack.obstacles.filter((part) => parts.obstacles.includes(part.id))) {
      order.splice(order.findIndex((s) => s.id === o.before), 0, { id: o.id, name: o.stage });
    }
    stages.replaceChildren(path(order));
  }

  /* How hard it is */

  function askForOdds() {
    clearTimeout(timer);
    const question = ++asked;
    odds.classList.add("waiting-for-odds");
    if (!odds.childElementCount) odds.replaceChildren(h("p", {}, "Playing practice runs…"));
    const heading = odds.querySelector("h3");
    if (heading) heading.textContent = "Playing practice runs…";
    timer = setTimeout(async () => {
      try {
        const found = await api("POST", "/builder/odds", { attack: attack.id, obstacles: parts.obstacles, guardrails: parts.guardrails });
        if (question === asked && !left) showOdds(found);
      } catch (error) {
        if (question !== asked || left) return;
        odds.classList.remove("waiting-for-odds");
        odds.replaceChildren(h("p", { class: "notice" }, error.message));
      }
    }, SETTLE);
  }

  function showOdds({ attacker, favors, usual }) {
    const wins = Math.round(attacker * 100);
    const [title, text] =
      favors === "defender"
        ? wins === 0
          ? ["Almost no chance for the attacker", "The attacker won none of the practice runs. Turn something off to give them a chance, or keep it as a demonstration."]
          : ["Hard for the attacker", `The attacker usually wins about ${Math.round(usual * 100)} of 100. Turn something off to even it out, or keep it as a challenge.`]
        : favors === "attacker"
          ? ["Hard for the defender", `The attacker usually wins about ${Math.round(usual * 100)} of 100. Add an obstacle or a protection to even it out, or keep it as a challenge.`]
          : ["As fair as usual", "This is close to the normal odds for this attack."];
    odds.classList.remove("waiting-for-odds");
    odds.replaceChildren(
      h("h3", {}, title),
      h(
        "div",
        { class: "odds-bar", "aria-hidden": "true" },
        h("span", { vars: { "--share": wins } }),
        h("span", { vars: { "--share": 100 - wins } }),
      ),
      h("div", { class: "odds-names" }, h("span", { class: "lost" }, `Attacker ${wins}%`), h("span", { class: "held" }, `Defender ${100 - wins}%`)),
      h("p", {}, text),
      h("p", { class: "soft small" }, "Measured with the built-in rules on both sides. An AI or a person can do better or worse."),
    );
  }

  /* Filling it in */

  function drawAttack() {
    attack = offer.attacks.find((a) => a.id === draft.attack);
    parts = partsOf(draft, draft.attack);
    inputs = { organization: inputs.organization, story: inputs.story };
    summary.textContent = attack.summary;
    names.replaceChildren(...attack.words.map(wordField));
    drawParts();
    askForOdds();
  }

  function fill(from, by) {
    const before = structuredClone({ organization: draft.organization, story: draft.story, parts: draft.parts });
    const put = (values) => {
      Object.assign(draft, values);
      organization.value = draft.organization;
      story.value = draft.story;
      count();
      for (const { show } of [inputs.organization, inputs.story]) show(null);
      changed();
      drawAttack();
    };
    put({
      organization: from.organization,
      story: from.story,
      parts: {
        ...draft.parts,
        [attack.id]: {
          words: { ...from.words },
          obstacles: [...(from.obstacles ?? parts.obstacles)],
          guardrails: [...(from.guardrails ?? parts.guardrails)],
        },
      },
    });
    const undo = h(
      "button",
      {
        class: "link-button",
        type: "button",
        onclick: () => {
          put(before);
          filled.textContent = "Your own text is back.";
        },
      },
      "Undo",
    );
    filled.replaceChildren(`${by} Change anything you like. `, undo);
  }

  let example = 0;
  const useExample = h(
    "button",
    {
      class: "button",
      type: "button",
      onclick: () => {
        const choices = attack.examples.filter((e) => e.organization !== draft.organization);
        const next = choices[example++ % choices.length];
        fill(next, `Filled in with the example ${next.organization}.`);
      },
    },
    "Use an example",
  );

  const description = h("input", {
    value: draft.description,
    maxlength: 300,
    autocomplete: "off",
    oninput: () => ((draft.description = description.value), changed()),
    onkeydown: (event) => {
      if (event.key !== "Enter") return;
      event.preventDefault();
      askWriter.click();
    },
  });
  const askWriter = h("button", { class: "button", type: "button", onclick: write }, "Fill in with AI");
  const fillProblem = h("p", { class: "notice", role: "alert", hidden: true });

  async function write() {
    fillProblem.hidden = description.value.trim().length >= 3;
    fillProblem.textContent = "Describe the organization in a few words first.";
    if (!fillProblem.hidden) return description.focus();
    const wanted = attack.id;
    askWriter.disabled = useExample.disabled = attackPicker.disabled = true;
    askWriter.textContent = "Filling it in…";
    announce(askWriter.textContent);
    try {
      const reply = await api("POST", `/builder/${wanted}/draft`, { description: description.value });
      if (!left) fill(reply, `Filled in by ${reply.written_by}.`);
    } catch (error) {
      fillProblem.textContent = error.message;
      fillProblem.hidden = false;
    }
    askWriter.disabled = useExample.disabled = attackPicker.disabled = false;
    askWriter.textContent = "Fill in with AI";
  }

  /* Saving */

  const save = h("button", { class: "button", type: "button", onclick: () => store(false) }, "Save");
  const saveAndPlay = h("button", { class: "button main", type: "submit" }, "Save and set up a run");

  async function store(play) {
    save.disabled = saveAndPlay.disabled = true;
    problem.hidden = true;
    const sent = JSON.stringify(draft);
    try {
      const reply = id === "new" ? await api("POST", "/custom", content()) : await api("PUT", `/custom/${id}`, content());
      if (JSON.stringify(draft) === sent) drafts.delete(id);
      if (left) return;
      if (play) {
        Object.assign(session.setup, { scenario: reply.attack, source: "own", own: reply.id });
        location.hash = "#/";
      } else {
        announce(`${reply.organization} saved.`);
        location.hash = "#/scenarios";
      }
    } catch (error) {
      problem.textContent = error.message;
      problem.hidden = false;
      const wrong = Object.entries(error.fields ?? {});
      for (const [name, message] of wrong) inputs[name]?.show(message);
      const first = Object.entries(inputs).find(([name]) => error.fields?.[name]);
      first?.[1].control.focus();
      save.disabled = saveAndPlay.disabled = false;
    }
  }

  const buttons = h("div", { class: "actions" });
  const cancel = h("button", { class: "button", type: "button", onclick: askToLeave }, "Cancel");
  buttons.append(saveAndPlay, save, cancel);

  function askToLeave() {
    const leave = () => {
      drafts.delete(id);
      location.hash = "#/scenarios";
    };
    if (!drafts.has(id) || (stored && JSON.stringify(content()) === original)) return leave();
    const keep = h("button", { class: "button", type: "button", onclick: () => (buttons.replaceChildren(saveAndPlay, save, cancel), cancel.focus()) }, "Keep editing");
    buttons.replaceChildren(h("button", { class: "button danger", type: "button", onclick: leave }, "Discard changes"), keep);
    keep.focus();
  }

  const attackPicker = select(
    offer.attacks.map((a) => [a.id, a.name]),
    draft.attack,
    (value) => {
      draft.attack = value;
      filled.textContent = "";
      changed();
      drawAttack();
    },
  );

  const group = (title, text, body) =>
    h("fieldset", { class: "section" }, h("legend", { class: "visually-hidden" }, title), h("h2", { "aria-hidden": "true" }, title), h("p", { class: "soft" }, text), body);

  const form = h(
    "form",
    {
      class: "builder",
      novalidate: true,
      onsubmit: (event) => {
        event.preventDefault();
        store(true);
      },
    },
    h(
      "div",
      { class: "section" },
      h("h1", {}, stored ? "Edit your scenario" : "Create a scenario"),
      h("p", {}, "Choose an attack, say who it happens to, then decide what stands in the attacker's way."),
      h("div", { class: "form-row" }, field("Attack", attackPicker)),
      summary,
    ),
    h(
      "section",
      { class: "section panel" },
      h("h2", {}, "Fill it in for me"),
      writer
        ? field("Describe the organization", description, "Such as: a small hospital with an old web server.")
        : h("p", {}, "Start from a ready-made example. To have an AI write one from your description, choose a service for New scenarios in ", h("a", { href: "#/ai" }, "AI settings"), "."),
      h("div", { class: "actions" }, writer && askWriter, useExample),
      writer && h("p", { class: "soft small" }, `AI also picks two obstacles. Each time asks ${writer.name}, which may charge for it.`),
      fillProblem,
      filled,
    ),
    h(
      "section",
      { class: "section" },
      h("h2", {}, "Who is attacked"),
      checked("organization", "Organization", organization, "Make up a name, so that no real organization is involved."),
      checked("story", "Story", story, `What it does and why this matters to it, in ${shortest} to ${longest} characters. Both sides read it first, so do not give away the attack.`, counter),
    ),
    h(
      "section",
      { class: "section" },
      h("h2", {}, "What things are called"),
      h("p", { class: "soft" }, "These appear in the commands, files and explanations. Keep the usual names, or change any of them."),
      names,
    ),
    group("Obstacles", "The attacker meets these on the way. Each has a weakness that they can use and the defender can fix. New scenarios usually have two.", obstacles),
    group("Extra protections", "These are on from the start and shut off some of the attacker's routes.", guardrails),
    h(
      "aside",
      { class: "difficulty panel", "aria-label": "How hard it is" },
      h("h2", {}, "How hard it is"),
      odds,
      h("h3", {}, "What the attacker has to get through"),
      stages,
    ),
    problem,
    buttons,
  );
  count();
  drawAttack();

  return {
    element: h("div", { class: "page" }, topbar(h("a", { href: "#/scenarios" }, "Your scenarios")), h("main", {}, form)),
    leave: () => {
      left = true;
      clearTimeout(timer);
    },
  };
}
