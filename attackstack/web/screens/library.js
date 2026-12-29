import { ApiError, api } from "../api.js";
import { announce, download, h, topbar } from "../dom.js";
import { session } from "../session.js";

/** A scenario is a page of text at most, so anything larger is some other file. */
const LARGEST_FILE = 100_000;

/** The scenarios that the user built or was given. */
export async function libraryScreen() {
  const [saved, attacks] = await Promise.all([api("GET", "/custom"), api("GET", "/scenarios")]);
  const problem = h("p", { class: "notice", role: "alert", hidden: true });
  const showProblem = (message) => {
    problem.textContent = message;
    problem.hidden = !message;
  };
  const list = h("div", { class: "section" });
  const create = h("button", { class: "button main", onclick: () => open("new") }, "Create a scenario");

  const picker = h("input", { type: "file", accept: ".json,application/json", hidden: true, onchange: openFile });
  render();

  function open(id) {
    session.editing = id;
    location.hash = "#/scenario";
  }

  async function openFile() {
    const [file] = picker.files;
    if (!file) return;
    showProblem("");
    try {
      if (file.size > LARGEST_FILE) throw new ApiError("That file is too large to be a scenario. Choose one that was saved with Download.");
      let content;
      try {
        content = JSON.parse(await file.text());
      } catch {
        content = {};
      }
      const before = new Set(saved.scenarios.map((s) => s.id));
      const added = await api("POST", "/custom/file", Array.isArray(content) || !content ? {} : content);
      Object.assign(saved, await api("GET", "/custom"));
      render();
      announce(before.has(added.id) ? `You already have ${added.organization}.` : `${added.organization} added.`);
      list.querySelector(`[data-id="${added.id}"] button`)?.focus();
    } catch (error) {
      showProblem(error.message);
    }
    // Choosing the same file again should count as a change.
    picker.value = "";
  }

  function render() {
    list.replaceChildren(
      saved.scenarios.length
        ? h("ul", { class: "connections" }, saved.scenarios.map(item))
        : h("p", {}, "You have no scenarios yet. Create one, or open a file that somebody shared with you."),
    );
  }

  function item(scenario) {
    const attack = attacks.find((a) => a.id === scenario.attack);
    const buttons = h("div", { class: "actions" });
    const usual = [
      h("button", { class: "button", onclick: play }, "Set up a run"),
      h("button", { class: "button", onclick: () => open(scenario.id) }, "Edit"),
      h("button", { class: "button", onclick: share }, "Download"),
      h("button", { class: "button", onclick: askToDelete }, "Delete"),
    ];
    buttons.append(...usual);

    function play() {
      Object.assign(session.setup, { scenario: scenario.attack, source: "own", own: scenario.id });
      location.hash = "#/";
    }

    async function share() {
      showProblem("");
      try {
        const name = scenario.organization.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
        const file = await api("GET", `/custom/${scenario.id}/file`);
        download(`${name || "scenario"}.json`, JSON.stringify(file, null, 2) + "\n", "application/json");
      } catch (error) {
        showProblem(error.message);
      }
    }

    function askToDelete() {
      const keep = h("button", { class: "button", onclick: () => (buttons.replaceChildren(...usual), usual.at(-1).focus()) }, "Keep it");
      buttons.replaceChildren(h("button", { class: "button danger", onclick: remove }, `Delete ${scenario.organization}`), keep);
      keep.focus();
    }

    async function remove() {
      showProblem("");
      try {
        Object.assign(saved, await api("DELETE", `/custom/${scenario.id}`));
        session.drafts.delete(scenario.id);
        render();
        announce(`${scenario.organization} deleted.`);
        create.focus();
      } catch (error) {
        showProblem(error.message);
      }
    }

    // What stands in the attacker's way stays off this page, so that it does not spoil a run.
    return h(
      "li",
      { class: "panel connection", "data-id": scenario.id },
      h(
        "div",
        {},
        h("h2", {}, scenario.organization),
        h("p", { class: "soft" }, attack?.name),
        session.drafts.has(scenario.id) && h("p", { class: "field-problem" }, "Has changes you have not saved. Select Edit to continue."),
      ),
      h("p", {}, scenario.story),
      buttons,
    );
  }

  return {
    element: h(
      "div",
      { class: "page" },
      topbar(h("a", { href: "#/" }, "Set up a run")),
      h(
        "main",
        { class: "settings" },
        h(
          "div",
          { class: "section" },
          h("h1", {}, "Your scenarios"),
          h("p", {}, "Build your own version of an attack, or open one that somebody shared. They are saved on this computer. Download makes a file that you can send to others."),
          h(
            "div",
            { class: "actions" },
            create,
            h("button", { class: "button", onclick: () => picker.click() }, "Open a scenario file"),
            picker,
          ),
          session.drafts.has("new") && h("p", { class: "field-problem" }, "You have started a new scenario. Select Create a scenario to continue."),
          problem,
          saved.unreadable > 0 &&
            h("p", { class: "notice" }, `${saved.unreadable} saved ${saved.unreadable === 1 ? "file" : "files"} could not be read, so it is not listed here.`),
        ),
        list,
      ),
    ),
  };
}
