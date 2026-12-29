import { api } from "../api.js";
import { announce, field, h, select, topbar } from "../dom.js";
import { rolePicker } from "../players.js";

const KINDS = {
  openai: {
    name: "OpenAI",
    model: ["Model", "The exact model name from your OpenAI account."],
    key: "OpenAI API key",
    needsKey: true,
  },
  azure: {
    name: "Azure OpenAI",
    model: ["Deployment name", "The name you gave the model when you deployed it."],
    address: ["Endpoint", "Such as https://your-resource.openai.azure.com"],
    key: "Azure OpenAI key",
    needsKey: true,
    version: true,
  },
  claude: {
    name: "Claude",
    model: ["Model", "The exact model name, such as claude-opus-5-6."],
    key: "Claude API key",
    needsKey: true,
  },
  ollama: {
    name: "Ollama, on this computer or your network",
    model: ["Model", "A model you have already downloaded in Ollama."],
    address: ["Address", "Ollama normally runs at the address shown."],
    defaultAddress: "http://localhost:11434",
    key: "Key, if your server needs one",
  },
  compatible: {
    name: "Another OpenAI-compatible service",
    model: ["Model", "The model name the service expects."],
    address: ["Address", "Usually ends in /v1. LM Studio, vLLM and many hosted services work this way."],
    key: "Key, if the service needs one",
  },
};

export async function settingsScreen() {
  const settings = await api("GET", "/settings");
  const body = h("div", { class: "settings" });
  let editing = null; // A connection id, "new", or null.
  render();

  function render(focus) {
    const problem = h("p", { class: "notice", role: "alert", hidden: true });
    const showProblem = (message) => {
      problem.textContent = message;
      problem.hidden = !message;
    };
    const role = (label, id) => field(label, rolePicker(settings, id, showProblem));

    body.replaceChildren(
      ...[
        h(
          "div",
          { class: "section" },
          h("h1", { tabindex: "-1" }, "AI settings"),
          h("p", {}, "Connect any AI service, then choose who plays each part. You can change this whenever you like."),
        ),
        h(
          "section",
          { class: "section" },
          h("h2", {}, "Who plays each part"),
          h(
            "div",
            { class: "roles" },
            role("Attacker", "attacker"),
            role("Defender", "defender"),
            role("Explanations", "explainer"),
            role("New scenarios", "writer"),
          ),
          problem,
          settings.file && h("p", {}, "Your settings file chooses the players each time Attack Stack starts. A change here lasts until you close it."),
          h("p", { class: "soft small" }, "If a service stops answering during a run, the built-in rules take that turn. Without a service for new scenarios, the app combines prepared settings with random obstacles."),
        ),
        h(
          "section",
          { class: "section" },
          h("h2", {}, "AI services"),
          settings.file_problem && h("p", { class: "notice" }, `${settings.file_problem} Fix it, then restart Attack Stack.`),
          settings.file && h("p", {}, `Loaded from ${settings.file}.`),
          settings.connections.length === 0 && editing !== "new" && h("p", {}, "You have not added a service yet."),
          h(
            "ul",
            { class: "connections" },
            settings.connections.map((c) =>
              h("li", { class: "panel connection" }, c.id === editing ? form(c) : summary(c)),
            ),
            editing === "new" && h("li", { class: "panel" }, form(null)),
          ),
          editing === null &&
            h(
              "div",
              { class: "actions" },
              h("button", { class: "button", "data-focus": "add", onclick: () => edit("new") }, "Add an AI service"),
            ),
          h(
            "p",
            { class: "soft small" },
            settings.remembers_keys
              ? "Keys you enter here are kept in your computer's credential store."
              : "This computer has no credential store, so keys you enter here are forgotten when Attack Stack closes.",
          ),
        ),
      ].filter(Boolean),
    );
    if (focus) body.querySelector(focus)?.focus();
  }

  function edit(id) {
    editing = id;
    render(id ? ".connection-form select, .connection-form input" : '[data-focus="add"]');
  }

  function update(next, message) {
    Object.assign(settings, next);
    announce(message);
  }

  function summary(connection) {
    const kind = KINDS[connection.kind];
    const outcome = h("div", { role: "status" });
    const test = h(
      "button",
      {
        class: "button",
        onclick: async () => {
          test.disabled = true;
          test.textContent = "Testing…";
          outcome.replaceChildren();
          try {
            const reply = await api("POST", `/connections/${connection.id}/test`);
            outcome.replaceChildren(
              reply.ok
                ? h(
                    "div",
                    { class: "test-result" },
                    h("p", {}, h("strong", {}, reply.message)),
                    h("p", {}, `Sample move: ${reply.sample.reason}`),
                    h("p", {}, `Sample explanation: ${reply.sample.explanation}`),
                  )
                : h("p", { class: "notice" }, reply.message),
            );
          } catch (error) {
            outcome.replaceChildren(h("p", { class: "notice" }, error.message));
          }
          test.disabled = false;
          test.textContent = "Test";
        },
      },
      "Test",
    );
    const buttons = h("div", { class: "actions" });
    const usual = connection.from_file
      ? [test]
      : [
          test,
          h("button", { class: "button", onclick: () => edit(connection.id) }, "Edit"),
          h("button", { class: "button", onclick: askToRemove }, "Remove"),
        ];
    buttons.append(...usual);

    function askToRemove() {
      const keep = h("button", { class: "button", onclick: () => buttons.replaceChildren(...usual) }, "Keep it");
      const remove = h("button", { class: "button danger", onclick: removeIt }, `Remove ${connection.name}`);
      buttons.replaceChildren(remove, keep);
      keep.focus();
    }

    async function removeIt() {
      try {
        update(await api("DELETE", `/connections/${connection.id}`), `${connection.name} removed.`);
        render('[data-focus="add"]');
      } catch (error) {
        outcome.replaceChildren(h("p", { class: "notice" }, error.message));
      }
    }

    return [
      h(
        "div",
        { class: "connection-main" },
        h(
          "div",
          {},
          h("h3", {}, connection.name),
          h("p", { class: "soft" }, `${kind.name.split(",")[0]}, ${connection.model}`),
          connection.from_file && h("p", { class: "soft small" }, "From your settings file"),
          missingKey(connection, kind),
        ),
        buttons,
      ),
      outcome,
    ];
  }

  function missingKey(connection, kind) {
    const say = (text) => h("p", { class: "lost" }, text);
    if (connection.key_problem === "looks_like_a_key") {
      return say(
        "key_env seems to hold the key itself. Put the key in a .env file next to ai-settings.toml, write only the variable's name in key_env, then restart Attack Stack.",
      );
    }
    if (connection.key_problem === "not_set") {
      return say(
        "No key was found under the name in key_env. Add that name and the key to a .env file next to ai-settings.toml, then restart Attack Stack.",
      );
    }
    if (!kind.needsKey || connection.has_key) return null;
    return say("The key is missing. Edit this service to add it.");
  }

  function form(connection) {
    const values = {
      kind: "openai",
      name: "",
      model: "",
      address: "",
      api_version: "",
      ...Object.fromEntries(Object.entries(connection ?? {}).filter(([, value]) => value != null)),
    };
    const problem = h("p", { class: "notice", role: "alert", hidden: true });
    const details = h("div", { class: "connection-form" });
    const text = (name, props = {}) => {
      const input = h("input", {
        value: values[name],
        autocomplete: "off",
        spellcheck: "false",
        ...props,
        oninput: () => (values[name] = input.value),
      });
      return input;
    };
    const save = h("button", { class: "button main", type: "submit" }, connection ? "Save changes" : "Add service");

    function renderDetails() {
      const kind = KINDS[values.kind];
      if (kind.address && !values.address) values.address = kind.defaultAddress ?? "";
      const keyHint = connection?.has_key
        ? "Leave this empty to keep the saved key. A new address needs the key again."
        : null;
      details.replaceChildren(
        ...[
          h(
            "div",
            { class: "form-row" },
            field(kind.model[0], text("model", { required: true }), kind.model[1]),
            field("Name", text("name", { placeholder: kind.name.split(",")[0] }), "What Attack Stack calls it."),
          ),
          kind.address && field(kind.address[0], text("address", { required: true, type: "url" }), kind.address[1]),
          field(kind.key, text("key", { type: "password", autocomplete: "new-password", required: kind.needsKey && !connection?.has_key }), keyHint),
          kind.version &&
            field("API version", text("api_version"), "Leave empty unless your organization requires a dated version."),
        ].filter(Boolean),
      );
    }
    values.key = "";
    renderDetails();

    return h(
      "form",
      {
        class: "connection-form",
        onsubmit: async (event) => {
          event.preventDefault();
          save.disabled = true;
          const data = { ...values, name: values.name.trim() || KINDS[values.kind].name.split(",")[0] };
          delete data.id;
          delete data.has_key;
          try {
            const reply = connection
              ? await api("PUT", `/connections/${connection.id}`, data)
              : await api("POST", "/connections", data);
            update(reply.settings, `${data.name} saved.`);
            editing = null;
            render('[data-focus="add"]');
          } catch (error) {
            problem.textContent = error.message;
            problem.hidden = false;
            save.disabled = false;
          }
        },
      },
      field(
        "Service",
        select(
          Object.entries(KINDS).map(([id, { name }]) => [id, name]),
          values.kind,
          (kind) => {
            values.kind = kind;
            values.address = "";
            renderDetails();
          },
        ),
      ),
      details,
      problem,
      h(
        "div",
        { class: "actions" },
        save,
        h("button", { class: "button", type: "button", onclick: () => edit(null) }, "Cancel"),
      ),
    );
  }

  return {
    element: h("div", { class: "page" }, topbar(h("a", { href: "#/" }, "Set up a run")), h("main", {}, body)),
  };
}
