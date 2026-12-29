/** Create an element. Text is always inserted as text, never as HTML. */
export function h(tag, props = {}, ...children) {
  const element = document.createElement(tag);
  setProps(element, props);
  element.append(...children.flat(Infinity).filter((child) => child != null && child !== false));
  return element;
}

export function svg(tag, props = {}, ...children) {
  const element = document.createElementNS("http://www.w3.org/2000/svg", tag);
  setProps(element, props);
  element.append(...children);
  return element;
}

function setProps(element, props) {
  for (const [name, value] of Object.entries(props)) {
    if (value == null || value === false) continue;
    if (name.startsWith("on")) element.addEventListener(name.slice(2), value);
    else if (name === "vars") {
      for (const [key, setting] of Object.entries(value)) element.style.setProperty(key, setting);
    } else if (name === "value") element.value = value;
    else element.setAttribute(name, value === true ? "" : value);
  }
}

export function announce(text) {
  document.getElementById("announcer").textContent = text;
}

let ids = 0;

/** A visible label with its control and an optional hint. */
export function field(label, control, hint) {
  const id = `field-${++ids}`;
  control.id = id;
  const help = hint && h("p", { class: "soft small", id: `${id}-hint` }, hint);
  if (help) control.setAttribute("aria-describedby", help.id);
  return h("div", { class: "field" }, h("label", { for: id }, label), control, help);
}

export function select(options, value, onchange) {
  const element = h(
    "select",
    { onchange: () => onchange?.(element.value) },
    options.map(([id, text]) => h("option", { value: id }, text)),
  );
  element.value = value;
  return element;
}

/** Two or more short options shown side by side. */
export function choice(label, options, value, onchange) {
  const name = `choice-${++ids}`;
  return h(
    "fieldset",
    { class: "choice" },
    h("legend", { class: "visually-hidden" }, label),
    options.map(([id, text]) =>
      h(
        "label",
        {},
        h("input", {
          type: "radio",
          name,
          value: id,
          checked: id === value,
          onchange: () => onchange(id),
        }),
        text,
      ),
    ),
  );
}

/** One thing to turn on or off, with what it means. */
export function check(label, detail, checked, onchange) {
  const input = h("input", { type: "checkbox", checked, onchange: () => onchange(input.checked) });
  const help = h("span", { class: "soft small", id: `check-${++ids}` }, detail);
  input.setAttribute("aria-describedby", help.id);
  return h("label", { class: "check" }, input, h("strong", {}, label), help);
}

/** Give the user text as a file. */
export function download(name, text, type = "text/plain") {
  const url = URL.createObjectURL(new Blob([text], { type }));
  h("a", { href: url, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function topbar(...children) {
  return h(
    "header",
    { class: "topbar" },
    h("a", { class: "brand", href: "#/" }, h("img", { src: "icon.svg", alt: "" }), "Attack Stack"),
    ...children,
  );
}

export function duration(seconds) {
  const two = (number) => String(number).padStart(2, "0");
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor(seconds / 60) % 60;
  return `${hours ? `${hours}:${two(minutes)}` : minutes}:${two(seconds % 60)}`;
}

export function spokenDuration(seconds) {
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor(seconds / 60) % 60;
  const rest = seconds % 60;
  return [hours && `${hours} h`, minutes && `${minutes} min`, (rest || seconds < 60) && `${rest} s`].filter(Boolean).join(" ");
}

/** How long something usually takes, in whole minutes. */
export function about(seconds) {
  return `about ${Math.max(1, Math.round(seconds / 60))} min`;
}
