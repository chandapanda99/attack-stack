import { h } from "./dom.js";
import { ApiError } from "./api.js";
import { startScreen } from "./screens/start.js";
import { runScreen } from "./screens/run.js";
import { resultsScreen } from "./screens/results.js";
import { settingsScreen } from "./screens/settings.js";
import { libraryScreen } from "./screens/library.js";
import { builderScreen } from "./screens/builder.js";

const screens = {
  "#/": startScreen,
  "#/run": runScreen,
  "#/results": resultsScreen,
  "#/ai": settingsScreen,
  "#/scenarios": libraryScreen,
  "#/scenario": builderScreen,
};

const root = document.getElementById("app");
let leave = null;
let visit = 0;

async function show() {
  const thisVisit = ++visit;
  leave?.();
  leave = null;
  const screen = screens[location.hash || "#/"] ?? startScreen;
  let view;
  try {
    view = await screen();
  } catch (error) {
    if (!(error instanceof ApiError)) throw error;
    view = { element: h("main", { class: "page" }, h("p", { class: "notice" }, error.message)) };
  }
  if (thisVisit !== visit) return view.leave?.();
  leave = view.leave;
  root.replaceChildren(view.element);
  window.scrollTo(0, 0);
  const heading = root.querySelector("h1");
  document.title = heading ? `${heading.textContent} | Attack Stack` : "Attack Stack";
  heading?.setAttribute("tabindex", "-1");
  heading?.focus({ preventScroll: true });
}

window.addEventListener("hashchange", show);
show();
