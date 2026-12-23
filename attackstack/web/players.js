import { api } from "./api.js";
import { select } from "./dom.js";

export const RULES = "Built-in rules";

/** A picker for who fills a role: the built-in rules or one of the user's AI services. */
export function rolePicker(settings, role, onerror) {
  const options = [["", RULES], ...settings.connections.map((c) => [c.id, c.name])];
  return select(options, settings.roles[role] ?? "", async (id) => {
    try {
      Object.assign(settings, await api("PUT", "/roles", { roles: { [role]: id || null } }));
      onerror("");
    } catch (error) {
      onerror(error.message);
    }
  });
}

export function playerName(settings, role) {
  return settings.connections.find((c) => c.id === settings.roles[role])?.name ?? RULES;
}
