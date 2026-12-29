/** An error whose message can be shown to the user. `fields` says what to change in each field, if the server knows. */
export class ApiError extends Error {
  constructor(message, fields = null) {
    super(message);
    this.fields = fields;
  }
}

export async function api(method, path, body) {
  let response;
  try {
    response = await fetch(`/api${path}`, {
      method,
      headers: { "X-Attack-Stack": "1", "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError("Attack Stack is not running any more. Start it again, then reload.");
  }
  const data = await response.json().catch(() => null);
  if (!response.ok) {
    throw new ApiError(data?.detail ?? "Something went wrong inside Attack Stack. Try again.", data?.fields);
  }
  return data;
}

const LEVEL = "attack-stack.level";

export const level = {
  get: () => (localStorage.getItem(LEVEL) === "professional" ? "professional" : "learning"),
  set: (value) => localStorage.setItem(LEVEL, value),
  options: [
    ["learning", "Learning"],
    ["professional", "Professional"],
  ],
};
