const VERDICT = {
  defender: {
    side: "defender",
    title: "The defender stopped the attack",
    text: "The attacker is out, and every weakness they used is fixed.",
  },
  partial: {
    side: "defender",
    title: "The attacker is out, but a weakness remains",
    text: "The defender ended the attack without fixing everything the attacker used. Another attacker could start the same way.",
  },
  attacker: {
    side: "attacker",
    title: "The attacker got what they came for",
    text: "The defender did not close the path in time.",
  },
  unresolved: {
    side: "attacker",
    title: "The attacker can still get in",
    text: "The run ended before either side won. The attacker has not stolen anything yet, but nothing keeps them out.",
  },
};

/** How the run ended. Sometimes part of what the attacker wanted got out, or was damaged, before they were stopped. */
export function verdict({ outcome, part_lost: part, part_damaged: damaged }, scenario) {
  const usual = VERDICT[outcome];
  if (!part) return usual;
  const share = `${Math.round(part * 100)}% of the ${scenario.asset.toLowerCase()}`;
  if (outcome === "unresolved") {
    const harm = damaged ? `${share} are encrypted, and nothing keeps the attacker out.` : `The attacker already has ${share}, and nothing keeps them out.`;
    return { ...usual, text: `The run ended before either side won. ${harm}` };
  }
  const end =
    outcome === "defender"
      ? "The attacker is out, and every weakness they used is fixed."
      : "The attacker is out, but a weakness that they used remains.";
  if (damaged) {
    return {
      ...usual,
      title: `The attacker was cut off, but ${share} stayed encrypted`,
      text: "The attacker is out, but nobody has restored these files. Only a backup that the attacker cannot reach brings them back.",
    };
  }
  return { ...usual, title: `The attacker was cut off, but ${share} got out`, text: `${end} What they copied cannot be taken back.` };
}
