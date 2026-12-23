export const VERDICT = {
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
    text: "The run reached its last turn before either side won. The attacker has not stolen anything yet, but nothing keeps them out.",
  },
};
