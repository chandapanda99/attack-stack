"""Built-in players. They need no AI, cost nothing and replay exactly for a given seed."""

from __future__ import annotations

import random

from .game import Decision, Run


def _taste(seed: int, move_id: str) -> float:
    """How much this run's players like a move. It differs per run, so runs take different routes."""
    return random.Random(f"{seed}/{move_id}").uniform(0.5, 1.5)


def choose(run: Run) -> Decision:
    """Pick among the moves that are possible now, favoring the ones that fit best."""
    options = run.options()
    weights = [m.weight(run.world) * _taste(run.seed, m.id) for m in options]
    # Avoid doing exactly the same thing twice in a row when there is a choice.
    previous = run.history(run.to_move)
    if previous and len(options) > 1:
        last = previous[-1].move.id
        weights = [
            w * 0.15 if m.id == last and run.to_move == "defender" else w
            for m, w in zip(options, weights, strict=True)
        ]
    if not any(weights):
        weights = [1.0] * len(options)
    move = run.rng.choices(options, weights)[0]
    return Decision(move.id, reason=move.why, plan=move.next_step)
