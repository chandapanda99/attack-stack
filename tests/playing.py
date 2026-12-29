"""Ways for tests to play a run move by move."""

from attackstack.engine.game import Decision, Run, Turn


def one_by_one(run: Run, *moves: str) -> Turn | None:
    """Let each move end before the next one begins, whichever side makes it. Returns the last result."""
    turn = None
    for id_ in moves:
        run.to_move = run.scenario.move(id_).side
        run.begin(Decision(id_, "", ""))
        turn = None
        while turn is None:
            # The other side does nothing in the meantime.
            run.to_move = None
            turn = run.land()
    return turn


def at_once(run: Run, attacker: str, defender: str = "") -> Run:
    """Each side makes its own moves in this order, whenever it is free. Stops when a side that is free has none left."""
    left = {"attacker": attacker.split(), "defender": defender.split()}
    while run.outcome is None and left[run.to_move]:
        run.play(Decision(left[run.to_move].pop(0), "", ""))
    return run


def turn_of(run: Run, move: str) -> Turn:
    return next(t for t in run.turns if t.move.id == move)
