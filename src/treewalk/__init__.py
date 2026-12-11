"""Hash-tree reconciliation for read-only volumes.

Stages exchange plain dicts.  These shapes are the frozen contract:

    Record = {"id": int, "device": str, "level": int, "node": str, "hash": str,
              "kids": list[str], "policy": str, "bytes": int,
              "score": int, "broken": int}
    Hit    = {"id": int, "device": str, "level": int, "node": str,
              "policy": str, "bytes": int, "score": int}
    Spec   = {"device": str, "min_score": int, "take": int}

``device`` is one of :data:`VOLUMES`.  A tree runs from level zero at the root down
to level three, which holds the data blocks.  ``kids`` lists a node's children in
the order they were folded, empty at level three.  ``bytes`` is how much the node
covers.  ``score`` is an integer triage weight built from the covered span and the
level.  ``broken`` is one when the node's stored hash does not add up.

Stages charge abstract units for the items they touch.  A caller may pass a
:class:`Tally`; without one a throw-away tally is charged, so accounting never
survives a call and two runs of one batch read the same.
"""

from __future__ import annotations

__all__ = ["Tally", "VOLUMES", "__version__"]

__version__ = "1"

VOLUMES = ("v-root", "v-data", "v-usr", "v-opt", "v-var")


class Tally:
    """Abstract work units charged by the stages that touch items."""

    __slots__ = ("units",)

    def __init__(self):
        self.units = 0

    def add(self, amount=1):
        amount = int(amount)
        if amount > 0:
            self.units += amount

    def reset(self):
        self.units = 0

    def __repr__(self):  # pragma: no cover - debugging aid
        return "Tally(units=%d)" % self.units
