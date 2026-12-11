"""Bounded store for assembled failure lists.

The key is the whole question.  A full store retires its least recently touched
resident before admitting a new one, so a review that revisits a volume soon
after asking about it finds the answer still warm.  Capacity zero disables the
store entirely.

A stored list is never handed out by reference.  Both the list and every hit
dict are copied on fetch (and copies are stored on keep), which keeps a caller
that edits or empties its result from poisoning the next answer.
"""

from __future__ import annotations


class Slot:
    """A bounded LRU store for assembled answer lists."""

    __slots__ = ("capacity", "_order", "_items", "hits", "misses")

    def __init__(self, capacity=8):
        self.capacity = int(capacity)
        self._order = []
        self._items = {}
        self.hits = 0
        self.misses = 0

    @staticmethod
    def _copy(hits):
        return [dict(hit) for hit in hits]

    def fetch(self, key):
        if key in self._items:
            self.hits += 1
            self._order.remove(key)
            self._order.append(key)
            return self._copy(self._items[key])
        self.misses += 1
        return None

    def keep(self, key, hits):
        if self.capacity <= 0:
            return
        if key in self._items:
            self._order.remove(key)
        self._items[key] = self._copy(hits)
        self._order.append(key)
        while len(self._order) > self.capacity:
            retired = self._order.pop(0)
            self._items.pop(retired, None)

    def counters(self):
        return {"hits": self.hits, "misses": self.misses, "size": len(self._items)}

    def resident(self):
        return list(self._order)
