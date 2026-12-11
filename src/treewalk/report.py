"""Batch summary.

Eleven fixed keys and nothing else: the intake counters, the table totals, the
two store counters, the three busiest policies and a version.  The text form is
the same document with sorted keys, so two runs over one batch render byte for
byte the same text; refused questions never touch these counters.
"""

from __future__ import annotations

import json


def _busiest(records):
    counts = {}
    for record in records:
        key = record["policy"]
        counts[key] = counts.get(key, 0) + 1
    return sorted(counts, key=lambda key: (-counts[key], key))[:3]


def digest(state):
    """Collect the eleven fixed summary fields for a batch state."""
    stats = state["stats"]
    slot = state.get("slot")
    if slot is None:
        slot_counters = {"hits": 0, "misses": 0}
    else:
        slot_counters = slot.counters()
    refused = stats.get("reject_reasons", {})
    accepted = int(stats.get("accepted", len(state["index"]["records"])))
    return {
        "accepted": accepted,
        "rejected": int(stats.get("rejected", sum(refused.values()))),
        "reject_reasons": dict(refused),
        "records": int(stats.get("records", accepted)),
        "devices": list(state["index"]["buckets"]),
        "requests": int(stats.get("requests", 0)),
        "hits": int(stats.get("hits", 0)),
        "slot_hits": int(slot_counters["hits"]),
        "slot_misses": int(slot_counters["misses"]),
        "top_policies": _busiest(state["index"]["records"]),
        "version": "1",
    }


def render(report):
    """Render a summary as deterministic text."""
    return json.dumps(report, indent=1, sort_keys=True)
