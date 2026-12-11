"""Question checking and failure-list assembly.

A question names one volume, a floor on the triage weight and a take.  The check
is strict: exactly those three keys, a volume of the documented set, a floor on
the weight scale and a take inside the documented window.  A refused question is
not a request and moves nothing: the pipeline validates before it reaches this
module, so a malformed spec never touches the store, the tally or the counters.

Assembly walks a volume already ordered by weight and stops at the first node
under the floor or once the take is filled.  Only nodes the reconciliation
marked broken are collected, so rejected lines and healthy nodes never appear.
"""

from __future__ import annotations

from . import Tally, VOLUMES

SCORE_MAX = 140
TAKE_MAX = 40
_FIELDS = frozenset(("device", "min_score", "take"))


def validate(spec):
    """Return ``(ok, reason)`` for one question without touching any state."""
    if not isinstance(spec, dict):
        return False, "bad_shape"
    if set(spec.keys()) != _FIELDS:
        return False, "bad_fields"
    device = spec["device"]
    if not isinstance(device, str) or device not in VOLUMES:
        return False, "bad_device"
    floor = spec["min_score"]
    # ``bool`` is a subclass of ``int`` but is not a weight.
    if isinstance(floor, bool) or not isinstance(floor, int):
        return False, "bad_level"
    if floor < 0 or floor > SCORE_MAX:
        return False, "bad_level"
    take = spec["take"]
    if isinstance(take, bool) or not isinstance(take, int):
        return False, "bad_take"
    if take < 1 or take > TAKE_MAX:
        return False, "bad_take"
    return True, ""


# Backwards-compatible alias for the loose check the baseline exposed.
def accept(spec):
    return validate(spec)


def _view(record):
    return {"id": record["id"],
            "device": record["device"],
            "level": record["level"],
            "node": record["node"],
            "policy": record["policy"],
            "bytes": record["bytes"],
            "score": record["score"]}


def answer(index, slot, spec, tally=None):
    """Assemble the answer for an already checked question."""
    tally = Tally() if tally is None else tally
    bucket = spec["device"]
    key = (spec["device"], spec["min_score"], spec["take"])
    ready = slot.fetch(key)
    if ready is not None:
        return ready
    tally.add(1)  # one question assembled on a cold store
    hits = []
    by_id = index["by_id"]
    for rid in index["table"].get(bucket, ()):
        tally.add(1)  # one ranked node examined
        record = by_id[rid]
        if record["score"] < spec["min_score"]:
            # The bucket is sorted by descending score; nothing later qualifies.
            break
        if record["broken"] != 1:
            continue
        hits.append(_view(record))
        tally.add(1)  # one failure row emitted
        if len(hits) >= spec["take"]:
            break
    slot.keep(key, hits)
    return hits
