"""End to end wiring for one reconciliation.

``open_batch`` turns a batch of raw lines into the state every later call works
against; ``ask`` answers one question; ``summary`` and ``summary_text`` expose the
batch summary.  A refused question never reaches the assembly stage, so it cannot
move a counter, charge a unit or warm the store.

Accounting has two scopes.  A ``tally`` passed to :func:`open_batch` records the
intake and reconciliation work of building the batch (the "交账" reading); the
state always owns a fresh query tally in ``state["tally"]`` that records only the
work spent answering questions.  Without a passed tally the build meter is
throw-away, so answering readings are independent of build cost.
"""

from __future__ import annotations

from . import Tally
from .cache import Slot
from . import index as index_mod
from . import ingest as ingest_mod
from . import query as query_mod
from . import report as report_mod

DEFAULT_CAPACITY = 8


def open_batch(lines, capacity=DEFAULT_CAPACITY, tally=None):
    """Build the state for one batch."""
    build_tally = Tally() if tally is None else tally
    records, refused = ingest_mod.take(lines, build_tally)
    table = index_mod.assemble(records, build_tally)
    rejected = sum(refused.values())
    accepted = len(records)
    return {
        "capacity": int(capacity),
        "records": records,
        "index": table,
        "slot": Slot(capacity),
        "tally": Tally(),
        "stats": {
            "seen": len(lines),
            "accepted": accepted,
            "rejected": rejected,
            "reject_reasons": dict(refused),
            "requests": 0,
            "hits": 0,
        },
    }


def restore(data, capacity=DEFAULT_CAPACITY):
    """Rebuild a queryable state from :func:`treewalk.index.dump` bytes.

    The packed payload carries the accepted records and the ranked buckets but
    not the intake refusal ledger, so the restored state starts with a clean
    ledger; answering behaviour and re-dump bytes are identical to the original.
    """
    table = index_mod.load(data)
    count = len(table["records"])
    return {
        "capacity": int(capacity),
        "records": table["records"],
        "index": table,
        "slot": Slot(capacity),
        "tally": Tally(),
        "stats": {
            "seen": count,
            "accepted": count,
            "rejected": 0,
            "reject_reasons": {},
            "requests": 0,
            "hits": 0,
        },
    }


def ask(state, spec):
    """Answer one question; ``{"ok": bool, "reason": str, "hits": [...]}``.

    Malformed questions are refused before any state is touched: the request and
    hit counters, the slot counters and the query tally all stay unchanged.
    """
    ok, reason = query_mod.validate(spec)
    if not ok:
        return {"ok": False, "reason": reason, "hits": []}
    hits = query_mod.answer(state["index"], state["slot"], spec, state["tally"])
    state["stats"]["requests"] += 1
    state["stats"]["hits"] += len(hits)
    return {"ok": True, "reason": "", "hits": hits}


def summary(state):
    """Return the batch summary for a state."""
    return report_mod.digest(state)


def summary_text(state):
    """Return the rendered batch summary for a state."""
    return report_mod.render(report_mod.digest(state))
