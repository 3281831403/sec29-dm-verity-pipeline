"""Hash-tree reconciliation marks over accepted tree nodes.

Every node keeps the hash it was shipped with.  A node that has children is
reconciled by folding the hashes its children kept, in the order the node lists
them, and comparing the result with the hash the node itself kept.  A node that
names a child the batch does not carry cannot be reconciled at all.

A volume's nodes are ordered by triage weight, then identifier, then intake order,
so a reader can stop at the first node under the floor or once the take is full.
The payload packs each record as a positional array under one magic and is fully
deterministic: the same table always dumps to the same bytes and loading those
bytes reproduces a table whose dump is byte-for-byte identical.
"""

from __future__ import annotations

import json

from . import Tally

_MAGIC = "DV1"

# Positional layout of a record row in the packed payload.
_ROW_ID = 0
_ROW_DEVICE = 1
_ROW_LEVEL = 2
_ROW_NODE = 3
_ROW_HASH = 4
_ROW_KIDS = 5
_ROW_POLICY = 6
_ROW_BYTES = 7
_ROW_SCORE = 8
_ROW_BROKEN = 9


def _fold(hashes):
    """Fold the child hashes of one node into the hash it should carry."""
    acc = 0x243F6A8885A308D3
    for text in hashes:
        acc = (acc ^ int(text, 16)) & 0xFFFFFFFFFFFFFFFF
        acc = (acc * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
        acc ^= acc >> 31
    return "%016x" % acc


def _resolve(records, tally):
    """Reconcile every node against the children the batch carries."""
    by_node = {}
    for record in records:
        by_node[record["node"]] = record
    for record in records:
        tally.add(1)  # one node reconciled
        kids = record["kids"]
        if not kids:
            # A leaf carries no child hashes; its stored hash is its own.
            record["broken"] = 0
            continue
        if any(kid not in by_node for kid in kids):
            record["broken"] = 1
            continue
        expected = _fold([by_node[kid]["hash"] for kid in kids])
        record["broken"] = 0 if expected == record["hash"] else 1
        tally.add(len(kids))  # one fold step per child hash touched


def assemble(records, tally=None):
    """Reconcile every node, then file it under its volume."""
    tally = Tally() if tally is None else tally
    _resolve(records, tally)
    table = {}
    for record in records:
        tally.add(1)  # one record filed into its volume bucket
        key = record["device"]
        table.setdefault(key, []).append(record["id"])
    for ids in table.values():
        ids.sort(key=lambda rid: (-records[rid]["score"],
                                  records[rid]["node"], rid))
    return {
        "records": list(records),
        "by_id": {record["id"]: record for record in records},
        "table": table,
        "buckets": sorted(table),
    }


def _row(record):
    return [record["id"], record["device"], record["level"], record["node"],
            record["hash"], list(record["kids"]), record["policy"],
            record["bytes"], record["score"], int(record["broken"])]


def dump(index):
    """Write the table out as deterministic bytes."""
    payload = {
        "m": _MAGIC,
        "r": [_row(record) for record in index["records"]],
        "t": {key: list(ids) for key, ids in index["table"].items()},
    }
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def load(data):
    """Rebuild a table from :func:`dump` output.

    The returned table has the same shape as :func:`assemble`, so it can be
    answered through the same query path.  Re-dumping the result yields exactly
    the input bytes.
    """
    payload = json.loads(data.decode("utf-8"))
    if payload.get("m") != _MAGIC:
        raise ValueError("unknown batch payload")
    rows = payload["r"]
    records = [{
        "id": row[_ROW_ID],
        "device": row[_ROW_DEVICE],
        "level": row[_ROW_LEVEL],
        "node": row[_ROW_NODE],
        "hash": row[_ROW_HASH],
        "kids": list(row[_ROW_KIDS]),
        "policy": row[_ROW_POLICY],
        "bytes": row[_ROW_BYTES],
        "score": row[_ROW_SCORE],
        "broken": int(row[_ROW_BROKEN]),
    } for row in rows]
    table = {key: list(ids) for key, ids in payload["t"].items()}
    return {
        "records": records,
        "by_id": {record["id"]: record for record in records},
        "table": table,
        "buckets": sorted(table),
    }
