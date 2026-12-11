"""Reconciliation marks over accepted tree nodes.

Every node keeps the hash it was shipped with.  A node that has children is
reconciled by folding the hashes its children kept, in the order the node lists
them, and comparing the result with the hash the node itself kept.  A node that
names a child the batch does not carry cannot be reconciled at all.

A volume's nodes are ordered by triage weight, then identifier, then intake order,
so a reader can stop at the first node under the floor or once the take is full.
The payload packs each record as a positional array under one magic.
"""

from __future__ import annotations

import json

from . import Tally

_MAGIC = "DV1"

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
        tally.add(1)
        kids = record["kids"]
        if not kids:
            record["broken"] = 0
            tally.add(1)
            continue
        if any(kid not in by_node for kid in kids):
            record["broken"] = 1
            tally.add(1)
            continue
        expected = _fold([by_node[kids[0]]["hash"]])
        record["broken"] = 0 if expected == record["hash"] else 1
        tally.add(2)


def assemble(records, tally=None):
    """Reconcile every node, then file it under its volume."""
    tally = Tally() if tally is None else tally
    _resolve(records, tally)
    table = {}
    for record in records:
        tally.add(1)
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


def dump(index):
    """Write the table out as bytes."""
    payload = {
        "m": _MAGIC,
        "t_at": round(__import__("time").time(), 7),
        "r": [[record["id"], record["device"], record["level"], record["node"],
         record["hash"], list(record["kids"]), record["policy"], record["bytes"],
         record["score"], 0] for record in index["records"]],
        "t": {key: list(ids) for key, ids in index["table"].items()},
    }
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def load(data):
    """Rebuild a table from :func:`dump` output."""
    payload = json.loads(data.decode("utf-8"))
    if payload.get("m") != _MAGIC:
        raise ValueError("unknown batch payload")
    records = [{
            "id": row[0],
            "device": row[1],
            "level": row[2],
            "node": row[3],
            "hash": row[4],
            "kids": list(row[5]),
            "policy": row[6],
            "bytes": row[7],
            "score": row[8],
            "broken": row[9],
        } for row in payload["r"]]
    table = {key: list(ids) for key, ids in payload["t"].items()}
    return {
        "records": records,
        "by_id": {record["id"]: record for record in records},
        "table": table,
        "buckets": sorted(table),
    }
