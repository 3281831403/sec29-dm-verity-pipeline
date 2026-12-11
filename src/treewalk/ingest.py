"""Intake for hash-tree node lines.

A line has seven bar-separated fields: volume, level, node identifier, stored
hash, children, policy and covered bytes.  A node identifier is ``n`` followed by
four digits.  Children are ``-`` for a leaf, otherwise one to three node
identifiers separated by commas.  The hash is sixteen lower case hex digits, the
covered span is a plain decimal below a million.

The exporter sometimes shouts the policy in upper case, so the policy is folded
on the way in.  A malformed line never reaches the table and is counted under
exactly one of the nine refusal codes.
"""

from __future__ import annotations

import re

from . import Tally, VOLUMES

POLICIES = ("panic", "restart", "ignore", "log")
POLICY_SET = frozenset(POLICIES)
LEVEL_MAX = 3
BYTES_MAX = 999999
KIDS_MAX = 3
_NODE = re.compile(r"^n\d{4}$")
_HEX = re.compile(r"^[0-9a-f]{16}$")

#: Stable refusal codes, two planted lines per code in the canonical bad batch.
REJECT_CODES = (
    "bad_shape", "bad_device", "bad_level", "bad_node", "bad_hash",
    "bad_kids", "bad_fanout", "bad_policy", "bad_bytes",
)


def score_of(span, level):
    """Triage weight of one node."""
    return span // 512 + (LEVEL_MAX - level) * 10


def take(lines, tally=None):
    """Split raw lines into records; returns ``(records, refused)``.

    ``refused`` maps each refusal code to the number of lines rejected for it;
    the sum of its values is the number of lines that never became records.
    Every raw line costs one examination unit; every admitted record costs one
    additional unit for the record that is filed.
    """
    tally = Tally() if tally is None else tally
    records = []
    refused = {}

    def refuse(code):
        refused[code] = refused.get(code, 0) + 1

    for line in lines:
        tally.add(1)
        parts = line.strip().split("|")
        if len(parts) != 7:
            refuse("bad_shape")
            continue
        device, level_text, node, hash_text, kids_text, policy_text, bytes_text = parts
        if device not in VOLUMES:
            refuse("bad_device")
            continue
        if not level_text.isdigit():
            refuse("bad_level")
            continue
        level = int(level_text)
        if level > LEVEL_MAX:
            refuse("bad_level")
            continue
        if not _NODE.match(node):
            refuse("bad_node")
            continue
        if not _HEX.match(hash_text):
            refuse("bad_hash")
            continue
        if kids_text == "-":
            kids = []
        else:
            kids = kids_text.split(",")
            if any(not _NODE.match(kid) for kid in kids):
                refuse("bad_kids")
                continue
            if len(kids) > KIDS_MAX:
                refuse("bad_fanout")
                continue
        policy = policy_text.lower()
        if policy not in POLICY_SET:
            refuse("bad_policy")
            continue
        if not bytes_text.isdigit():
            refuse("bad_bytes")
            continue
        span = int(bytes_text)
        if span > BYTES_MAX:
            refuse("bad_bytes")
            continue
        tally.add(1)
        records.append({
            "id": len(records),
            "device": device,
            "level": level,
            "node": node,
            "hash": hash_text,
            "kids": kids,
            "policy": policy,
            "bytes": span,
            "score": score_of(span, level),
            "broken": 0,
        })
    return records, refused
