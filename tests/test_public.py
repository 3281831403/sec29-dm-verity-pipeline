"""Public checks for the hash-tree reconciliation.

The trees below are generated deterministically, so a failure is reproducible.
Nothing here measures a budget; these checks pin the contract the counted targets
rest on: what a batch reports about itself, what a failure row looks like, how the
weight floor narrows a volume, and that a broken line never reaches the table.
"""

from __future__ import annotations

import json
import random
import re

from treewalk import pipeline

CORPUS = 420
BAD = 18
QUERIES = 34
CAPACITY = 8

LARGE_CORPUS = 4200
LARGE_BAD = 180
LARGE_QUERIES = 340

ACC_MIN = 0.95
QOPS_MAX = 451
QOPS_ONE_MAX = 470
WARM_RATIO_MAX = 0.05
BYTES_MAX = 31559
BUILD_MAX = 2762
LARGE_QOPS_MAX = 24903
LARGE_MEM_MAX = 3116455
ACCEPTED = CORPUS - BAD
LARGE_ACCEPTED = LARGE_CORPUS - LARGE_BAD

CAPACITIES = (0, 2, 4, 6)

VOLUMES = ("v-root", "v-data", "v-usr", "v-opt", "v-var")
BUCKETS = VOLUMES
POLICIES = ("panic", "restart", "ignore", "log")
FLOORS = (0, 30, 60, 90)
TAKE_MAX = 40
LEVEL_MAX = 3
BYTES_MAX_FIELD = 999999

_NODE = re.compile(r"^n\d{4}$")
_HEX = re.compile(r"^[0-9a-f]{16}$")

EXPECTED_FIELDS = {
    "accepted",
    "rejected",
    "reject_reasons",
    "records",
    "devices",
    "requests",
    "hits",
    "slot_hits",
    "slot_misses",
    "top_policies",
    "version",
}
HIT_FIELDS = {"id", "device", "level", "node", "policy", "bytes", "score"}
CODES = ("bad_shape", "bad_device", "bad_level", "bad_node", "bad_hash",
         "bad_kids", "bad_fanout", "bad_policy", "bad_bytes")


def _fold(hashes):
    acc = 0x243F6A8885A308D3
    for text in hashes:
        acc = (acc ^ int(text, 16)) & 0xFFFFFFFFFFFFFFFF
        acc = (acc * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
        acc ^= acc >> 31
    return "%016x" % acc


def _score(span, level):
    return span // 512 + (LEVEL_MAX - level) * 10


def make_lines(seed, n):
    """Deterministic trees: four leaves, two middles, one top, one root."""
    rng = random.Random(seed)
    out = []
    seq = [0]

    def new_id():
        seq[0] += 1
        return "n%04d" % seq[0]

    while len(out) < n:
        device = rng.choice(VOLUMES)
        policy = rng.choice(POLICIES)
        leaves = []
        for _ in range(4):
            leaves.append({
                "node": new_id(),
                "level": 3,
                "hash": "%016x" % rng.getrandbits(64),
                "kids": [],
                "bytes": rng.randrange(4096, 6145),
            })
        mids = []
        for start in (0, 2):
            group = leaves[start:start + 2]
            mids.append({
                "node": new_id(),
                "level": 2,
                "hash": "",
                "kids": [leaf["node"] for leaf in group],
                "bytes": sum(leaf["bytes"] for leaf in group),
            })
        top = {"node": new_id(), "level": 1, "hash": "",
               "kids": [mid["node"] for mid in mids],
               "bytes": sum(mid["bytes"] for mid in mids)}
        root = {"node": new_id(), "level": 0, "hash": "",
                "kids": [top["node"]], "bytes": top["bytes"]}
        tree = leaves + mids + [top, root]
        hashes = {leaf["node"]: leaf["hash"] for leaf in leaves}
        for node in mids + [top, root]:
            node["hash"] = _fold([hashes[kid] for kid in node["kids"]])
            hashes[node["node"]] = node["hash"]
        for _ in range(rng.randint(1, 2)):
            victim = rng.choice(leaves + mids)
            victim["hash"] = "%016x" % rng.getrandbits(64)
        for node in tree:
            policy_text = policy.upper() if rng.random() < 0.08 else policy
            out.append("|".join([
                device, str(node["level"]), node["node"], node["hash"],
                ",".join(node["kids"]) or "-", policy_text, str(node["bytes"]),
            ]))
    return out[:n]


def bad_lines():
    """Eighteen broken lines: two by each of the nine refusal codes."""
    d = "0123456789abcdef"
    return [
        "v-root|0|n0001|%s|n0002|panic" % d,
        "v-root|0|n0001|%s|n0002|panic|4096|x" % d,
        "v-boot|0|n0001|%s|n0002|panic|4096" % d,
        "V-ROOT|0|n0001|%s|n0002|panic|4096" % d,
        "v-root|4|n0001|%s|n0002|panic|4096" % d,
        "v-root|ten|n0001|%s|n0002|panic|4096" % d,
        "v-root|0|node1|%s|n0002|panic|4096" % d,
        "v-root|0|n1|%s|n0002|panic|4096" % d,
        "v-root|0|n0001|0123456789ABCDEF|n0002|panic|4096",
        "v-root|0|n0001|0123456789abcde|n0002|panic|4096",
        "v-root|0|n0001|%s|n0002;n0003|panic|4096" % d,
        "v-root|0|n0001|%s|zzz|panic|4096" % d,
        "v-root|0|n0001|%s|n0002,n0003,n0004,n0005|panic|4096" % d,
        "v-root|0|n0001|%s|n0002,n0003,n0004,n0005,n0006|panic|4096" % d,
        "v-root|0|n0001|%s|n0002|halt|4096" % d,
        "v-root|0|n0001|%s|n0002||4096" % d,
        "v-root|0|n0001|%s|n0002|panic|1000000" % d,
        "v-root|0|n0001|%s|n0002|panic|" % d,
    ]


def malformed_18():
    """Eighteen broken lines with the same spread as :func:`bad_lines`."""
    return list(bad_lines())


def batch_with_rejects(seed, total, bad):
    """A batch of ``total`` lines that carries ``bad`` broken ones."""
    good = make_lines(seed, total - bad)
    noisy = (bad_lines() * ((bad + 17) // 18))[:bad]
    half = len(good) // 2
    return good[:half] + noisy + good[half:]


def fold_lines(seed, n):
    """The batch with every policy shouted."""
    out = []
    for line in make_lines(seed, n):
        parts = line.split("|")
        parts[5] = parts[5].upper()
        out.append("|".join(parts))
    return out


def parse_reference(lines):
    """Independent reading of a batch, used as ground truth."""
    records = []
    for line in lines:
        parts = line.strip().split("|")
        if len(parts) != 7:
            continue
        device, level_text, node, hash_text, kids_text, policy, bytes_text = parts
        if device not in VOLUMES:
            continue
        if not level_text.isdigit() or int(level_text) > LEVEL_MAX:
            continue
        if not _NODE.match(node) or not _HEX.match(hash_text):
            continue
        if kids_text == "-":
            kids = []
        else:
            kids = kids_text.split(",")
            if any(not _NODE.match(kid) for kid in kids) or len(kids) > 3:
                continue
        policy = policy.lower()
        if policy not in POLICIES:
            continue
        if not bytes_text.isdigit() or int(bytes_text) > BYTES_MAX_FIELD:
            continue
        records.append({
            "id": len(records),
            "device": device,
            "level": int(level_text),
            "node": node,
            "hash": hash_text,
            "kids": list(kids),
            "policy": policy,
            "bytes": int(bytes_text),
            "score": _score(int(bytes_text), int(level_text)),
            "broken": 0,
        })
    _resolve(records)
    return records


def _resolve(records):
    by_node = {}
    for record in records:
        by_node[record["node"]] = record
    for record in records:
        kids = record["kids"]
        if not kids:
            record["broken"] = 0
            continue
        if any(kid not in by_node for kid in kids):
            record["broken"] = 1
            continue
        expected = _fold([by_node[kid]["hash"] for kid in kids])
        record["broken"] = 0 if expected == record["hash"] else 1


def _hit(record):
    return {
        "id": record["id"],
        "device": record["device"],
        "level": record["level"],
        "node": record["node"],
        "policy": record["policy"],
        "bytes": record["bytes"],
        "score": record["score"],
    }


def reference_hits(records, spec):
    got = [
        _hit(record) for record in records
        if record["device"] == spec["device"]
        and record["broken"] == 1
        and record["score"] >= spec["min_score"]
    ]
    got.sort(key=lambda hit: (-hit["score"], hit["node"], hit["id"]))
    return got[: spec["take"]]


def spec_at(device, floor, take):
    return {"device": device, "min_score": floor, "take": take}


def make_specs(seed, n, take=5):
    rng = random.Random(seed)
    return [spec_at(rng.choice(VOLUMES), rng.choice(FLOORS), take) for _ in range(n)]


def f1(got, want):
    got_ids = {hit["id"] for hit in got}
    want_ids = {hit["id"] for hit in want}
    if not want_ids:
        return 1.0 if not got_ids else 0.0
    if not got_ids:
        return 0.0
    common = len(got_ids & want_ids)
    if not common:
        return 0.0
    precision = common / len(got_ids)
    recall = common / len(want_ids)
    return 2 * precision * recall / (precision + recall)


def ids(hits):
    return [hit["id"] for hit in hits]


BAD_SPECS = [
    "not a question",
    None,
    17,
    {},
    {"device": VOLUMES[0], "min_score": 0},
    {"device": VOLUMES[0], "min_score": 0, "take": 5, "extra": 1},
    {"device": "", "min_score": 0, "take": 5},
    {"device": "v-boot", "min_score": 0, "take": 5},
    {"device": VOLUMES[0], "min_score": 0, "take": 0},
    {"device": VOLUMES[0], "min_score": 0, "take": 41},
    {"device": VOLUMES[0], "min_score": -1, "take": 5},
    {"device": VOLUMES[0], "min_score": 141, "take": 5},
    {"device": VOLUMES[0], "min_score": True, "take": 5},
    {"device": VOLUMES[0], "min_score": 0, "take": True},
    {"device": 4, "min_score": 0, "take": 5},
]


def test_batch_reports_clean_and_broken_lines():
    lines = make_lines(11, 46) + bad_lines()
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert report["accepted"] == 46
    assert report["rejected"] == 18
    assert report["records"] == 46
    assert sum(report["reject_reasons"].values()) == 18


def test_hit_shape_and_ranking():
    lines = make_lines(12, 420)
    reference = parse_reference(lines)
    state = pipeline.open_batch(lines)
    spec = spec_at(BUCKETS[0], 0, 5)
    answer = pipeline.ask(state, spec)
    assert answer["ok"] is True
    hits = answer["hits"]
    assert isinstance(hits, list)
    want = reference_hits(reference, spec)
    assert want
    assert [hit["id"] for hit in hits] == [hit["id"] for hit in want]
    for hit in hits:
        assert set(hit) == HIT_FIELDS
        assert isinstance(hit["id"], int) and not isinstance(hit["id"], bool)
        assert isinstance(hit["score"], int)
        assert hit["device"] == BUCKETS[0]
    order = [(-hit["score"], hit["node"], hit["id"]) for hit in hits]
    assert order == sorted(order)


def test_floor_narrows_the_bucket():
    lines = make_lines(13, 160)
    reference = parse_reference(lines)
    state = pipeline.open_batch(lines)
    spec = spec_at(BUCKETS[1], FLOORS[2], 8)
    got = pipeline.ask(state, spec)["hits"]
    assert [hit["id"] for hit in got] == [hit["id"] for hit in reference_hits(reference, spec)]
    assert all(hit["score"] >= FLOORS[2] for hit in got)


def test_broken_lines_stay_out_of_the_payload():
    good = make_lines(14, 24)
    lines = good[:12] + bad_lines() + good[12:]
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert report["accepted"] == 24
    assert report["rejected"] == 18
    assert report["records"] == 24


def test_summary_column_set():
    lines = make_lines(15, 40)
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert set(report) == EXPECTED_FIELDS
    assert report["version"] == "1"
    assert report["accepted"] == 40
    assert isinstance(report["top_policies"], list)
    assert len(report["top_policies"]) <= 3
    assert json.loads(pipeline.summary_text(state)) == report
