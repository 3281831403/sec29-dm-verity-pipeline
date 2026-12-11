"""Print every counted target beside its limit for this repository.

Usage, from the repository root::

    python tools/bench.py

The batch is generated below, so a reading moves only when the implementation
moves.  One line per target: value, comparison, limit, verdict.  The final line
is the same set of readings as JSON.
"""

from __future__ import annotations

import gc
import json
import random
import re
import sys
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from treewalk import Tally, index, pipeline  # noqa: E402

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


def readings():
    out = []
    lines = batch_with_rejects(21, CORPUS, BAD)
    reference = parse_reference(lines)

    tally = Tally()
    state = pipeline.open_batch(lines, capacity=CAPACITY, tally=tally)
    out.append(("intake units", tally.units, "<=", BUILD_MAX))
    report = pipeline.summary(state)
    out.append(("accepted records", report["accepted"], "==", ACCEPTED))
    out.append(("payload bytes", len(index.dump(state["index"])), "<=", BYTES_MAX))

    asked = pipeline.open_batch(lines, capacity=CAPACITY)
    scores = []
    for spec in make_specs(31, QUERIES):
        scores.append(f1(pipeline.ask(asked, spec)["hits"], reference_hits(reference, spec)))
    out.append(("mean overlap", round(sum(scores) / len(scores), 4), ">=", ACC_MIN))
    out.append(("question units", asked["tally"].units, "<=", QOPS_MAX))

    tight = pipeline.open_batch(lines, capacity=CAPACITY)
    for spec in make_specs(32, QUERIES, take=1):
        pipeline.ask(tight, spec)
    out.append(("take1 units", tight["tally"].units, "<=", QOPS_ONE_MAX))

    warm = pipeline.open_batch(lines, capacity=CAPACITY)
    warm_specs = [spec_at(BUCKETS[i % 3], FLOORS[i % 4], 5) for i in range(8)]
    before = warm["tally"].units
    first = [pipeline.ask(warm, spec)["hits"] for spec in warm_specs]
    first_cost = warm["tally"].units - before
    before = warm["tally"].units
    second = [pipeline.ask(warm, spec)["hits"] for spec in warm_specs]
    second_cost = warm["tally"].units - before
    out.append(("warm ratio", round(0.0 if not first_cost else second_cost / first_cost, 3),
                "<=", WARM_RATIO_MAX))
    wrong = sum(
        1 for spec, hits in zip(warm_specs, second)
        if ids(hits) != ids(reference_hits(reference, spec))
    )
    out.append(("warm mismatch", wrong + (0 if first == second else 1), "==", 0))

    large_lines = batch_with_rejects(71, LARGE_CORPUS, LARGE_BAD)
    large_reference = parse_reference(large_lines)
    large = pipeline.open_batch(large_lines, capacity=CAPACITY)
    large_scores = []
    for spec in make_specs(201, LARGE_QUERIES):
        large_scores.append(
            f1(pipeline.ask(large, spec)["hits"], reference_hits(large_reference, spec))
        )
    out.append(("tenfold overlap", round(sum(large_scores) / len(large_scores), 4),
                ">=", ACC_MIN))
    out.append(("tenfold units", large["tally"].units, "<=", LARGE_QOPS_MAX))

    memory_lines = batch_with_rejects(72, LARGE_CORPUS, LARGE_BAD)
    gc.collect()
    tracemalloc.start()
    memory_state = pipeline.open_batch(memory_lines, capacity=CAPACITY)
    for spec in make_specs(202, 100):
        pipeline.ask(memory_state, spec)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    out.append(("tenfold peak", peak, "<=", LARGE_MEM_MAX))

    faulty = pipeline.open_batch(bad_lines())
    out.append(("faulty refused", pipeline.summary(faulty)["rejected"], "==", 18))

    probe = pipeline.open_batch(make_lines(22, 80), capacity=CAPACITY)
    leaked = 0
    for spec in BAD_SPECS[:12]:
        try:
            answer = pipeline.ask(probe, spec)
            if answer.get("ok"):
                leaked += 1
        except Exception:
            leaked += 1
    out.append(("invalid accepted", leaked, "==", 0))

    one = pipeline.open_batch(make_lines(23, CORPUS), capacity=CAPACITY)
    two = pipeline.open_batch(make_lines(23, CORPUS), capacity=CAPACITY)
    out.append(("same payload", 1 if index.dump(one["index"]) == index.dump(two["index"]) else 0,
                "==", 1))
    out.append(("same summary", 1 if pipeline.summary_text(one) == pipeline.summary_text(two) else 0,
                "==", 1))
    out.append(("summary keys", len(pipeline.summary(one)), "==", len(EXPECTED_FIELDS)))
    return out


def main():
    print("%-22s %14s   %-12s %s" % ("target", "value", "threshold", "verdict"))
    failures = 0
    try:
        measured = readings()
    except Exception as exc:  # pragma: no cover - the shipped build can raise
        print("measurement failed: %r" % (exc,))
        return 1
    metrics = {}
    for name, value, op, limit in measured:
        if op == "<=":
            ok = value <= limit
        elif op == ">=":
            ok = value >= limit
        else:
            ok = value == limit
        failures += 0 if ok else 1
        metrics[name] = value
        print("%-22s %14s   %-12s %s" % (name, value, op + " " + str(limit),
                                         "PASS" if ok else "FAIL"))
    print("\n%d/%d targets met" % (len(measured) - failures, len(measured)))
    print("METRICS " + json.dumps(metrics, sort_keys=True))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
