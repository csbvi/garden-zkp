"""The sweep: what is counted and what is timed, in order of importance."""

from concurrent.futures import ThreadPoolExecutor

BASE = dict(slots=8, nodes=2, prior=2, deposits=8, forced=19, history=32, refresh=4, shape="node")

# One instance of each building block, at two nodes, two decisions, eight slots
# and 128 members. A batch then has 419 places, so its depth is 9.
PARTS = {
    "signature": "Signature()",
    "order slot, scans excluded": "Slot(2, 7, 9, 32, 2, 4)",
    "note path, 9 + 1 + 32 hashes": "NotePath(9, 32)",
    "key exchange": "Exchange()",
    "key leaf": "KeyLeaf()",
    "account leaf": "AccountLeaf(2)",
    "tree node": "Path(1)",
    "grant commitment": "Grant(2, 4)",
    "ticket commitment": "Ticket()",
    "salt": "Salt()",
    "floor division with remainder": "Floor(64)",
    "record, 49 words": "Record(49)",
    "record commitment only": "RecordLeaf(54)",
    "plain record commitment": "Plain(49)",
    "record exactly as drafted, 49 words": "DraftRecord(49)",
    "chained hash of 8 fields": "Chain(8)",
    "chained hash of 109 fields": "Chain(109)",
    "chained hash of 45 fields": "Chain(45)",
    "wide digest of 45 fields": "Digest(45)",
    "wide digest of 110 fields": "Digest(110)",
    "8 scalars as 16 limbs": "Direct(8)",
    "selection among 128": "Select(128)",
    "batch proof, 32 of 128 records": "Batch(32, 128, 8, 2, 2)",
    "batch proof, 64 of 128 records": "Batch(64, 128, 8, 2, 2)",
    "exit, 8 notes": "Exit(8, 128, 2, 9, 32)",
    "exit, 1 note": "Exit(1, 128, 2, 9, 32)",
}


def execute(args, store, label, count, measure, main_template):
    steps = args.plan.split(",")
    failed = False
    if "parts" in steps:
        with ThreadPoolExecutor(3) as pool:
            for name, value in zip(PARTS, pool.map(count, PARTS.values())):
                store(args.out, "parts", name, value)
    if "counts" in steps:
        points = [dict(BASE, members=m, cipher="cached", forced=f) for m in (4, 8, 16) for f in (2, 8, 19)]
        points += [dict(BASE, members=m, cipher=c) for m in (4, 8, 16) for c in ("daily", "split")]
        points += [dict(BASE, members=8, cipher="cached") | change for change in (
            dict(slots=4), dict(slots=16), dict(nodes=1), dict(nodes=3), dict(prior=1), dict(prior=3),
            dict(deposits=1), dict(history=20), dict(refresh=1))]
        points += [dict(BASE, members=m, cipher="cached") for m in (3, 10, 32)]
        with ThreadPoolExecutor(args.jobs) as pool:
            for point, value in zip(points, pool.map(lambda p: count(main_template(p)), points)):
                store(args.out, "counts", label(point), value)
    if "contributors" in steps:
        # Shape A with N nodes against shape B with N backed nodes. One compile
        # at a time. The last two are checks that no fit uses.
        points = [dict(BASE, members=m, cipher="cached", shape=shape, nodes=n) for m in (4, 8)
                  for shape, sizes in (("node", (4, 8, 16)), ("contributor", (2, 4, 8))) for n in sizes]
        points += [dict(BASE, members=16, cipher="cached", shape="contributor", nodes=4),
                   dict(BASE, members=16, cipher="cached", nodes=4)]
        for name in [f"Poseidon({n})" for n in range(2, 17)] + ["Cipher(3)", "Cipher(6)"]:
            store(args.out, "widths", name, count(name))
        for point in points:
            store(args.out, "counts", label(point), count(main_template(point)))
    if "large" in steps:
        # One at a time: these compiles need several gigabytes each.
        for forced in (2, 8, 19):
            point = dict(BASE, members=128, cipher="cached", forced=forced)
            try:
                store(args.out, "counts", label(point), count(main_template(point)))
            except RuntimeError as error:
                store(args.out, "counts", label(point), dict(failed=str(error)[-500:]))
                failed = True
    for step in steps:
        # For example cached:10:3:2 is variant B, M=10, three runs, level 2.
        if step.count(":") != 3:
            continue
        cipher, members, repeats, level = step.split(":")
        point = dict(BASE, members=int(members), cipher=cipher)
        record = measure(point, repeats=int(repeats), traffic=not args.no_traffic, level=int(level),
                         emit=lambda r, key=f"{label(point)} level={level}": store(args.out, "timed", key, r))
        failed |= record["status"] != "complete"
    return failed
