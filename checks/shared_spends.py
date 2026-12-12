"""Execute the selected shared-budget schedules with disposable keys, or placeholders."""

import argparse
from concurrent.futures import ProcessPoolExecutor
from itertools import repeat
from pathlib import Path
from tempfile import TemporaryDirectory

from checks.fresh_spends import Placeholders, PublicFixtures, execute
from checks.path_spends import merkle
from checks.paths import expression, inventory_trees
from checks.shared import CYCLE, MIXED, frontier
from reference.capacity import Budget
from reference.script import compile_policy
from reference.shared import Request, analyze_batch
from reference.simulator import F_LENGTHS, Simulator
from reference.spend import preview, tagged

STRICT = "and_v(v:pk_f(shr(B)),pk_cap(shr(A),548))"
OPEN = "and_v(v:pk_f(shr(C)),pk(shr(A)))"
NO_CAP = 0xFFFFFFFF


def expressions(tree):
    if isinstance(tree, str):
        return expression(tree)
    return tuple(map(expressions, tree))


def fixtures(folder, backend, name, quotas):
    public = {key: backend.key() for key in quotas}
    keys = {key: dict(hex=p.hex(), owner=key[-1]) for key, p in public.items()}
    limits = {public[k]: q for k, q in quotas.items()}
    sim = Simulator.create(folder / (name + ".sqlite"), backend, limits)

    def snapshot():
        counts = sim.counts()
        return {
            p: Budget(tuple((n, 1) for n in F_LENGTHS[counts[p, "F"] : f]), l_max - counts[p, "L"])
            for p, (f, l_max) in limits.items()
        }

    return keys, public, sim, snapshot


def issue_steps(run, name, parts, tree, root, cap, batch):
    keys, public, sim, snapshot = parts
    sizes, digests = [], set()
    for i, step in enumerate(batch.cheapest):
        report, order = preview(
            sim,
            step.expression,
            keys,
            step.uses,
            tag=f"{name}-{i}",
            siblings=step.siblings,
            max_witness_bytes=cap,
        )
        assert order is not None and order.spend.prevout[8:] == b"\x22\x52\x20" + root
        assert report["witness_bytes"] == step.witness_bytes <= cap
        assert tuple(report["arguments"]) == step.arguments
        assert order.spend.digest not in digests
        digests.add(order.spend.digest)
        execute(run, sim, public, report, order)
        sizes.append(step.witness_bytes)
        left = len(batch.cheapest) - i - 1
        if left:
            tail = analyze_batch([Request(tree, cap)] * left, keys, snapshot())
            assert tail is not None and batch.cheapest[i + 1] in tail.first
    assert sum(sim.counts().values()) == len(sizes) * 2
    return sizes


def trial(run, folder, job):
    name, layout, cap, starts = job
    backend = PublicFixtures(run) if run else Placeholders()
    if name.startswith("cap-"):
        # Same A in two siblings. A's first F is 548 bytes and the second is 564.
        parts = fixtures(folder, backend, name, {"A": (2, 0), "B": (1, 0), "C": (1, 0)})
        keys, _, _, snapshot = parts
        tree = STRICT, OPEN
        hashes = [bytes.fromhex(compile_policy(e, keys).leaf_hash) for e in tree]
        root = tagged(b"TapBranch", b"".join(sorted(hashes)))
        rounds = 1 if name == "cap-greedy" else 2
        batch = analyze_batch([Request(tree)] * rounds, keys, snapshot())
        assert batch.cheapest[0].expression == (OPEN if rounds == 1 else STRICT)
        sizes = issue_steps(run, name, parts, tree, root, cap, batch)
        assert sizes == ([1244] if rounds == 1 else [1250, 1260])
        assert analyze_batch([Request(tree)], keys, snapshot()) is None
        return sizes, tuple(step.uses for step in batch.cheapest)

    if layout == "HHH":
        quotas = {k: (1, 1) for k in "ABC"}
    else:
        quotas = {k: (1, 0) for k in "ABC"} | {"R" + k: (0, 1) for k in "ABC"}
    parts = fixtures(folder, backend, name, quotas)
    keys, _, sim, snapshot = parts
    tree = expressions(layout)
    root, _ = merkle(layout, keys)
    initial = snapshot()
    batch = analyze_batch([Request(tree, cap)] * 3, keys, initial)
    assert batch.min_long == 3
    assert len({x.uses for x in batch.first}) == starts
    if cap == NO_CAP:
        assert batch.min_peak == 6578
    else:
        assert batch.min_peak == cap
        assert analyze_batch([Request(tree, cap - 1)] * 3, keys, initial) is None
    assert not any(sim.counts().values())
    sizes = issue_steps(run, name, parts, tree, root, cap, batch)
    assert all(c <= 1 for c in sim.counts().values())
    if cap == NO_CAP:
        assert (sum(sizes), max(sizes)) == (19730, 11807)
    else:
        assert max(sizes) == cap
    return sizes, tuple(step.uses for step in batch.cheapest)


def compare(run=None):
    one = frontier("separate", CYCLE)
    both = frontier("separate", MIXED)
    jobs = [
        ("composite", "HHH", 6488, 6),
        ("selectors", "DDD", 6665, 6),
        ("parity-sum", inventory_trees()["two-F"][1], NO_CAP, 12),
        ("parity-peak", inventory_trees()["two-F"][1], 6578, 6),
        ("all-246", one[0][2], 6577, 6),
        ("one-248", one[1][2], 6545, 3),
        ("one-307", one[2][2], 6513, 3),
        ("both-248", both[1][2], 6576, 6),
        ("both-280", both[2][2], 6545, 6),
        ("cap-greedy", None, NO_CAP, None),
        ("cap-joint", None, NO_CAP, None),
    ]
    with TemporaryDirectory() as temp:
        if run:
            with ProcessPoolExecutor(max_workers=4) as workers:
                rows = list(workers.map(trial, repeat(run), repeat(Path(temp)), jobs))
        else:
            rows = [trial(None, Path(temp), job) for job in jobs]
    print("layout      peak limit  starts   witness bytes          total   requests in time order")
    for (name, _, cap, starts), (sizes, schedule) in zip(jobs, rows, strict=True):
        words = " ".join("+".join(uses) for uses in schedule)
        print(
            f"{name:11} {cap if cap != NO_CAP else '-':>10} {starts or '-':>7}   "
            f"{str(sizes):21} {sum(sizes):6}   {words}"
        )
    assert sum(len(sizes) for sizes, _ in rows) == 30
    if run:
        print("Hashcover verified 30 fresh spends. Retries consumed no additional slots.")
    else:
        print("Offline placeholders only. Supply RUN for signature and Script verification.")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O.")
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("run", type=Path, nargs="?", help="completed reproduce.sh --full directory")
    path = cli.parse_args().run
    compare(path.resolve() if path else None)
