"""Issue only the selected responses in each independent two-spend scenario."""

import argparse
from concurrent.futures import ProcessPoolExecutor
from itertools import product, repeat
from pathlib import Path
from tempfile import TemporaryDirectory

from checks.fresh_spends import Placeholders, PublicFixtures, execute
from checks.path_spends import merkle
from checks.shared_spends import expressions, fixtures
from checks.uncertainty import CAP, LAYOUTS, PAIRS, TIMES, enumerate_plans
from reference.shared import Request
from reference.spend import preview
from reference.uncertainty import Stage, protect


def scenario(family, layout, public, timing):
    tree = expressions(layout)
    cases = []
    for pair in PAIRS:
        allowed = frozenset(
            (public["R" + k if family == "separate" and m == "L" else k], m)
            for k in pair
            for m in "FL"
        )
        cases.append(Stage(Request(tree, CAP, allowed=allowed)))
    return Stage(Request(tree, CAP), tuple(cases), timing)


def trial(run, folder, job):
    family, name, timing, starter, case = job
    layout = LAYOUTS[family][name]
    quotas = (
        {k: (1, 1) for k in "ABC"}
        if family == "composite"
        else ({k: (1, 0) for k in "ABC"} | {"R" + k: (0, 1) for k in "ABC"})
    )
    backend = PublicFixtures(run) if run else Placeholders()
    keys, public, sim, snapshot = fixtures(
        folder, backend, f"{family}-{name}-{timing}-{starter}-{case}", quotas
    )
    root, _ = merkle(layout, keys)
    problem = scenario(family, layout, public, timing)
    advice = protect(problem, keys, snapshot())
    decision = advice.strategy
    if starter:
        decision = min(
            (d for d in advice.options if d.now.pools == ((public[starter], "F"),)),
            key=lambda d: d.worst,
        )
    assert not any(sim.counts().values())

    def prepare(step, tag):
        report, order = preview(
            sim,
            step.expression,
            keys,
            step.uses,
            tag=tag,
            siblings=step.siblings,
            max_witness_bytes=CAP,
        )
        assert order is not None and order.spend.prevout[8:] == b"\x22\x52\x20" + root
        assert report["witness_bytes"] == step.witness_bytes
        assert tuple(report["arguments"]) == step.arguments
        return report, order

    # No use of the case index to choose a response until disclosure.
    initial = decision.now
    cached = None
    if timing is None:
        step = initial.complete
        assert all(o.witness == step for o in decision.outcomes)
        report, order = prepare(step, "current")
        execute(run, sim, public, report, order)
    elif timing == 1:
        (pool,) = initial.pools
        _, sample = prepare(decision.outcomes[0].witness, "current")
        digest = sample.spend.digest
        assert sample.spend.leaf.leaf_hash == initial.leaf_hash
        cached = sim.issue(sim.quote(*pool, digest, 0))
        # Probe all possible completions without issuing any other signature.
        for alternative in decision.outcomes:
            report, order = prepare(alternative.witness, "current")
            assert order.spend.digest == digest
            matches = [q for q in order.arguments if q and (q.public, q.mode) == pool]
            assert len(matches) == 1 and matches[0].token is None
            assert len(report["fresh_requests"]) == 1
    else:
        assert initial.leaf_hash is None and not initial.pools
    assert sum(sim.counts().values()) == (2 if timing is None else timing)

    # The next pair is now known. Complete this spend and the next distinct one.
    outcome = decision.outcomes[case]
    current = outcome.witness
    if timing is not None:
        report, order = prepare(current, "current")
        args = execute(run, sim, public, report, order)
        if cached is not None:
            assert cached in args
    assert sum(sim.counts().values()) == 2
    second = outcome.future.now.complete
    assert {x.split(".")[0][-1] for x in second.uses} == set(PAIRS[case])
    next_report, next_order = prepare(second, "next")
    assert order.spend.digest != next_order.spend.digest
    execute(run, sim, public, next_report, next_order)
    counts = sim.counts()
    assert sum(counts.values()) == 4 and max(counts.values()) == 1
    total = current.witness_bytes + second.witness_bytes
    assert total <= decision.worst
    return total, sum(n for (_, m), n in counts.items() if m == "L")


def compare(run=None):
    rows = []
    for family in ("composite", "separate"):
        for name in LAYOUTS[family]:
            for timing in TIMES:
                starters = (
                    "ABC"
                    if timing == 1 and name in ("threshold", "early", "any-first")
                    else (None,)
                )
                rows.extend((family, name, timing, k) for k in starters)
    jobs = [(*row, i) for row, i in product(rows, range(3))]
    with TemporaryDirectory() as temp:
        if run:
            with ProcessPoolExecutor(max_workers=8) as workers:
                results = list(workers.map(trial, repeat(run), repeat(Path(temp)), jobs))
        else:
            results = [trial(None, Path(temp), job) for job in jobs]
    print("catalog     layout       reveal      next AB   next AC   next BC   worst bytes   max L")
    for i, (family, name, timing, starter) in enumerate(rows):
        totals, longs = zip(*results[3 * i : 3 * i + 3])
        expected, _, min_long = enumerate_plans(
            family, LAYOUTS[family][name], timing, starter=starter
        )
        assert (max(totals), max(longs)) == (expected, min_long)
        when = {0: "before", 1: "one", None: "complete"}[timing]
        if starter:
            when = f"{starter}.F"
        a, b, c = totals
        print(f"{family:11} {name:12} {when:9} {a:9} {b:9} {c:9} {max(totals):13} {max(longs):7}")
    assert len(jobs) == 81 and sum(t == 1 for _, _, t, _, _ in jobs) == 39
    if run:
        print("Hashcover verified 162 spends. All 39 early responses were retained byte for byte.")
    else:
        print("Offline placeholders only. Supply RUN for signature and Script verification.")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O.")
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("run", type=Path, nargs="?", help="completed reproduce.sh --full directory")
    path = cli.parse_args().run
    compare(path.resolve() if path else None)
