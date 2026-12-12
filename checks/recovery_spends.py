"""Try retained, revised and interrupted requests on disposable two-spend fixtures."""

import argparse
from concurrent.futures import ProcessPoolExecutor
from dataclasses import replace
from itertools import product, repeat
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from checks.fresh_spends import Placeholders, PublicFixtures, execute
from checks.path_spends import merkle
from checks.recovery import LAYOUTS, best, limit, quotas
from checks.shared_spends import fixtures
from checks.uncertain_spends import scenario
from checks.uncertainty import CAP, PAIRS
from reference.recovery import assess
from reference.shared import analyze_batch
from reference.simulator import Simulator, StaleQuote
from reference.spend import preview, witness

STOCKS = ((2, 1, 1), (1, 2, 1), (2, 2, 1))
EVENTS = ("retained", "revised", "interrupted")


class StopAfterReservation:
    def sign(self, public, digest, counter):
        assert counter == 0
        raise InterruptedError


def interrupt(path, sim, quote):
    """Fail inside the backend, then reopen the same committed ledger."""
    try:
        Simulator(path, StopAfterReservation()).issue(quote)
    except InterruptedError:
        pass
    else:
        raise AssertionError("expected an interruption")
    reopened = Simulator(path, sim.backend)
    assert reopened.quote(*quote.identity) is None
    try:
        reopened.issue(quote)
    except StaleQuote:
        return reopened
    raise AssertionError("unexpected second reservation")


def change_output(spend):
    # Same outpoint, sequence, leaf and hash type. Pay one more satoshi in fees.
    amount = int.from_bytes(spend.output[:8], "little")
    return replace(spend, output=(amount - 1).to_bytes(8, "little") + spend.output[8:])


def stale_witness(run, spend, args):
    """Check the same complete witness against the revised transaction."""
    revised = change_output(spend)
    assert revised.digest != spend.digest
    stack = witness([*args, spend.leaf.script, spend.control])
    answer = subprocess.run(
        [run / "check_tx"],
        input=f"{revised.prevout.hex()} {revised.serialize(stack).hex()}\n",
        text=True,
        capture_output=True,
        check=True,
    )
    assert answer.stdout.strip() == f"0 {len(stack)} Invalid SHRINCS signature", answer.stdout


def trial(run, folder, job):
    starters, name, stock, event, index = job
    family, layout = LAYOUTS[name]
    label = f"{starters}-{name}-{stock}-{event}-{index}"
    path = folder / (label + ".sqlite")
    backend = PublicFixtures(run) if run else Placeholders()
    keys, public, sim, snapshot = fixtures(folder, backend, label, quotas(family, stock))
    root, _ = merkle(layout, keys)
    problem = scenario(family, layout, public, len(starters))
    limits = [limit(family, public)]
    plans = assess(problem, keys, snapshot(), allowances=limits)
    # Choose once before either observation. Also exercise the best weaker
    # openings where full recovery is impossible, including their failed cases.
    if starters == "A":
        chosen = (
            best(plans, public, "A", "all")
            or best(plans, public, "A", "revision")
            or best(plans, public, "A", "retained")
        )
    else:
        (chosen,) = (
            p
            for p in plans
            if set(p.opening.pools) == {(public[k], "F") for k in starters}
            and p.last == (public["B"], "F")
        )

    def prepare(step, tag, fee=10_000):
        report, order = preview(
            sim,
            step.expression,
            keys,
            step.uses,
            tag=tag,
            fee=fee,
            siblings=step.siblings,
            max_witness_bytes=CAP,
        )
        assert order is not None and order.spend.prevout[8:] == b"\x22\x52\x20" + root
        assert report["witness_bytes"] == step.witness_bytes
        assert tuple(report["arguments"]) == step.arguments
        return report, order

    _, sample = prepare(chosen.retained[0].current, "current")
    original = sample.spend
    assert original.leaf.leaf_hash == chosen.opening.leaf_hash
    assert not any(sim.counts().values())
    receipts = {}
    for k in starters:
        q = sim.quote(public[k], "F", original.digest, 0)
        assert q.length == 548
        if event == "interrupted" and k == starters[-1]:
            sim = interrupt(path, sim, q)
        else:
            receipts[q] = sim.issue(q)
            sim = Simulator(path, backend)
            assert sim.issue(q) == receipts[q]
        assert sim.counts()[public[k], "F"] == 1
    assert sum(sim.counts().values()) == len(starters)

    # Only now use the observed pair. Check a revision against a new batch
    # search starting with the actual post-reservation balances.
    schedule = getattr(chosen, event)[index]
    revised = event == "revised"
    if revised:
        changed = change_output(original)
        assert changed.digest != original.digest
        for quote, response in receipts.items():
            assert not backend.verify(quote.public, changed.digest, response)
        batch = analyze_batch(
            [problem.request, problem.cases[index].request], keys, snapshot(), allowances=limits
        )
        assert (batch is None) == (schedule is None)
        if batch:
            assert sum(s.witness_bytes for s in batch.cheapest) == schedule.total
    if schedule is None:
        assert sum(sim.counts().values()) == len(starters)
        return None

    report, order = prepare(schedule.current, "current", 10_000 + int(revised))
    spend = order.spend
    assert spend.prevout == original.prevout
    assert spend.serialize() == (change_output(original) if revised else original).serialize()
    kept = 0 if revised else len(receipts)
    assert len(report["fresh_requests"]) == 2 - kept
    args = execute(run, sim, public, report, order)
    assert sum(response in args for response in receipts.values()) == kept
    if kept:
        assert spend.digest == original.digest
    if event == "retained" and run:
        stale_witness(run, spend, args)
    if event == "interrupted" and starters[-1] + ".F" in schedule.current.uses:
        assert spend.digest != original.digest and spend.leaf.leaf_hash != original.leaf.leaf_hash

    second = schedule.following
    assert {s.split(".")[0][-1] for s in second.uses} == set(PAIRS[index])
    report, order = prepare(second, "next")
    assert order.spend.outpoint != original.outpoint and order.spend.digest != spend.digest
    execute(run, sim, public, report, order)
    counts = sim.counts()
    assert sum(counts.values()) == 4 + len(starters) - kept
    assert sum(n for (_, mode), n in counts.items() if mode == "L") <= 1
    for quote, response in receipts.items():
        assert sim.issue(quote) == response and sim.counts() == counts
    if event == "interrupted":
        assert sim.quote(*chosen.last, original.digest, 0) is None
    return schedule.total


def compare(run=None):
    rows = list(product(("A",), LAYOUTS, STOCKS, EVENTS))
    rows.extend(product(("AB",), LAYOUTS, STOCKS[1:], EVENTS))
    jobs = [(*row, i) for row, i in product(rows, range(3))]
    with TemporaryDirectory() as tmp:
        if run:
            with ProcessPoolExecutor(max_workers=8) as workers:
                values = list(workers.map(trial, repeat(run), repeat(Path(tmp)), jobs))
        else:
            values = [trial(None, Path(tmp), job) for job in jobs]
    print("Early F order, then total witness bytes of both spends by next pair. One L allowed.")
    print("early  layout       stock  event             AB      AC      BC")
    for i, (starters, name, stock, event) in enumerate(rows):
        group = values[3 * i : 3 * i + 3]
        missing = [pair for pair, value in zip(PAIRS, group) if value is None]
        expected = []
        if stock == (1, 2, 1) and event != "retained":
            expected = ["AC"]
            if starters == "AB":
                if event == "revised":
                    expected = list(PAIRS)
                elif name in ("pairs", "split-pairs"):
                    expected = ["AB", "AC"]
        if stock == (2, 1, 1) and event == "interrupted" and name in ("threshold", "selectors"):
            expected = ["BC"]
        assert missing == expected
        a, b, c = stock
        print(
            f"{starters:6} {name:12} {a}{b}{c}    {event:11}",
            "".join(f"{v or '-':>8}" for v in group),
        )
    assert len(jobs) == 180 and values.count(None) == 28
    print(
        "180 trials. 28 stopped after the early reservations. All 152 completions retried exactly."
    )
    if run:
        print(
            "Hashcover accepted 304 spends and rejected 60 unchanged witnesses on revised outputs."
        )
    else:
        print("Offline placeholders only. Supply RUN to verify signatures and Script.")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O.")
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("run", type=Path, nargs="?", help="completed reproduce.sh --full directory")
    path = cli.parse_args().run
    compare(path.resolve() if path else None)
