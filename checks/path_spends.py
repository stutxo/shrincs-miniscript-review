"""Exercise every supported vote pattern in each selected full-key tree."""

import argparse
from concurrent.futures import ProcessPoolExecutor
from itertools import repeat
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from checks.fresh_spends import Placeholders, PublicFixtures, execute
from checks.paths import (
    GOALS,
    OWNERS,
    PLANS,
    expression,
    inventory_trees,
    overhead,
    solve,
    supports,
)
from reference.script import compile_policy
from reference.simulator import Simulator
from reference.spend import preview, tagged, witness


def merkle(tree, keys):
    """Build the root and bottom-up sibling list for each leaf."""
    if isinstance(tree, str):
        leaf = compile_policy(expression(tree), keys)
        return bytes.fromhex(leaf.leaf_hash), {tree: ()}
    (left, lp), (right, rp) = (merkle(branch, keys) for branch in tree)
    root = tagged(b"TapBranch", b"".join(sorted([left, right])))
    return root, {
        **{s: path + (right,) for s, path in lp.items()},
        **{s: path + (left,) for s, path in rp.items()},
    }


def label(family, owner, mode):
    key = ("R" if family == "separate" and mode == "L" else "") + owner
    return key + "." + mode


def stale_trial(run, old, new):
    """Keep the first owner's old response while using the other leaf and proof."""
    first, args1 = old
    second, args2 = new
    assert first.prevout == second.prevout and first.serialize() == second.serialize()
    assert first.digest != second.digest and args1[-1] != args2[-1]
    if run:
        stack = witness([*args2[:-1], args1[-1], second.leaf.script, second.control])
        line = f"{second.prevout.hex()} {second.serialize(stack).hex()}\n"
        result = subprocess.run(
            [run / "check_tx"], input=line, text=True, capture_output=True, check=True
        )
        assert result.stdout.strip() == f"0 {len(stack)} Invalid SHRINCS signature", result.stdout


def trial(run, folder, job):
    backend = PublicFixtures(run) if run else Placeholders()
    family, goal = job
    special = inventory_trees()
    peak, tree = special[goal] if goal in special else solve(family, goal)
    ids = list(OWNERS)
    if family == "separate":
        ids += ["R" + k for k in OWNERS]
    public = {k: backend.key() for k in ids}
    keys = {k: dict(hex=p.hex(), owner=k[-1]) for k, p in public.items()}
    root, paths = merkle(tree, keys)
    tag = f"{family}-{goal}"
    # These limits apply to the whole tree, never independently to each leaf.
    limit = {"any": 1, "alice": 2, "partner": 2, "fresh": 4, "three-F": 3, "two-F": 2}[goal]
    sim = Simulator.create(
        folder / (tag + ".sqlite"),
        backend,
        {p: (1 if k == "A" and goal == "alice" else limit, 4) for k, p in public.items()},
    )
    responses = {}
    observed = {}
    unsigned = None
    for shape, siblings in sorted(paths.items()):
        for pattern in PLANS:
            if not supports(shape, pattern):
                continue
            labels = [label(family, k, m) for k, m in zip(OWNERS, pattern, strict=True) if m != "-"]
            report, order = preview(
                sim, expression(shape), keys, labels, tag=tag, siblings=siblings
            )
            expected = pattern.replace("-", "") if "-" in shape else pattern
            assert order is not None and report["votes"] == expected
            spend = order.spend
            assert spend.prevout[8:] == b"\x22\x52\x20" + root
            if unsigned is None:
                unsigned = spend.serialize()
            assert unsigned == spend.serialize()
            args = execute(run, sim, public, report, order)
            measured = report["witness_bytes"] - sum(len(arg) + 3 for arg in args if arg)
            assert measured == overhead(family, shape, len(siblings)) <= peak
            for name, arg in zip(report["arguments"], args, strict=True):
                if name:
                    identity = name, spend.digest
                    assert (name in report["uses"]) == (identity not in responses)
                    assert responses.setdefault(identity, arg) == arg
            observed[shape, pattern] = spend, args
    assert {p for _, p in observed} == set(PLANS)
    assert len(responses) == sum(sim.counts().values())
    if goal == "partner":
        stale_trial(run, observed["DD-", "FF-"], observed["D-D", "F-F"])
    counts = sim.counts()
    f_counts = tuple(counts[public[k], "F"] for k in OWNERS)
    l_counts = tuple(counts[public[k if family == "composite" else "R" + k], "L"] for k in OWNERS)
    assert max(f_counts) == limit
    return len(observed), len(responses), f_counts, l_counts


def compare(run=None):
    jobs = [("composite", "any")] + [("separate", g) for g in (*GOALS, *inventory_trees())]
    with TemporaryDirectory() as temp:
        if run:
            with ProcessPoolExecutor(max_workers=4) as workers:
                rows = list(workers.map(trial, repeat(run), repeat(Path(temp)), jobs))
        else:
            rows = [trial(None, Path(temp), job) for job in jobs]
    print("catalog     layout      witnesses    responses    F(A,B,C)     L(A,B,C)")
    for (family, goal), (n, issued, f_counts, l_counts) in zip(jobs, rows, strict=True):
        print(f"{family:11} {goal:10} {n:10} {issued:12}    {f_counts}    {l_counts}")
    assert sum(row[0] for row in rows) == 88
    if run:
        print("Hashcover accepted 88 witnesses and rejected the stale cross-leaf response.")
    else:
        print("Offline placeholder checks only. Supply RUN for signature and Script verification.")
    return dict(zip(jobs, rows, strict=True))


def main():
    if not __debug__:
        raise SystemExit("Run without -O.")
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("run", type=Path, nargs="?", help="completed reproduce.sh --full directory")
    args = cli.parse_args()
    path = args.run.resolve() if args.run else None
    compare(path)


if __name__ == "__main__":
    main()
