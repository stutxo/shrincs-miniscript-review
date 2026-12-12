"""Disposable nested-policy experiments. Supply RUN to invoke the draft interpreter."""

import argparse
from itertools import product
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from checks.fresh_spends import Placeholders, PublicFixtures, check_hashcover
from reference.capacity import Budget
from reference.composition import analyze_tree, compile_tree, completions
from reference.simulator import Simulator
from reference.spend import Order, Spend, complete, witness

EXAMPLE = "thresh(2,pk(shr(A)),a:pk(shr(B)),a:and_b(pk(shr(C)),a:pk(shr(D))))"
EITHER = "or_b(pk(shr(A)),a:pk(shr(B)))"
FALSE = "Script evaluated without error but finished with a false/empty top stack element"


def policy(backend, owners, separate):
    expr = EXAMPLE if owners == "ABCD" else EITHER
    labels = list(owners)
    if separate:
        for x in owners:
            expr = expr.replace(f"pk(shr({x}))", f"pk_by_mode(shr({x}),shr(R{x}))")
            labels.append("R" + x)
    return compile_tree(expr, {x: dict(hex=backend.key().hex(), owner=x[-1]) for x in labels})


def patterns(run, folder, backend, name, owners):
    """One digest per layout. Issue each offered signature once, then reuse the bytes."""
    separate = name == "selector"
    tree = policy(backend, owners, separate)
    spend = Spend.synthetic(tree, name, 0xFFFFFFFD, 10_000, (), 0)
    quotas = {pub: (1, 1) for pub in tree.public.values()}
    sim = Simulator.create(folder / (name + ".sqlite"), backend, quotas)
    offers, signatures = [], {}
    for owner, mode in product(owners, "FL"):
        key = "R" + owner if separate and mode == "L" else owner
        q = sim.quote(tree.public[key], mode, spend.digest, 0)
        offers.append(q.offer(key))
        signatures[owner, mode] = sim.issue(q)

    canonical, accepted = {}, {}
    for modes in product("-FL", repeat=len(owners)):
        word = "".join(modes)
        present = "".join(x for x, mode in zip(owners, modes) if mode != "-")
        if owners == "ABCD":
            a, b, c, d = (mode != "-" for mode in modes)
            valid = a + b + (c and d) == 2
            planned = present in ("AB", "ACD", "BCD")
        else:
            valid = bool(present)
            planned = len(present) == 1
        args = [b"" if m == "-" else signatures[x, m] for x, m in zip(owners, modes)]
        stack = witness(args[::-1] + [tree.script, spend.control])
        if run:
            raw = spend.serialize(stack)
            if valid:
                check_hashcover(run, spend, spend.prevout.hex(), raw.hex(), len(stack))
            else:
                result = subprocess.run(
                    [run / "check_tx"],
                    text=True,
                    capture_output=True,
                    check=True,
                    input=f"{spend.prevout.hex()} {raw.hex()}\n",
                )
                assert result.stdout.strip() == f"0 {len(stack)} {FALSE}", result.stdout
        if valid:
            accepted[word] = len(stack)
        if planned:
            assert valid
            canonical[word] = len(stack)
    assert sum(sim.counts().values()) == 2 * len(owners)
    total = 3 ** len(owners)
    message = spend.digest.hex()
    assert completions(tree, offers, message) == len(canonical)
    if owners == "ABCD":
        assert (len(canonical), len(accepted)) == (20, 36)
        subsets = [("A.F",), ("C.F",), ("A.F", "B.F", "C.F")]
        assert [completions(tree, offers, message, require=s) for s in subsets] == [6, 8, 0]
        assert "FFF-" in accepted and "FFF-" not in canonical
    else:
        assert (len(canonical), len(accepted)) == (4, 8)
        assert max(canonical.values()) == 5888
        assert max(accepted.values()) == accepted["LL"] == 11667
    span = f"{min(canonical.values())}..{max(canonical.values())}"
    print(
        f"{name:10} {len(tree.script):6} {total:7} {len(canonical):10} {len(accepted):6}"
        f" {total - len(accepted):6}   {span:15} {max(accepted.values()):6}"
    )
    return len(accepted), total - len(accepted)


def schedule(run, folder, backend, separate, rounds, *, mixed=False):
    """Independent budgets and fresh keys for each counterfactual."""
    family = "selector" if separate else "composite"
    name = family + str(rounds)
    tree = policy(backend, "ABCD", separate)
    quotas = {}
    for key, pub in tree.public.items():
        recovery = key.startswith("R")
        f_limit = 1 if mixed or key in ("A", "B") else 2
        allow_l = mixed and (recovery or not separate)
        quotas[pub] = (0 if recovery else f_limit, int(allow_l))
    sim = Simulator.create(folder / (name + ".sqlite"), backend, quotas)

    def analyze_remaining():
        used = sim.counts()
        budgets = {}
        for pub, (limit, long_limit) in quotas.items():
            runs = ((548, 1), (564, 1))[used[pub, "F"] : limit]
            budgets[pub] = Budget(runs, long_limit - used[pub, "L"])
        return analyze_tree(tree, budgets, horizon=rounds)

    initial = analyze_remaining()
    expected = (3, 1, 1) if mixed else (2, 2, 0)
    assert (initial.max_fresh, initial.only_f, initial.only_l) == expected
    row = initial.costs[rounds]
    if mixed:
        assert [r.min_long for r in initial.costs] == [0, 0, 1, 4]
        assert row.byte_schedule == ("FF--", "L-FF", "-LLL")
    else:
        assert row.byte_schedule == (("FF--",) if rounds == 1 else ("F-FF", "-FFF"))
    sizes, remaining = [], []
    for index, word in enumerate(row.byte_schedule):
        spend = Spend.synthetic(tree, name + str(index), 0xFFFFFFFD, 10_000, (), 0)
        quotes = []
        for x, mode in zip("ABCD", word, strict=True):
            key = "R" + x if separate and mode == "L" else x
            q = sim.quote(tree.public[key], mode, spend.digest, 0) if mode != "-" else None
            assert (q is None) == (mode == "-")
            quotes.append(q)
        args = tuple(reversed(quotes))
        stack = witness(
            [bytes(q.length) if q else b"" for q in args] + [tree.script, spend.control]
        )
        order = Order(spend, args, len(stack), len(stack))
        coin, raw = complete(sim, order)
        size = len(raw[92:-4])
        if run:
            check_hashcover(run, spend, coin.hex(), raw.hex(), size)
        sizes.append(size)
        remaining.append(analyze_remaining().max_fresh)
    assert sum(sizes) == row.witness_bytes
    assert remaining == list(reversed(range(rounds)))
    assert sum(sim.counts().values()) == {1: 2, 2: 6, 3: 8}[rounds]
    print(
        f"{family:10} {'F+L' if mixed else 'F':5} {' '.join(row.byte_schedule):15} "
        f"{str(sizes):20} {sum(sizes):5}   {remaining}"
    )
    return sizes


def compare(run=None):
    backend = PublicFixtures(run) if run else Placeholders()
    with TemporaryDirectory() as temp:
        folder = Path(temp)
        print("layout     script   cases  canonical   true  false   canonical W       max true W")
        outcomes = [
            patterns(run, folder, backend, name, owners)
            for name, owners in (("composite", "ABCD"), ("selector", "ABCD"), ("or_b", "AB"))
        ]
        print("layout     modes plans           witness bytes        total   capacity after each")
        for separate, delta in ((False, 0), (True, 230)):
            assert schedule(run, folder, backend, separate, 1) == [1319 + delta]
            assert schedule(run, folder, backend, separate, 2) == [1869 + delta, 1901 + delta]
            assert schedule(run, folder, backend, separate, 3, mixed=True) == [
                1319 + delta,
                7098 + delta,
                17556 + delta,
            ]
        assert outcomes == [(36, 45), (36, 45), (8, 1)]
    if run:
        print("Hashcover verified 80 true and 91 false cases plus 12 scheduled spends.")
    else:
        print("Offline placeholders only. Supply RUN for signature and Script verification.")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", nargs="?", type=Path, help="completed reproduce.sh --full directory")
    path = parser.parse_args().run
    compare(path.resolve() if path else None)
