"""Enumerate two-spend strategies and certify lower bounds for one early signature."""

from functools import cache
from itertools import product

from checks.paths import FAMILIES, PLANS, catalog, leaves, overhead, supports

PAIRS = ("AB", "AC", "BC")
TIMES = (0, 1, None)  # next pair revealed before, during, after this spend
CAP = 7000
ONE_LONG = 3 * 551 + 5780
TWO_LONG = 2 * 551 + 2 * 5780
PARITY = (("FFF", "FLL"), ("LFL", "LLF"))
EARLY = ("FFF", (("LF-", "L-F"), ("-FL", "DDD")))
ANY_FIRST = ("FFF", (("DDD", ("FL-", "LF-")), (("F-L", "L-F"), ("-FL", "-LF"))))
LAYOUTS = {
    "composite": {"threshold": "HHH", "pairs": ("-HH", ("HH-", "H-H"))},
    "separate": {
        "selectors": "DDD",
        "pairs": ("-DD", ("DD-", "D-D")),
        "parity": PARITY,
        "early": EARLY,
        "any-first": ANY_FIRST,
    },
}
LAYOUTS["model32"] = LAYOUTS["separate"]


def choices(family, tree):
    """Map every concrete (leaf, signers and modes) to its modeled witness bytes."""
    prices = {}
    for name, depth in leaves(tree):
        for word in PLANS:
            if supports(name, word):
                size = (
                    overhead(family, name, depth) + 551 * word.count("F") + 5780 * word.count("L")
                )
                prices[name, word] = min(size, prices.get((name, word), size))
    assert {word for _, word in prices} == set(PLANS)
    return {action: price for action, price in prices.items() if price <= CAP}


def enumerate_plans(family, tree, timing, *, starter=None):
    """Direct two-row enumeration, independent of the scenario planner."""
    options = choices(family, tree)
    cases = {}
    for ((leaf, first), w1), ((_, second), w2) in product(options.items(), repeat=2):
        if any(x != "-" and x == y for x, y in zip(first, second)):
            continue  # each pool can issue just one new signature
        pair = "".join(x for x, m in zip("ABC", second) if m != "-")
        if timing == 0:
            starts = [()]
        elif timing == 1:
            starts = [
                (leaf, i, m)
                for i, m in enumerate(first)
                if m != "-" and (starter is None or ("ABC"[i] == starter and m == "F"))
            ]
        else:
            starts = [(leaf, first)]
        for start in starts:
            row = cases.setdefault(start, {}).setdefault(pair, [])
            row.append((w1 + w2, max(w1, w2), (first + second).count("L")))
    feasible = [x for x in cases.values() if set(x) == set(PAIRS)]
    return tuple(
        min(max(min(row[i] for row in case[pair]) for pair in PAIRS) for case in feasible)
        for i in range(3)
    )


def lower_bound(family):
    """Relax coverage to just the early leaf and one future leaf per observation.

    Contract unused branches. These are all depth multisets for up to four leaves.
    The early signer can be named A by symmetry. See UNCERTAINTY.md.
    """
    shapes = catalog(family)

    @cache
    def least(depth, patterns):
        return min(
            (overhead(family, s, depth) for s in shapes if all(supports(s, p) for p in patterns)),
            default=float("inf"),
        )

    # Schedules with two L items already exceed our examples, even before overhead.
    bound = TWO_LONG
    for early in shapes:
        if not all(supports(early, p) for p in ("FF-", "F-F")):
            continue
        bc = ["-FL", "-LF"]
        if supports(early, "FL-") or supports(early, "F-L"):
            bc.append("-FF")  # use the sole L in the current message instead
        for depths in ((0,), (1, 1), (1, 2, 2), (2, 2, 2, 2), (1, 2, 3, 3)):
            for d in set(depths):
                rest = list(depths)
                rest.remove(d)
                opening = overhead(family, early, d)
                for last in bc:
                    required = ("LF-", "L-F", last)
                    for slots in product(range(len(depths)), repeat=3):
                        # Position zero is the early leaf, also usable on a later request.
                        groups = [
                            tuple(p for p, j in zip(required, slots) if j == i)
                            for i in range(len(depths))
                        ]
                        if not all(supports(early, p) for p in groups[0]):
                            continue
                        costs = [opening] if groups[0] else []
                        costs.extend(least(depth, p) for depth, p in zip(rest, groups[1:]) if p)
                        bound = min(bound, ONE_LONG + opening + max(costs))
    return bound


def any_first_bound(family):
    """Relax mixed coverage to an upper bound on patterns per unit of tree space."""
    mixed = {p for p in PLANS if "F" in p and "L" in p}
    # Keep one all-F-capable leaf and at most six mixed leaves. Depth <= 6.
    entries = [
        (overhead(family, s, d), d, sum(supports(s, p) for p in mixed), all(x in "HDF" for x in s))
        for s in catalog(family)
        for d in range(7)
    ]
    bound = TWO_LONG
    for price in sorted({row[0] for row in entries}):
        density = max(n * 2**d for cost, d, n, _ in entries if cost <= price)
        for opening, depth, count, all_f in entries:
            if not all_f:
                continue
            need = 6 - (count if opening <= price else 0)
            if need * 64 <= (64 - 2 ** (6 - depth)) * density:
                bound = min(bound, ONE_LONG + opening + price)
    return bound


def main():
    if not __debug__:
        raise SystemExit("Run without -O.")
    print("Worst total input witness bytes, then minimum worst L count. Cap 7000 per input.")
    print("catalog     layout       before  one signed  complete    L counts")
    for family in FAMILIES:
        for name, tree in LAYOUTS[family].items():
            totals, _, long_counts = zip(*(enumerate_plans(family, tree, t) for t in TIMES))
            a, b, c = totals
            print(f"{family:11} {name:11} {a:7} {b:11} {c:9}    {long_counts}")
    print("One retained signature, relaxed lower bound and full-coverage witness")
    for family in FAMILIES:
        layout = "threshold" if family == "composite" else "early"
        lower = lower_bound(family)
        upper = enumerate_plans(family, LAYOUTS[family][layout], 1)[0]
        assert lower == upper
        print(f"{family:11} {lower:6} {upper:6}   {layout}")
    print("Any designated first F signer, density lower bound and full-coverage witness")
    for family in FAMILIES:
        layout = "threshold" if family == "composite" else "any-first"
        lower = any_first_bound(family)
        upper = max(
            enumerate_plans(family, LAYOUTS[family][layout], 1, starter=k)[0] for k in "ABC"
        )
        assert lower == upper
        print(f"{family:11} {lower:6} {upper:6}   {layout}")


if __name__ == "__main__":
    main()
