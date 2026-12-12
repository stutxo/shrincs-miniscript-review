"""Bound the peak witness for three fresh 2-of-3 spends. See SHARED.md."""

from functools import cache

from checks.paths import FAMILIES, PLANS, catalog, leaves, overhead, pack, supports

CYCLE = frozenset(("FL-", "-FL", "L-F"))
MIXED = frozenset(p for p in PLANS if "F" in p and "L" in p)
MIXED_ITEMS = 551 + 5780


def score(family, tree, required):
    """Cheapest proof per pattern, then the worst across each set."""
    prices = {
        p: min(overhead(family, shape, d) for shape, d in leaves(tree) if supports(shape, p))
        for p in PLANS
    }
    return max(prices.values()), max(prices[p] for p in required)


def frontier(family, required):
    """Nondominated (all-pattern overhead, required mixed overhead, example tree)."""
    width = len(PLANS) - 1
    space = 1 << width
    masks = {s: sum(1 << i for i, p in enumerate(PLANS) if supports(s, p)) for s in catalog(family)}
    fast = sum(1 << i for i, p in enumerate(PLANS) if p in required)
    costs = {s: [overhead(family, s, d) for d in range(width + 1)] for s in masks}
    prices = sorted(set(n for row in costs.values() for n in row))

    @cache
    def fit(universal, mixed):
        # A leaf can serve everyone it supports at the tighter price or just
        # the nonrequired plans at the looser price. Keep the cheapest space
        # usage for each coverage mask, at the deepest allowed depth.
        choices = {}
        for shape, mask in masks.items():
            for bound, cover in ((mixed, mask), (universal, mask & ~fast)):
                if cover and costs[shape][0] <= bound:
                    d = max(j for j, n in enumerate(costs[shape]) if n <= bound)
                    entry = 1 << (width - d), shape, d
                    if cover not in choices or entry < choices[cover]:
                        choices[cover] = entry

        @cache
        def fill(missing):
            if not missing:
                return 0, ()
            bit = missing & -missing
            best = space + 1, ()
            for mask, (weight, name, d) in choices.items():
                if mask & bit:
                    rest, codes = fill(missing & ~mask)
                    if weight + rest <= space:
                        best = min(best, (weight + rest, ((name, d),) + codes))
            return best

        weight, codes = fill((1 << len(PLANS)) - 1)
        return pack(codes) if weight <= space else None

    def lowest(predicate):
        lo, hi = -1, len(prices)
        while hi > lo + 1:
            mid = (lo + hi) // 2
            if predicate(prices[mid]):
                hi = mid
            else:
                lo = mid
        return None if hi == len(prices) else prices[hi]

    rows = []
    # Minimize the universal overhead first. Each later row must strictly
    # improve the mixed bound, so search again with the previous bound minus 1.
    limit = prices[-1]
    while (u := lowest(lambda n: fit(n, min(n, limit)))) is not None:
        m = lowest(lambda n: fit(u, min(n, u)))
        tree = fit(u, m)
        assert score(family, tree, required) == (u, m)
        rows.append((u, m, tree))
        limit = m - 1
    return rows


def main():
    if not __debug__:
        raise SystemExit("Run without -O.")
    print("catalog     cycles  all overhead  mixed overhead  peak W   one attaining tree")
    for family in FAMILIES:
        for cycles, required in enumerate((CYCLE, MIXED), 1):
            for u, m, tree in frontier(family, required):
                layout = " ".join(
                    f"{s}@{d}" for s, d in sorted(leaves(tree), key=lambda x: x[::-1])
                )
                print(f"{family:11} {cycles:6} {u:13} {m:15} {m + MIXED_ITEMS:7}   {layout}")


if __name__ == "__main__":
    main()
