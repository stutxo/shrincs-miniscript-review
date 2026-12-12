"""Compute per-owner reserves for two 2-of-3 spends and one or two early F requests."""

from itertools import permutations, product

from checks.uncertain_spends import scenario
from reference.capacity import Budget
from reference.recovery import assess
from reference.shared import Allowance
from reference.simulator import F_LENGTHS

LAYOUTS = {
    "threshold": ("composite", "HHH"),
    "pairs": ("composite", ("HH-", ("H-H", "-HH"))),
    "selectors": ("separate", "DDD"),
    "split-pairs": ("separate", ("DD-", ("D-D", "-DD"))),
}
GOALS = ("retained", "revision", "all")


def quotas(family, stock):
    if family == "composite":
        return {k: (n, 1) for k, n in zip("ABC", stock, strict=True)}
    return {k: (n, 0) for k, n in zip("ABC", stock, strict=True)} | {"R" + k: (0, 1) for k in "ABC"}


def limit(family, public):
    prefix = "R" if family == "separate" else ""
    return Allowance(frozenset((public[prefix + k], "L") for k in "ABC"), 1)


def model(name, stock, count=1):
    family, tree = LAYOUTS[name]
    supply = quotas(family, stock)
    public = {k: i.to_bytes(48, "big") for i, k in enumerate(supply, 1)}
    keys = {k: dict(hex=p.hex(), owner=k[-1]) for k, p in public.items()}
    budgets = {
        public[k]: Budget(tuple((n, 1) for n in F_LENGTHS[:f]), long_count)
        for k, (f, long_count) in supply.items()
    }
    root = scenario(family, tree, public, count)
    plans = assess(root, keys, budgets, allowances=[limit(family, public)])
    return public, keys, plans


def cost(plan, goal):
    if goal == "all":
        return plan.worst
    if goal not in GOALS:
        raise ValueError("unknown recovery goal")
    rows = plan.retained if goal == "retained" else plan.retained + plan.revised
    return None if None in rows else max(s.total for s in rows)


def best(plans, public, starter, goal):
    """The starter is known when choosing the leaf. The next pair is still hidden."""
    candidates = [
        plan
        for plan in plans
        if plan.opening.pools == ((public[starter], "F"),) and cost(plan, goal) is not None
    ]
    return min(candidates, key=lambda p: cost(p, goal), default=None)


def frontier(name):
    """Nondominated starting stocks. More than three F uses per owner cannot help."""
    feasible = {(g, starters): {} for g in GOALS for starters in ("A", "ABC")}
    for stock in product(range(1, 4), repeat=3):
        public, _, plans = model(name, stock)
        for (goal, starters), scores in feasible.items():
            chosen = [best(plans, public, k, goal) for k in starters]
            if all(chosen):
                scores[stock] = max(cost(p, goal) for p in chosen)
    return {
        key: {
            q: size
            for q, size in scores.items()
            if not any(other != q and all(a <= b for a, b in zip(other, q)) for other in scores)
        }
        for key, scores in feasible.items()
    }


def ordered_minima(name):
    """Cover a revision or interruption after either of two designated F requests."""
    results = {"AB": {}, "any": {}}
    orders = tuple("".join(pair) for pair in permutations("ABC", 2))
    for stock in product(range(1, 4), repeat=3):
        public, _, one = model(name, stock)
        _, _, two = model(name, stock, 2)
        earlier = {(p.opening.leaf_hash, p.last): p.worst for p in one}
        owner = {(public[k], "F"): k for k in "ABC"}
        costs = {}
        for p in two:
            if p.worst is None or not set(p.opening.pools) <= owner.keys():
                continue
            (first,) = set(p.opening.pools) - {p.last}
            # The signer cannot choose a different first leaf in hindsight.
            start = earlier.get((p.opening.leaf_hash, first))
            if start is None:
                continue
            order = owner[first] + owner[p.last]
            cost = max(start, p.worst)
            costs[order] = min(cost, costs.get(order, cost))
        if "AB" in costs:
            results["AB"][stock] = costs["AB"]
        if all(order in costs for order in orders):
            results["any"][stock] = max(costs.values())
    minima = {}
    for key, scores in results.items():
        least = min(map(sum, scores))
        minima[key] = {q: size for q, size in scores.items() if sum(q) == least}
    return minima


def main():
    if not __debug__:
        raise SystemExit("Run without -O.")
    print("Minimum F stocks in ABC order and worst total input witness bytes.")
    print("Each owner starts with at least one F. One L across both spends. Cap 7000 each.")
    print("Goals are cumulative. ABC permits any designated first F signer.")
    print("layout       goal       starter   stock=bytes")
    for name in LAYOUTS:
        for (goal, starters), scores in frontier(name).items():
            entries = " ".join(f"{a}{b}{c}={n}" for (a, b, c), n in scores.items())
            print(f"{name:12} {goal:10} {starters:7}   {entries}")
    print("Minimum total F stock for a revision or interruption at either of two early calls.")
    print("The order is designated before leaf selection. AB means A.F then B.F.")
    for name in LAYOUTS:
        for order, scores in ordered_minima(name).items():
            entries = " ".join(f"{a}{b}{c}={n}" for (a, b, c), n in scores.items())
            print(f"{name:12} {order:7}   {entries}")


if __name__ == "__main__":
    main()
