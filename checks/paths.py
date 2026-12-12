"""Minimize the worst non-signature witness bytes of a 2-of-3 P2MR policy."""

from functools import cache
from itertools import product

from reference.script import compact

OWNERS = "ABC"
PLANS = tuple("".join(p) for p in product("-FL", repeat=3) if p.count("-") == 1)
FAMILIES = ("composite", "separate", "model32")
GOALS = ("fresh", "partner", "alice", "any")


def supports(shape, plan):
    """A dash in the plan abstains. A dash in the leaf omits that owner."""
    return all(m == "-" or key in ("H", "D", m) for key, m in zip(shape, plan, strict=True))


def requirements(goal):
    """All plans in one group must fit the same leaf. Different groups may overlap."""
    singles = [frozenset([p]) for p in PLANS]
    if goal == "fresh":
        return singles
    if goal not in GOALS:
        raise ValueError("unknown guarantee")
    groups = []
    for i, mode in product(range(3), "FL"):
        starts = [p for p in PLANS if p[i] == mode]
        if goal == "partner":
            for j in range(3):
                if i != j:
                    groups.append(frozenset(p for p in starts if p[j] != "-"))
        elif goal == "any" or i == 0:
            groups.append(frozenset(starts))
    if goal == "alice":
        groups.extend(g for g in singles if next(iter(g))[0] == "-")
    return groups


def catalog(family):
    if family not in FAMILIES:
        raise ValueError("unknown catalog")
    alphabet = "-H" if family == "composite" else "-FLD"
    return ["".join(x) for x in product(alphabet, repeat=3) if x.count("-") <= 1]


def expression(shape):
    """Canonical forms for the two executable catalogs. Never emit 32-byte keys."""
    names = [(k, x) for k, x in zip(OWNERS, shape, strict=True) if x != "-"]
    if shape == "HHH":
        return "multi_a(2,shr(A),shr(B),shr(C))"

    def atom(k, x):
        return {
            "H": f"pk(shr({k}))",
            "F": f"pk_f(shr({k}))",
            "L": f"pk_l(shr(R{k}))",
            "D": f"pk_by_mode(shr({k}),shr(R{k}))",
        }[x]

    a, b, *rest = [atom(k, x) for k, x in names]
    if rest:
        return f"thresh(2,{a},s:{b},s:{rest[0]})"
    return f"and_v(v:{a},{b})"


def script_size(family, shape):
    """Hand counts, independently checked against compilation for full keys."""
    triple = "-" not in shape
    if family == "composite":
        return 152 if triple else 100
    if family == "model32":
        # Hypothetical single-mode CHECK/VERIFY/ADD. The selector checks
        # inside each arm because the two verifier opcodes are different.
        if triple and "D" not in shape:
            return 104
        costs = {"F": 34, "L": 34, "D": 76}
    else:
        costs = {"F": 56, "L": 58, "D": 107}
    return sum(costs[x] for x in shape if x != "-") + (6 if triple else 0)


def overhead(family, shape, depth):
    """Exclude the two serialized signature items. Include count and every empty."""
    size = script_size(family, shape)
    control = 1 + 32 * depth
    return 1 + int("-" not in shape) + len(compact(size)) + size + len(compact(control)) + control


def leaves(tree, depth=0):
    if depth > 128:
        raise ValueError("P2MR control path too deep")
    if isinstance(tree, str):
        yield tree, depth
    else:
        if not isinstance(tree, tuple) or len(tree) != 2:
            raise ValueError("expected a leaf name or a pair of branches")
        for branch in tree:
            yield from leaves(branch, depth + 1)


def pack(codes):
    """Pair deepest nodes first. Promote an unpaired node to remove unary branches."""
    levels = [[] for _ in range(1 + max(d for _, d in codes))]
    for name, d in codes:
        levels[d].append(name)
    for d in range(len(levels) - 1, 0, -1):
        layer = levels[d]
        if len(layer) % 2:
            levels[d - 1].append(layer.pop())
        levels[d - 1].extend(zip(layer[::2], layer[1::2], strict=True))
    (root,) = levels[0]
    return root


def common_leaves(family, tree, plans):
    """Return (overhead, leaf, depth) options preserving the whole requested group."""
    group = frozenset(plans)
    if not group or not group.issubset(PLANS):
        raise ValueError("expected one or more 2-of-3 plans")
    allowed = set(catalog(family))
    options = []
    for shape, depth in leaves(tree):
        if shape not in allowed:
            raise ValueError("leaf outside this catalog")
        if all(supports(shape, p) for p in group):
            options.append((overhead(family, shape, depth), shape, depth))
    return sorted(options)


def response_sets(family, assignments):
    """Distinct leaf commitments per (owner, mode) for one fixed transaction.

    Assignments are (leaf, plan) pairs. Within these catalogs a given shape
    always uses the same keys in the same order. There are no prior responses.
    """
    allowed = set(catalog(family))
    result = {}
    for shape, plan in assignments:
        if shape not in allowed or plan not in PLANS or not supports(shape, plan):
            raise ValueError("plan cannot be assigned to this leaf")
        for owner, mode in zip(OWNERS, plan, strict=True):
            if mode != "-":
                result.setdefault((owner, mode), set()).add(shape)
    return {pool: frozenset(names) for pool, names in result.items()}


def bound_for_tree(family, goal, tree):
    """Score a concrete tree. A missing shared leaf means infinity."""
    peak = 0
    for group in requirements(goal):
        options = common_leaves(family, tree, group)
        if not options:
            return float("inf")
        peak = max(peak, options[0][0])
    return peak


def solve(family, goal):
    """Exact weighted set cover under a Kraft budget. See PATHS.md for the proof."""
    groups = requirements(goal)
    width = len(groups) - 1
    space = 1 << width
    covers = {}
    for s in catalog(family):
        plans = {p for p in PLANS if supports(s, p)}
        mask = sum(1 << i for i, g in enumerate(groups) if g <= plans)
        if mask:
            covers[s] = mask

    def fit(bound):
        choices = [[] for _ in groups]
        for s, mask in covers.items():
            d = next((d for d in range(width, -1, -1) if overhead(family, s, d) <= bound), None)
            if d is None:
                continue
            for i in range(len(groups)):
                if mask & (1 << i):
                    choices[i].append((mask, 1 << (width - d), s, d))

        @cache
        def cover(missing):
            if not missing:
                return 0, 0, ()
            i = (missing & -missing).bit_length() - 1
            best = space + 1, 0, ()
            for mask, weight, s, d in choices[i]:
                cost, count, codes = cover(missing & ~mask)
                if cost + weight <= space:
                    best = min(best, (cost + weight, count + 1, ((s, d),) + codes))
            return best

        return cover((1 << len(groups)) - 1)

    low = -1
    high = overhead(family, "HHH" if family == "composite" else "DDD", 0)
    while high > low + 1:
        middle = (low + high) // 2
        if fit(middle)[0] <= space:
            high = middle
        else:
            low = middle
    tree = pack(fit(high)[2])
    assert bound_for_tree(family, goal, tree) == high
    return high, tree


def inventory_trees():
    """Two witnesses for the tight per-owner F budgets derived in PATHS.md."""
    tight = [("FFF", 2)]
    tight += [(p, 3) for p in PLANS if "F" not in p]
    tight += [(p, 4) for p in PLANS if "F" in p and "L" in p]
    even = [(p, 2) for p in ("FFF", "FLL", "LFL", "LLF")]
    return {"three-F": (246, pack(tight)), "two-F": (247, pack(even))}


def main():
    if not __debug__:
        raise SystemExit("Run without -O.")
    print("catalog     guarantee   peak bytes   one attaining tree (leaf@depth)")
    rows = [(f, g, solve(f, g)) for f, g in product(FAMILIES, GOALS)]
    rows.extend(("separate", name, result) for name, result in inventory_trees().items())
    for family, goal, (peak, tree) in rows:
        layout = " ".join(
            f"{s}@{d}" for s, d in sorted(leaves(tree), key=lambda item: (item[1], item[0]))
        )
        print(f"{family:11} {goal:10} {peak:10}   {layout}")


if __name__ == "__main__":
    main()
