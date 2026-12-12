"""Exhaustive P2MR layout search for the two leaf families in the note.

Every root must permit the same 12 plans. A plan assigned to a subtree
can be accepted by additional leaves for free. Cost always includes the
exposed script, any empty slot, count prefixes, and the full control block.
"""
from functools import cache
from fractions import Fraction
from itertools import product

PLANS = tuple("".join(p) for p in product("-FL", repeat=3) if p.count("-") == 1)
FULL = (1 << len(PLANS)) - 1
SIGS = tuple(551 * p.count("F") + 5780 * p.count("L") for p in PLANS)
BASE = 157  # composite multi_a, excluding the two signature items


def accepts(leaf, plan):
    return all(p == "-" or s in (p, "H") for s, p in zip(leaf, plan))


def overhead(leaf, depth):
    width = 48 if "H" in leaf else 32
    n = 3 - leaf.count("-")
    # Two keys use CHECKVERIFY + CHECK. Three use multi_a(2,...).
    script = (width + 2) * n + 2 * (n == 3)
    control = 1 + 32 * depth
    return 1 + (n - 2) + 1 + script + (1 if control < 253 else 3) + control


def catalog(family):
    keys = "H" if family == "composite" else "FL"
    return sorted("".join(p) for p in product("-" + keys, repeat=3) if p.count("-") <= 1)


@cache
def leaf_options(family):
    leaves = catalog(family)
    masks = {s: sum(1 << i for i, p in enumerate(PLANS) if accepts(s, p))
             for s in leaves}
    return [min((s for s in leaves if (mask & masks[s]) == mask),
                key=lambda s: overhead(s, 0), default=None)
            for mask in range(FULL+1)]


@cache
def partitions(mask):
    # Only put the low bit on the left. Exclude empty children.
    left = (mask - 1) & mask
    out = []
    while left:
        if left & (mask & -mask):
            out.append((left, mask ^ left))
        left = (left - 1) & mask
    return out


def costs(tree):
    return [min(overhead(s, d) for s, d in tree if accepts(s, p)) for p in PLANS]


def weights(pc):
    # Independent L probability per selected signer, uniform signer pairs.
    return [pc**p.count("L") * (100-pc)**p.count("F") for p in PLANS]


def optimize(family, objective, pc=50, masses=None):
    """Minimize mean overhead, mean vB change, worst overhead or total size.

    masses weights all FF together, all mixed together, and all LL together.
    Keep integer numerators inside the DP to give exact comparisons.
    """
    leaves = leaf_options(family)
    expected = objective in ("mean", "fee")
    assert objective in ("mean", "fee", "max", "total")
    vals = weights(pc) if expected else SIGS if objective == "total" else [0]*12
    if masses is not None:
        assert expected
        x, y, z = masses
        vals = [(2*x, y, 2*z)[p.count("L")] for p in PLANS]
    val = [0] * (FULL + 1)
    for m in range(1, FULL+1):
        a = vals[(m & -m).bit_length()-1]
        b = val[m & (m-1)]
        val[m] = a + b if expected else max(a, b)

    def unit(i, w):
        if objective == "fee":
            # One witness-bearing input. The stripped weight is a multiple
            # of 4. Add the two marker/flag bytes and round at tx level.
            return (SIGS[i]+w+5)//4 - (SIGS[i]+BASE+5)//4
        return w

    @cache
    def solve(mask, depth):
        single = leaves[mask]
        best = None
        if single is not None:
            w = overhead(single, depth)
            if objective == "fee":
                score = sum(vals[i]*unit(i,w) for i in range(12) if (1 << i) & mask)
            else:
                score = w * val[mask] if expected else w + val[mask]
            best = (score, ((single, depth),))
        # A 2-key leaf covers one pair and a 3-key leaf covers three.
        # The most that a child can save by changing its script is 53 B.
        # Search all splits, including within a feasible 3-key leaf.
        for a, b in partitions(mask):
            ca, left = solve(a, depth+1)
            cb, right = solve(b, depth+1)
            score = ca + cb if expected else max(ca, cb)
            if best is None or (score, len(left)+len(right)) < (best[0], len(best[1])):
                best = (score, left + right)
        return best

    optimum, tree = solve(FULL, 0)
    assert sum(2**(12-d) for _, d in tree) == 2**12
    assert len({s for s, _ in tree}) == len(tree)
    values = [unit(i,w)*v if expected else w+v
              for i,(w,v) in enumerate(zip(costs(tree), vals))]
    assert optimum == (sum(values) if expected else max(values))
    solve.cache_clear()
    return (Fraction(optimum, sum(vals)) if expected else optimum), tree


def show(tree):
    return " ".join(f"{s}@{d}" for s, d in sorted(tree, key=lambda a: a[::-1]))


def certificate():
    """Check all vertices for the affine envelopes in the note.

    For 0 <= p <= 1/2, x=(1-p)^2, z=p^2, so
    1/4 <= x <= 1 and max(0,1/2-x) <= z <= (1-x)/3.
    Use rational class masses (FF, mixed, LL). For a fixed layout, the
    expected cost is linear in the three masses. A candidate optimal at
    each vertex of a polygon is therefore optimal everywhere inside.
    """
    h0 = [("HHH", 0)]
    hp = [("HH-", 1), ("H-H", 2), ("-HH", 2)]
    s4 = [("FFF", 2), ("FLL", 2), ("LFL", 2), ("LLF", 2)]
    skew = [("FFF", 1), ("FLL", 2), ("LFL", 3), ("LLF", 3)]
    six = [("FF-", 2), ("F-F", 2), ("-FF", 2),
           ("FLL", 3), ("LFL", 4), ("LLF", 4)]
    reverse = [(s.translate(str.maketrans("FL", "LF")), d) for s, d in six]
    assert max(w+s for w, s in zip(costs(reverse), SIGS)) == 11696
    vertices = 0
    for family, metric, candidates in [
        ("composite", "mean", [(h0, 0, 0)]),
        ("composite", "fee", [(h0, 0, 0), (hp, 1, -3)]),
        ("split", "mean", [(s4, 48, 0), (skew, 112, -160), (six, 208, -271)]),
        ("split", "fee", [(s4, 12, 0), (skew, 28, -40), (six, 52, -70)]),
    ]:
        # Candidate costs above are expressed in thirds, relative to HHH.
        cuts = {Fraction(1,4), Fraction(1,2), Fraction(1)}
        for (_, a, b), (_, c, d) in zip(candidates, candidates[1:]):
            cuts.add(Fraction(c-a, b-d))
        for tree, a, b in candidates:
            assert all(s in catalog(family) for s, _ in tree)
            assert sum(Fraction(1,2**d) for _,d in tree) == 1
            buckets = [[], [], []]
            for p, w, payload in zip(PLANS, costs(tree), SIGS):
                diff = (w-BASE if metric == "mean" else
                        (payload+w+5)//4 - (payload+BASE+5)//4)
                buckets[p.count("L")].append(diff)
            for j, vals in enumerate(buckets):
                assert sum(vals)*3 == len(vals)*(a + (j == 0)*b)
        for x in sorted(cuts):
            # Between adjacent cuts the candidate minimum must be affine.
            expect = min((a+b*x)/3 for _, a, b in candidates)
            for z in sorted({max(0, Fraction(1,2)-x), (1-x)/3}):
                y = 1-x-z
                den = x.denominator * y.denominator * z.denominator
                mass = tuple(int(m*den) for m in (x,y,z))
                score, _ = optimize(family, metric, masses=mass)
                assert score - (BASE if metric == "mean" else 0) == expect
                vertices += 1
    print("Continuous probability envelope checked at", vertices, "family/metric vertices.")


def run():
    assert len(PLANS) == 12 and len(catalog("split")) == 20
    for family in ("composite", "split"):
        print(family, flush=True)
        for metric in ("max", "total"):
            value, tree = optimize(family, metric)
            expected = {"composite": (157, 11717), "split": (173, 11696)}
            assert value == expected[family][metric == "total"]
            print(f"  {metric:6} {value:>6}   {show(tree)}", flush=True)
        for pc in (1, 5, 10, 16, 17, 20, 25, 50, 99):
            value, tree = optimize(family, "mean", pc)
            fee, ft = optimize(family, "fee", pc)
            print(f"  {pc:2}% L  {float(value-BASE):+7.3f} B    {show(tree)}", flush=True)
            print(f"         {float(fee):+7.3f} vB   {show(ft)}", flush=True)
        for metric in ("mean", "fee"):
            score, tree = optimize(family, metric, masses=(4,0,1))
            delta = score - (BASE if metric == "mean" else 0)
            expected = {"composite": (0, Fraction(-7,15)),
                        "split": (Fraction(-53,5), Fraction(-13,5))}
            assert delta == expected[family][metric == "fee"]
            print(f"  20% L together  {metric} {float(delta):+7.3f}   {show(tree)}")
    # A sufficient condition for one specific skewed split layout to win.
    parity = [("FFF", 1), ("FLL", 2), ("LFL", 3), ("LLF", 3)]
    for pc in range(101):
        delta = sum(w*(c-BASE) for w, c in zip(weights(pc), costs(parity)))
        assert delta == 112 * 100**2 - 160 * (100-pc)**2
    print("Checked parity-tree expression for all integral percentages.")
    certificate()


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O.")
    run()
