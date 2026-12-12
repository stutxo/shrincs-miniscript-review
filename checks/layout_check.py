"""Independent check of the two restricted layout families.
Enumerate every assignment of each plan to an accepting leaf. No tree DP.
"""

from fractions import Fraction as Q
from heapq import heapify, heappop, heappush
from itertools import product, combinations


# The twelve plans comprise three signer pairs and four mode choices each.
# A plan can go to a pair leaf or an accepting triple (two triples if split).
def shapes(split):
    options = []
    buckets = []
    for j, (a, b) in enumerate(combinations(range(3), 2)):
        for i, (x, y) in enumerate(product((0, 1), repeat=2)):
            buckets.append(8 ** (x + y))  # counts by class, base 8, no carry
            if split:
                pos = (x << a) + (y << b)
                options.append((pos, pos + (1 << (3 - a - b)), 8 + 4 * j + i))
            else:
                options.append((0, 8 + j))
    patterns = set()
    n = 0
    for choices in product(*options):
        counts = {}
        for key, m in zip(choices, buckets):
            counts[key] = counts.get(key, 0) + m
        # The signs of the labels do not matter. Only the leaf width
        # and class counts matter under pair symmetry.
        patterns.add(tuple(sorted((2 if k >= 8 else 3, m) for k, m in counts.items())))
        n += 1
    assert n == (3 if split else 2) ** 12
    print("split" if split else "composite", n, "assignments,", len(patterns), "patterns")
    return [
        tuple((width, tuple((m // 8**i) % 8 for i in range(3))) for width, m in pattern)
        for pattern in patterns
    ]


def huffman(weights):
    # Zero-mass required leaves still need space in the tree.
    heapify(weights)
    score = 0
    while len(weights) > 1:
        v = heappop(weights) + heappop(weights)
        heappush(weights, v)
        score += v
    return score


def overhead(split, n, depth=0):
    script = n * (1 + (32 if split else 48) + 1) + (2 if n == 3 else 0)
    return 1 + n - 2 + (1 + script) + ((1 if depth < 8 else 3) + 1 + depth * 32)


PAYLOAD = [2 * (548 + 3), 548 + 5777 + 6, 2 * (5777 + 3)]


def check_peak(patterns, split, complete):
    # A fixed assignment can meet a bound iff its maximum allowed depths
    # satisfy Kraft's inequality. At most 12 leaves after pruning.
    def possible(bound):
        k = {}
        for n in (2, 3):
            for i in range(3):
                cap = bound - (PAYLOAD[i] if complete else 0)
                k[n, i] = min(
                    [1 << (11 - d) for d in range(12) if overhead(split, n, d) <= cap] or [1 << 12]
                )
        return any(
            sum(max(k[n, i] for i in range(3) if counts[i]) for n, counts in pattern) <= (1 << 11)
            for pattern in patterns
        )

    best = (11696 if split else 11717) if complete else (173 if split else 157)
    assert possible(best) and not possible(best - 1)
    return best


def lower_bound(patterns, split, fee, x, z):
    # A 32-byte control step costs 32 WU or 8 virtual bytes. Omitting
    # the extra CompactSize bytes at depth 8 gives a lower bound.
    y = 1 - x - z
    den = x.denominator * y.denominator * z.denominator
    values = [int(t * den) for t in (2 * x, y, 2 * z)]

    def cost(n, i):
        w0 = overhead(split, n)
        if not fee:
            return w0 - 157
        return (PAYLOAD[i] + 2 + w0 + 3) // 4 - (PAYLOAD[i] + 2 + 157 + 3) // 4

    units = {(n, i): cost(n, i) for n in (2, 3) for i in range(3)}

    def score(pattern):
        constant = 0
        weights = []
        for n, c in pattern:
            mass = [c[i] * values[i] for i in range(3)]
            weights.append(sum(mass))
            constant += sum(mass[i] * units[n, i] for i in range(3))
        return constant + (8 if fee else 32) * huffman(weights)

    return Q(min(map(score, patterns)), 6 * den)


def check():
    for split in (False, True):
        pats = shapes(split)
        print("peak overhead and peak total", *(check_peak(pats, split, q) for q in (False, True)))
        for fee in (False, True):
            count = 0
            for x in [Q(1, 4), Q(1, 3), Q(2, 5), Q(1, 2), Q(4, 5), Q(32, 37), Q(1)]:
                for z in {max(Q(0), Q(1, 2) - x), (1 - x) / 3}:
                    if split:
                        optimum = (
                            min(12, 28 - 40 * x, 52 - 70 * x)
                            if fee
                            else min(48, 112 - 160 * x, 208 - 271 * x)
                        ) / Q(3)
                    else:
                        optimum = min(0, Q(1, 3) - x) if fee else 0
                    assert lower_bound(pats, split, fee, x, z) == optimum, (x, z)
                    count += 1
            correlated = lower_bound(pats, split, fee, Q(4, 5), Q(1, 5))
            assert correlated == (
                (Q(-13, 5) if fee else Q(-53, 5)) if split else (Q(-7, 15) if fee else 0)
            )
            print("fee" if fee else "bytes", count, "vertices match, correlated", correlated)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O.")
    check()
