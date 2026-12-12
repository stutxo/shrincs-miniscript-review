"""Small exact solver with separate F and L state and per-request limits.

Each owner supplies (ordered F lengths, L count). The L length is 5777.
All signatures use default sighash and the envelope is fixed. Every round
has identical signer eligibility and one raw payload cap. Requires a trusted
F state. early_l controls whether the signer may choose L while F remains.
"""

from functools import cache
from itertools import combinations, product
from math import inf
from planning import L, by_round, need_l


@cache
def optimum(owners, k, limits, early_l):
    if not limits:
        return 0, ()
    best = inf, ()
    for ids in combinations(range(len(owners)), k):
        choices = []
        for i in ids:
            f, l_left = owners[i]
            modes = []
            if f:
                modes.append(("F", f[0], (f[1:], l_left)))
            if l_left and (early_l or not f):
                modes.append(("L", L, (f, l_left - 1)))
            choices.append(modes)
        for votes in product(*choices):
            price = sum(v[1] for v in votes)
            if price > limits[0]:
                continue
            after = list(owners)
            row = ["-"] * len(owners)
            for i, (mode, _, state) in zip(ids, votes):
                after[i] = state
                row[i] = mode
            rest, suffix = optimum(tuple(after), k, limits[1:], early_l)
            if price + rest < best[0]:
                best = price + rest, ("".join(row),) + suffix
    return best


def main():
    # A single H key has 57 witness bytes besides its raw signature.
    limits = (5834 - 57, 605 - 57)
    assert by_round(((548, L),), 1, limits) == inf
    pool = (((548,), 1),)
    assert optimum(pool, 1, limits, False) == (inf, ())
    assert optimum(pool, 1, limits, True) == (6325, ("L", "F"))
    assert optimum(pool, 1, limits[::-1], True) == (6325, ("F", "L"))
    print("Caps 5834 then 605: forced F first fails, voluntary L then F succeeds.")
    # Compare to the original ordered oracle in forced-prefix mode, the
    # closed form without limits and all owner-to-round assignments with
    # separately enumerated per-owner mode strings under two caps.
    choices = (
        ((), 0),
        ((548,), 0),
        ((548,), 1),
        ((564, 564), 1),
        ((), 1),
        ((548, 564), 0),
        ((), 2),
    )
    count = 0
    for owners in product(choices, repeat=2):
        caps = tuple((len(f), l_left) for f, l_left in owners)
        profiles = tuple(f + (L,) * l_left for f, l_left in owners)
        for k in (1, 2):
            for r in range(4):
                value, path = optimum(owners, k, (inf,) * r, True)
                assert value == by_round(profiles, k, (inf,) * r)
                assert (inf if value == inf else sum(p.count("L") for p in path)) == need_l(
                    caps, k, r
                )
            # Enumerate complete mode strings independently per owner.
            possibilities = []
            for f, l_left in owners:
                valid = []
                for modes in product("-FL", repeat=2):
                    if modes.count("F") > len(f) or modes.count("L") > l_left:
                        continue
                    fs = iter(f)
                    valid.append(
                        tuple(next(fs) if m == "F" else L if m == "L" else 0 for m in modes)
                    )
                possibilities.append(valid)
            costs = [
                tuple(map(sum, zip(*p)))
                for p in product(*possibilities)
                if all(sum(bool(n) for n in row) == k for row in zip(*p))
            ]
            for budgets in product((548, 564, 1096, 1128, L, L + 548, L + 564, 2 * L), repeat=2):
                expect = min(
                    (sum(a) for a in costs if a[0] <= budgets[0] and a[1] <= budgets[1]),
                    default=inf,
                )
                forced = by_round(profiles, k, budgets)
                assert optimum(owners, k, budgets, False)[0] == forced
                assert optimum(owners, k, budgets, True)[0] == expect <= forced
                count += 1
    print(count, "capped cases checked against independent mode enumeration.")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O.")
    main()
