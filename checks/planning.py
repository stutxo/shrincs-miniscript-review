"""Small exact signing-budget checks. No dependencies beyond Python 3.10+."""

from functools import cache
from itertools import combinations, product
from math import inf

L = 5777


def need_l(caps, k, r):
    if sum(min(r, f + l) for f, l in caps) < k * r:
        return inf
    return max(0, k * r - sum(min(r, f) for f, _ in caps))


@cache
def enumerate_modes(caps, k, r):
    """Minimum L count by trying all signer and mode assignments in each round."""
    if not r:
        return 0
    best = inf
    for ids in combinations(range(len(caps)), k):
        options = [[mode for mode, count in enumerate(caps[i]) if count] for i in ids]
        for modes in product(*options):
            after = list(caps)
            for i, mode in zip(ids, modes):
                f, l = caps[i]
                after[i] = (f - int(mode == 0), l - mode)
            best = min(best, sum(modes) + enumerate_modes(tuple(after), k, r - 1))
            if best == 0:
                return 0
    return best


def schedule(profiles, k, r):
    """Minimum total signature payload with fixed eligibility, no per-round cap.

    profiles[i] is a nondecreasing sequence of raw signature lengths (F first,
    then any L capacity). A prefix up to r suffices. Return the selected owners
    and their signature lengths by round, or None for an impossible schedule.
    """
    assert k > 0 and r >= 0
    assert all(tuple(sorted(row)) == row for row in profiles)
    prices = sorted((price, i, j) for i, row in enumerate(profiles)
                    for j, price in enumerate(row[:r]))
    if len(prices) < k * r:
        return None
    quota = [0] * len(profiles)
    for _, i, j in prices[:k*r]:
        assert quota[i] == j
        quota[i] += 1
    # Deal each owner's block of votes into consecutive rounds, wrapping
    # cyclically. Then assign that owner's selected prefix in chronological order.
    rounds = [[] for _ in range(r)]
    start = 0
    for i, count in enumerate(quota):
        order = sorted((start + j) % r for j in range(count))
        for j, t in enumerate(order):
            rounds[t].append((i, profiles[i][j]))
        start += count
    assert all(len(row) == len({i for i, _ in row}) == k for row in rounds)
    return rounds


@cache
def by_round(profiles, k, limits):
    """Optimum under strict prefix consumption for each owner.

    The example limits bound total raw signature lengths per round. The
    remaining bytes of each fixed k-of-n input are constant. For optional
    L while F remains and changing caps use capped.optimum instead.
    """
    if not limits:
        return 0
    viable = [i for i, row in enumerate(profiles) if row]
    best = inf
    for ids in combinations(viable, k):
        price = sum(profiles[i][0] for i in ids)
        if price > limits[0]:
            continue
        after = tuple(row[1:] if i in ids else row for i, row in enumerate(profiles))
        best = min(best, price + by_round(after, k, limits[1:]))
    return best


def check():
    n_cases = 0
    for n in range(1, 5):
        for caps in product(tuple(product(range(3), repeat=2)), repeat=n):
            for k, r in product(range(1, n+1), range(6)):
                assert enumerate_modes(caps, k, r) == need_l(caps, k, r), (caps, k, r)
                n_cases += 1
    print(f"{n_cases:,} finite-budget instances matched an exhaustive mode search.")
    n_cases = 0
    options = ((), (548,), (L,), (548, L), (564, 564, L),
               (548, 564, 580, 580), (580, 580, L), (564, 564, 564, 564))
    for profiles in product(options, repeat=3):
        for k, r in product(range(1, 4), range(5)):
            plan = schedule(profiles, k, r)
            value = inf if plan is None else sum(s for row in plan for _, s in row)
            assert value == by_round(profiles, k, (inf,) * r), (profiles, k, r)
            n_cases += 1
    print(f"{n_cases:,} payload optima matched a separate round-by-round search.")

    # Two rounds of 2-of-3. A has BXMSS(2), B and C have one UXMSS(1) slot each.
    profiles = ((564,)*4, (548, L), (548, L))
    plan = schedule(profiles, 2, 2)
    overhead = 163  # 1 count, 2x3 lengths, 1 empty, 153 script, 2 control
    planned = [overhead + sum(price for _, price in row) for row in plan]
    greedy = [overhead + 2*548, overhead + 564 + L]
    assert planned == [1275, 1275] and greedy == [1259, 6504]
    assert by_round(profiles, 2, (1300 - overhead,)*2) == sum(planned) - 2*overhead
    assert by_round(((564,)*4, (L,), (L,)), 2, (1300 - overhead,)) == inf
    print("Witness bytes, greedy", greedy, "planned", planned,
          "saving", sum(greedy) - sum(planned))
    # The total and multiset of limits are identical. Order changes feasibility.
    assert by_round(((548, 564),), 1, (548, 564)) == 1112
    assert by_round(((548, 564),), 1, (564, 548)) == inf
    print("UXMSS(3), two requests, witness limits (605,621) feasible, (621,605) infeasible.")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O.")
    check()
