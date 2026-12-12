"""Exact threshold planning for overlapping inputs with per-mode eligibility.

Each row is a threshold and one character per owner. H allows either mode,
F or L allows just that mode, and '-' excludes this owner. No mode coupling
between owners. Counts are conservative remaining issuance budgets.
"""

from collections import deque
from functools import cache
from itertools import product
from math import inf
from random import Random

MODES = {"H": "FL", "F": "F", "L": "L", "-": ""}


def deficits(caps, rows):
    """Worst uncovered demands under either mode and under F alone."""
    missing = long = 0
    for mask in range(1, 1 << len(rows)):
        subset = [row for j, row in enumerate(rows) if mask & 1 << j]
        both = short = sum(k for k, _ in subset)
        for i, (f, l) in enumerate(caps):
            kinds = [s[i] for _, s in subset]
            nf = len(kinds) - kinds.count("-") - kinds.count("L")
            nl = len(kinds) - kinds.count("-") - kinds.count("F")
            union = len(kinds) - kinds.count("-")
            both -= min(f+l, f+nl, l+nf, union)
            short -= min(f, nf)
        missing = max(missing, both)
        long = max(long, short)
    return missing, long


def solve(caps, rows):
    """One feasible schedule with minimum L, or None. No signing callbacks."""
    src, dst = "s", "t"
    edges = {src: {}, dst: {}}

    def add(u, v, n):
        edges.setdefault(u, {})[v] = n
        edges.setdefault(v, {})[u] = 0

    def augment():
        parent = {src: None}
        q = deque([src])
        while q:
            u = q.popleft()
            if u == dst:
                while u != src:
                    p = parent[u]
                    edges[p][u] -= 1
                    edges[u][p] += 1
                    u = p
                return True
            for v, capacity in edges[u].items():
                if capacity and v not in parent:
                    parent[v] = u
                    q.append(v)
        return False

    for j, (k, modes) in enumerate(rows):
        assert len(modes) == len(caps) and 1 <= k <= len(caps)
        add(j, dst, k)
        for i, kind in enumerate(modes):
            add((i,j), j, 1)
            for mode in MODES[kind]:
                add((i,mode), (i,j), 1)
    # Each path contains an owner/request edge with capacity one. Allow
    # earlier assignments to move along reverse edges in the second phase.
    count = 0
    for m, mode in enumerate("FL"):
        for i, cap in enumerate(caps):
            add(src, (i,mode), cap[m])
        while augment():
            count += 1
    if count != sum(k for k, _ in rows):
        return None

    def pick(i, j, kind):
        used = [m for m in MODES[kind] if edges[i,j][i,m]]
        assert len(used) <= 1
        return used[0] if used else "-"

    result = ["".join(pick(i, j, c) for i, c in enumerate(s))
              for j, (_, s) in enumerate(rows)]
    for (k, _), plan in zip(rows, result):
        assert len(plan) - plan.count("-") == k
    for i, cap in enumerate(caps):
        for mode, n in zip("FL", cap):
            assert sum(p[i] == mode for p in result) <= n
    return result


@cache
def quorums(k, modes):
    return tuple(p for p in product(*("-" + MODES[c] for c in modes))
                 if p.count("-") == len(modes) - k)


def brute(caps, rows):
    if not rows:
        return 0
    best = inf
    for choice in quorums(*rows[0]):
        after = [(f-(m=="F"), l-(m=="L")) for m, (f,l) in zip(choice, caps)]
        if all(f >= 0 and l >= 0 for f, l in after):
            best = min(best, choice.count("L") + brute(after, rows[1:]))
            if best == 0:
                break
    return best


def check(caps, rows):
    infeasible, required = deficits(caps, rows)
    plan = solve(caps, rows)
    cost = inf if plan is None else sum(p.count("L") for p in plan)
    assert cost == (inf if infeasible else required) == brute(caps, rows), (caps, rows)


def main():
    tests = 0
    opts = tuple(product(range(3), repeat=2))
    choices = [(k, "".join(s)) for k in (1,2) for s in product(MODES, repeat=2)]
    for caps in product(opts, repeat=2):
        for rows in product(choices, repeat=2):
            check(caps, rows)
            tests += 1
    print(f"{tests:,} exhaustive 2-owner, 2-request cases agreed on feasibility and minimum L.")
    rng = Random(712)
    for _ in range(5000):
        n, r = rng.randrange(2, 5), rng.randrange(1, 5)
        caps = [(rng.randrange(r+1), rng.randrange(r+1)) for _ in range(n)]
        rows = [(rng.randrange(1,n+1), "".join(rng.choices("HFL-", k=n))) for _ in range(r)]
        check(caps, rows)
    print("5,000 seeded examples up to 4 owners and 4 requests also agreed.")
    # Same total F as votes, each owner's F fits their degree. Two requests
    # require A, but A has only one F. B and C compete for the last vote.
    caps = [(1,1), (1,0), (1,0)]
    rows = [(1,"H--"), (1,"H--"), (1,"-FF")]
    assert deficits(caps, rows) == (0,1)
    assert deficits([(1,0)]*3, rows) == (1,1)
    print("Bottleneck on the first two inputs", solve(caps, rows))
    # A is the only F signer. Need to move A to request two after
    # discovering that only request one can use B's L signature.
    assert solve([(1,0),(0,1)], [(1,"FL"), (1,"F-")]) == ["-L","F-"]
    print("Rerouting example passed.")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O.")
    main()
