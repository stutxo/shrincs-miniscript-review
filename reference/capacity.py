"""Fresh-message capacity for a fixed leaf, fixed eligibility and independent pools."""

from dataclasses import dataclass

from .planner import SIZES, eligible, relative_lock, uint
from .script import compile_policy


@dataclass(frozen=True)
class Budget:
    """Authorized remaining uses. Each F run gives (raw signature bytes, count)."""

    f_runs: tuple[tuple[int, int], ...] = ()
    l_remaining: int = 0

    def __post_init__(self):
        uint(self.l_remaining, 1 << 40)
        for length, count in self.f_runs:
            if type(length) is not int or length not in SIZES["F"]:
                raise ValueError("unknown F length")
            if type(count) is not int or count <= 0:
                raise ValueError("invalid run length")

    def usable(self, mode, raw_limit):
        if mode == "L":
            return self.l_remaining if raw_limit >= 5777 else 0
        if mode != "F":
            raise ValueError("unknown mode")
        count = 0
        for length, n in self.f_runs:
            if length > raw_limit:
                break  # No skipping or other intervening spends in this model.
            count += n
        return count


def fresh_limit(k, capacities):
    """Maximum identical k-of-n fresh rounds. See COMPARISON.md for the cut argument."""
    counts = list(capacities)
    if (
        type(k) is not int
        or not 1 <= k <= len(counts)
        or any(type(n) is not int or n < 0 for n in counts)
    ):
        raise ValueError("invalid threshold or vote counts")
    counts.sort(reverse=True)
    total = sum(counts)
    bound = total // k
    for j in range(1, k):
        total -= counts[j - 1]
        bound = min(bound, total // (k - j))
    return bound


def analyze(expression, keys, budgets, *, version=2, sequence=0xFFFFFFFD, hash_type=0):
    """Index budgets by public bytes, never by local labels. Missing means unavailable.

    Counts concern distinct messages. No caches, per-round fee ceilings, changing
    permissions, competing uses, or optimization across multiple leaves.
    """
    leaf = compile_policy(expression, keys)
    blocks = (relative_lock(version, sequence) or {}).get("blocks", 0)
    suffix = uint(hash_type, 1)
    votes = []
    for slot in leaf.slots:
        counts = {}
        if blocks >= leaf.delay:
            for key, mode in eligible(slot, blocks):
                public = bytes.fromhex(keys[key]["hex"])
                budget = budgets.get(public, Budget())
                counts[key + "." + mode] = budget.usable(mode, slot.cap - suffix)
        votes.append(counts)

    def limit(modes):
        return fresh_limit(
            leaf.k, [sum(n for pool, n in vote.items() if pool[-1] in modes) for vote in votes]
        )

    return dict(votes=votes, max_fresh=limit("FL"), only_f=limit("F"), only_l=limit("L"))
