"""One possible interruption before the next request becomes known. See RECOVERY.md."""

from dataclasses import dataclass
from functools import cache

from .shared import Pool, Selection, _prepare
from .uncertainty import Commitment, Stage, _signing_pools, protect


@dataclass(frozen=True)
class Schedule:
    current: Selection
    following: Selection

    @property
    def total(self):
        return self.current.witness_bytes + self.following.witness_bytes


@dataclass(frozen=True)
class Recovery:
    """Rows follow root.cases. None in a row means that observation has no completion."""

    opening: Commitment
    last: Pool  # issue the other members first, in any order
    retained: tuple[Schedule, ...]
    revised: tuple[Schedule | None, ...]
    interrupted: tuple[Schedule | None, ...]

    @property
    def worst(self):
        """Minimum worst total witness bytes for this opening across all three outcomes."""
        plans = self.retained + self.revised + self.interrupted
        return None if None in plans else max(p.total for p in plans)


def assess(root, keys, budgets, *, allowances=()):
    """Assess every opening that works when retained, using pre-issuance balances.

    The next request becomes known together with the fate of the last early response.
    A revision changes the digest for every leaf but leaves the policy, permissions
    and size limits fixed. An interruption leaves an unresolved reservation on the
    original message and preserves all earlier responses. No signing or digest checks.
    """
    if not isinstance(root, Stage) or not root.reveal_after:
        raise ValueError("expected a positive number of early signatures")
    allowances = tuple(allowances)
    if not isinstance(root.cases, tuple) or any(
        not isinstance(c, Stage) or c.cases for c in root.cases
    ):
        raise ValueError("expected terminal next requests")
    normal = protect(root, keys, budgets, allowances=allowances)
    if normal is None:
        return ()

    requests = [root.request, *(c.request for c in root.cases)]
    remaining = 500_000

    def charge(work):
        nonlocal remaining
        remaining -= work
        if remaining < 0:
            raise ValueError("recovery search limit exceeded")

    @cache
    def alternatives(charged):
        # Start past every lost use. Retained responses will be debited
        # exactly once as part of the current complete witness.
        transitions, used, sizes, hashes = _prepare(
            requests, keys, budgets, allowances, charged=charged
        )

        @cache
        def following(i, after):
            charge(sizes[i])
            return min(
                (step for step, _ in transitions(i, after)),
                key=lambda step: step.witness_bytes,
                default=None,
            )

        charge(sizes[0])
        rows = [[] for _ in root.cases]
        for step, after in transitions(0, used):
            leaf = hashes[step.expression]
            pools = frozenset(_signing_pools(step, keys))
            charge(len(rows))
            for i, row in enumerate(rows, 1):
                second = following(i, after)
                if second is not None:
                    row.append((leaf, pools, Schedule(step, second)))
        for row in rows:
            row.sort(key=lambda entry: entry[2].total)
        return rows

    result = []
    for decision in normal.options:
        opening = decision.now
        early = frozenset(opening.pools)
        retained = tuple(Schedule(o.witness, o.future.now.complete) for o in decision.outcomes)
        revised = tuple(row[0][2] if row else None for row in alternatives(early))
        for last in opening.pools:
            kept = early - {last}
            interrupted = []
            for row in alternatives(frozenset([last])):
                charge(len(row))
                for leaf, pools, schedule in row:
                    same = leaf == opening.leaf_hash
                    if kept and (not same or not kept <= pools):
                        continue  # every earlier response must still be usable
                    if same and last in pools:
                        continue  # unresolved even via a different proof of this leaf
                    interrupted.append(schedule)
                    break
                else:
                    interrupted.append(None)
            result.append(Recovery(opening, last, retained, revised, tuple(interrupted)))
    return tuple(result)
