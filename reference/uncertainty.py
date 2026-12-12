"""Exact decisions for a finite tree of observable requests. See UNCERTAINTY.md."""

from dataclasses import dataclass
from functools import cache
from itertools import combinations

from .planner import uint
from .shared import Pool, Request, Selection, _prepare


@dataclass(frozen=True)
class Stage:
    """The next case is learned after k retained signatures, or after completion."""

    request: Request
    cases: tuple["Stage", ...] = ()
    reveal_after: int | None = None


@dataclass(frozen=True)
class Commitment:
    """Must be identical across all possible next observations at this stage."""

    leaf_hash: str | None
    pools: tuple[Pool, ...]
    complete: Selection | None  # fixed whole witness if disclosure follows completion


@dataclass(frozen=True)
class Continuation:
    witness: Selection  # current request, retaining all committed responses
    future: "Decision | None"


@dataclass(frozen=True)
class Decision:
    worst: int
    now: Commitment
    outcomes: tuple[Continuation, ...]  # case order, one entry for a terminal stage


@dataclass(frozen=True)
class Advice:
    strategy: Decision
    options: tuple[Decision, ...]  # best continuation for every feasible initial action

    @property
    def first(self):
        return tuple(d.now for d in self.options)


def _index(root):
    stages, children = [], []

    def walk(node, depth):
        if not isinstance(node, Stage) or not isinstance(node.request, Request):
            raise ValueError("expected a stage containing a request")
        if not isinstance(node.cases, tuple):
            raise ValueError("expected a tuple of observable cases")
        if depth > 8 or len(stages) >= 64:
            raise ValueError("at most 8 messages per path and 64 stage occurrences")
        if node.reveal_after is not None:
            uint(node.reveal_after, 6)
            if not node.cases:
                raise ValueError("a reveal needs at least one next case")
        i = len(stages)
        stages.append(node)
        children.append(())
        children[i] = tuple(walk(child, depth + 1) for child in node.cases)
        # An occurrence index must never reveal which still-hidden suffix will follow.
        seen = []
        for child in node.cases:
            if child.request in seen:
                raise ValueError("combine identical next requests into one stage")
            seen.append(child.request)
        return i

    walk(root, 1)
    return stages, children


def _signing_pools(step, keys):
    pools = []
    for label in step.uses:
        key, mode = label.split(".")
        pools.append((bytes.fromhex(keys[key]["hex"]), mode))
    return tuple(pools)


def protect(root, keys, budgets, *, allowances=(), objective="total"):
    """Minimize the worst total bytes, peak bytes or L uses over the supplied cases.

    No observations inside a case are available before its parent reveals that case.
    Returns None when no strategy can serve every path. No signing or reservations.
    """
    if objective not in ("total", "peak", "long"):
        raise ValueError("expected total, peak or long")
    stages, children = _index(root)
    requests = [s.request for s in stages]
    transitions, initial, sizes, hashes = _prepare(requests, keys, budgets, allowances)

    def commitments(step, count):
        if count == 0:
            yield Commitment(None, (), None)
            return
        # Within this request the transaction and sighash are fixed. Equal scripts
        # in the same tree have the same signing message, even via different proofs.
        leaf_hash = hashes[step.expression]
        pools = _signing_pools(step, keys)
        if count is None:
            yield Commitment(leaf_hash, pools, step)
        else:
            for chosen in combinations(pools, count):
                yield Commitment(leaf_hash, tuple(sorted(chosen)), None)

    def combine(step, future):
        suffix = future.worst if future else 0
        if objective == "peak":
            return max(step.witness_bytes, suffix)
        if objective == "long":
            return sum(label.endswith(".L") for label in step.uses) + suffix
        return step.witness_bytes + suffix

    remaining = 500_000
    first = []

    @cache
    def visit(i, used):
        nonlocal remaining
        remaining -= sizes[i]
        if remaining < 0:
            raise ValueError("scenario search limit exceeded")
        # Group full witnesses by what would have to be issued before disclosure.
        # Debit the entire witness once. Every completion includes the early uses.
        groups = {}
        for step, after in transitions(i, used):
            for prefix in commitments(step, stages[i].reveal_after):
                groups.setdefault(prefix, []).append((step, after))

        answer = None
        for prefix, options in groups.items():
            outcomes = []
            worst = 0
            for child in children[i] or (None,):
                best = None
                remaining -= len(options)
                if remaining < 0:
                    raise ValueError("scenario search limit exceeded")
                for step, after in options:
                    future = None if child is None else visit(child, after)
                    if child is not None and future is None:
                        continue
                    cost = combine(step, future)
                    if best is None or cost < best[0]:
                        best = cost, Continuation(step, future)
                if best is None:
                    break
                worst = max(worst, best[0])
                outcomes.append(best[1])
            else:
                decision = Decision(worst, prefix, tuple(outcomes))
                if i == 0:
                    first.append(decision)
                if answer is None or worst < answer.worst:
                    answer = decision
        return answer

    result = visit(0, initial)
    return None if result is None else Advice(result, tuple(first))
