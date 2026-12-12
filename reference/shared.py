"""Exact small-batch planning over complete leaves and shared public signing pools."""

from dataclasses import dataclass
from functools import cache
from itertools import combinations, product

from .capacity import Budget
from .composition import Group, compile_tree
from .planner import Choice, eligible, relative_lock, uint, witness_parts
from .script import Slot, call, compile_policy, tapleaf_hash
from .spend import tagged

Pool = tuple[bytes, str]  # 48-byte public key and F or L


@dataclass(frozen=True)
class Allowance:
    """Additional wallet authorization. Every issuance in these pools costs one."""

    pools: frozenset[Pool]
    remaining: int


@dataclass(frozen=True)
class Request:
    """One distinct fresh message. A tree is an expression or a binary tuple of trees."""

    tree: str | tuple
    max_witness_bytes: int = 0xFFFFFFFF
    version: int = 2
    sequence: int = 0xFFFFFFFD
    hash_type: int = 0
    allowed: frozenset[Pool] | None = None


@dataclass(frozen=True)
class Selection:
    expression: str
    siblings: tuple[bytes, ...]  # bottom up
    uses: tuple[str, ...]  # active key.mode labels in script order
    arguments: tuple[str | None, ...]  # bottom to top, None denotes the empty vector
    witness_bytes: int


@dataclass(frozen=True)
class Batch:
    cheapest: tuple[Selection, ...]  # minimizes total bytes, then peak among ties
    min_peak: int  # independent optima, possibly different schedules
    min_long: int
    first: tuple[Selection, ...]  # all first choices with a feasible continuation


def _compile(text, keys):
    """Reuse the flat and nested grammars. A group counts satisfied children."""
    name, _ = call(text)
    if name in ("and_b", "or_b", "thresh"):
        try:
            return compile_tree(text, keys).root, 0
        except ValueError:
            if name != "thresh":
                raise
            # The original flat compiler handles s: and paired or_d thresholds.
    leaf = compile_policy(text, keys)
    return Group(leaf.k, leaf.slots, leaf.script), leaf.delay


def _terminals(node):
    if isinstance(node, Slot):
        yield node
    else:
        for child in node.children:
            yield from _terminals(child)


def _masks(node):
    """True means satisfy. A false subtree uses only unsigned dissatisfactions."""
    if isinstance(node, Slot):
        return ((True,),)
    options = [_masks(child) for child in node.children]
    masks = []
    for chosen in combinations(range(len(options)), node.k):
        parts = [opt if i in chosen else ((False,) * len(opt[0]),) for i, opt in enumerate(options)]
        masks.extend(sum(parts, ()) for parts in product(*parts))
    return tuple(masks)


def _paths(tree, keys, level=0):
    if isinstance(tree, str):
        root, delay = _compile(tree, keys)
        return bytes.fromhex(tapleaf_hash(root.script)), [(tree, root, delay, ())]
    if not isinstance(tree, tuple) or len(tree) != 2 or level >= 8:
        raise ValueError("expected a binary tree up to depth 8")
    left, lp = _paths(tree[0], keys, level + 1)
    right, rp = _paths(tree[1], keys, level + 1)
    root = tagged(b"TapBranch", b"".join(sorted((left, right))))
    return root, [(s, n, d, p + (right,)) for s, n, d, p in lp] + [
        (s, n, d, p + (left,)) for s, n, d, p in rp
    ]


def _prepare(requests, keys, budgets, allowances, *, charged=frozenset()):
    """Compile choices with optional prior debits from one feasible early witness."""
    owners, pools, limits, templates = {}, {}, [], []
    leaf_hashes = {}
    # Within a leaf each public key can participate at most once.
    horizon = len(requests) + int(bool(charged))

    def pool(label, mode):
        record = keys[label]
        public = bytes.fromhex(record["hex"])
        if owners.setdefault(public, record["owner"]) != record["owner"]:
            raise ValueError("conflicting owner for the same public bytes")
        identity = public, mode
        if identity not in pools:
            budget = budgets.get(public, Budget())
            if mode == "F":
                lengths = []
                for length, n in budget.f_runs:
                    lengths.extend([length] * min(n, horizon - len(lengths)))
                    if len(lengths) == horizon:
                        break
            else:
                lengths = [5777] * min(budget.l_remaining, horizon)
            pools[identity] = len(limits)
            limits.append(lengths)
        return pools[identity]

    for request in requests:
        if request.allowed is not None and not isinstance(request.allowed, frozenset):
            raise ValueError("expected a frozen set of allowed pools")
        uint(request.max_witness_bytes, 0xFFFFFFFF)
        uint(request.hash_type, 1)
        blocks = (relative_lock(request.version, request.sequence) or {}).get("blocks", 0)
        row = []
        _, paths = _paths(request.tree, keys)
        for text, root, delay, siblings in paths:
            leaf_hashes[text] = tapleaf_hash(root.script)
            slots = tuple(_terminals(root))
            if len(slots) > 6:
                raise ValueError("batch oracle supports at most 6 terminals per leaf")
            options = []
            for slot in slots:
                # Check identity consistency even on a currently locked path.
                modes = []
                for k, m in eligible(slot, slot.delay):
                    index = pool(k, m)
                    if m == "L" and blocks < slot.delay:
                        continue
                    if (
                        request.allowed is None
                        or (bytes.fromhex(keys[k]["hex"]), m) in request.allowed
                    ):
                        modes.append((k, m, index))
                options.append(modes)
            if delay > blocks:
                continue
            for mask in _masks(root):
                choices = [options[i] if on else (None,) for i, on in enumerate(mask)]
                for selected in product(*choices):
                    row.append((text, root.script, siblings, slots, selected))
                    if len(row) > 1024:
                        raise ValueError("batch oracle template limit exceeded")
        templates.append(row)

    for request in requests:
        if request.allowed is not None and not request.allowed <= pools.keys():
            raise ValueError("unknown pool in request")
    groups = []
    for allowance in allowances:
        members = allowance.pools
        if not isinstance(members, frozenset) or not members or not members <= pools.keys():
            raise ValueError("unknown or empty allowance group")
        remaining = uint(allowance.remaining, (1 << 64) - 1)
        groups.append((tuple(pools[p] for p in members), remaining))

    def transitions(i, used):
        request = requests[i]
        for text, script, siblings, slots, selected in templates[i]:
            after, choices = list(used), []
            for slot, entry in zip(slots, selected, strict=True):
                if entry is None:
                    choices.append(None)
                    continue
                key, mode, index = entry
                if after[index] == len(limits[index]):
                    break
                length = limits[index][after[index]] + request.hash_type
                if length > slot.cap:
                    break  # Another leaf might still accept this counter.
                after[index] += 1
                choices.append(Choice(key, mode, length, True))
            else:
                # Derive every overlapping allowance from the same usage vector.
                if any(sum(after[j] for j in members) > n for members, n in groups):
                    continue
                size, _, args = witness_parts(script, slots, choices, 1 + 32 * len(siblings))
                if size <= request.max_witness_bytes:
                    uses = tuple(c.label for c in choices if c)
                    yield Selection(text, siblings, uses, tuple(args), size), tuple(after)

    if any(p not in pools or not limits[pools[p]] for p in charged):
        raise ValueError("cannot charge an unavailable pool")
    # Dict insertion order is the coordinate order assigned by pool() above.
    initial = tuple(int(p in charged) for p in pools)
    return transitions, initial, tuple(map(len, templates)), leaf_hashes


def analyze_batch(requests, keys, budgets, *, allowances=()):
    """Minimum total bytes, peak bytes and L count, or None if no complete schedule.

    No signing or cache lookups. See SHARED.md for input assumptions and bounds.
    """
    if not 1 <= len(requests) <= 8:
        raise ValueError("expected 1..8 distinct fresh messages")
    transitions, initial, sizes, _ = _prepare(requests, keys, budgets, allowances)
    # One position per (public bytes, mode). A rejected branch changes no position.
    first = []
    visits = 0

    @cache
    def visit(i, used):
        nonlocal visits
        if i == len(requests):
            return (0, 0), 0, 0, ()
        visits += sizes[i]
        if visits > 500_000:
            raise ValueError("batch oracle search limit exceeded")
        peak = longs = float("inf")
        best = (float("inf"), float("inf"))
        schedule = None
        for step, after in transitions(i, used):
            tail = visit(i + 1, after)
            if tail is None:
                continue
            if i == 0:
                first.append(step)
            (cost, tie_peak), high, count, suffix = tail
            peak = min(peak, max(step.witness_bytes, high))
            longs = min(longs, count + sum(label.endswith(".L") for label in step.uses))
            candidate = step.witness_bytes + cost, max(step.witness_bytes, tie_peak)
            if candidate < best:
                best = candidate
                schedule = (step,) + suffix
        if schedule is not None:
            return best, peak, longs, schedule
        return None

    answer = visit(0, initial)
    if answer is None:
        return None
    _, peak, longs, schedule = answer
    return Batch(schedule, peak, longs, tuple(dict.fromkeys(first)))
