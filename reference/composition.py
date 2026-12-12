"""Read-once SHRINCS policies. See COMPOSITION.md for the scope and proof."""

from collections.abc import Mapping
from dataclasses import dataclass
from itertools import accumulate
from types import MappingProxyType

from .capacity import Budget, fresh_limit
from .planner import digest, eligible, read_offers, relative_lock, uint
from .script import Slot, call, compile_policy, nat, script_num, tapleaf_hash
from .spend import witness


@dataclass(frozen=True)
class Group:
    k: int
    children: tuple["Group | Slot", ...]
    script: bytes


@dataclass(frozen=True)
class Policy:
    root: Group | Slot
    public: Mapping[str, bytes]
    width: int  # One argument per terminal, including every empty item.

    @property
    def script(self):
        return self.root.script

    @property
    def leaf_hash(self):
        return tapleaf_hash(self.script)


def compile_tree(expression, keys):
    """Each B child has a unique unsigned dissatisfaction. Later children use a:."""
    if not isinstance(expression, str) or not isinstance(keys, dict):
        raise ValueError("expected expression string and registered keys")
    public, seen, owners = {}, set(), set()

    def parse(text, level):
        if level > 64:
            raise ValueError("tree exceeds research depth bound")
        name, args = call(text)
        if name in ("pk", "pk_f", "pk_l", "pk_by_mode", "pk_cap", "pk_later"):
            (slot,) = compile_policy(text, keys).slots
            # The terminal compiler checked distinct bytes and one owner within this vote.
            owner = keys[slot.f_key or slot.l_key]["owner"]
            if owner in owners:
                raise ValueError("repeated owner across terminals")
            owners.add(owner)
            for label in {slot.f_key, slot.l_key} - {""}:
                pub = bytes.fromhex(keys[label]["hex"])
                if pub in seen:
                    raise ValueError("repeated public key across terminals")
                seen.add(pub)
                public[label] = pub
            return slot
        if name == "thresh":
            k = nat(args[0], len(args) - 1)
            args = args[1:]
            op = b"\x93"  # ADD
        elif name in ("and_b", "or_b") and len(args) == 2:
            k, op = (2, b"\x9a") if name == "and_b" else (1, b"\x9b")
        else:
            raise ValueError("unsupported group")
        children = [parse(args[0], level + 1)]
        script = bytearray(children[0].script)
        for arg in args[1:]:
            if not arg.startswith("a:"):
                raise ValueError("expected a: wrapper")
            child = parse(arg[2:], level + 1)
            children.append(child)
            script += b"\x6b" + child.script + b"\x6c" + op
        if name == "thresh":
            script += script_num(k) + b"\x87"
        return Group(k, tuple(children), bytes(script))

    root = parse(expression, 0)
    if len(owners) + 3 > 1000:
        raise ValueError("tree exceeds conservative stack bound")
    return Policy(root, MappingProxyType(public), len(owners))


@dataclass(frozen=True)
class Cost:
    """Two independent minima. The schedule realizes the byte minimum only."""

    witness_bytes: int
    min_long: int
    byte_schedule: tuple[str, ...]


@dataclass(frozen=True)
class Profile:
    max_fresh: int
    only_f: int
    only_l: int
    costs: tuple[Cost, ...]  # by number of fresh messages, including zero


def _allocate(children, k, rounds):
    """Assign k*rounds uses. Cap each child at one use per round."""
    target = k * rounds
    # Keep the winning quotas for bytes and a separate scalar for L.
    best, fewest = {0: (0, ())}, {0: 0}
    left = sum(min(rounds, child.max_fresh) for child in children)
    for child in children:
        left -= min(rounds, child.max_fresh)
        updated, longs = {}, {}
        for used, (size, quotas) in best.items():
            # Even exhausting all later children must still reach the target.
            low = max(0, target - used - left)
            high = min(rounds, target - used, child.max_fresh)
            for n in range(low, high + 1):
                row = child.costs[n]
                total = used + n
                candidate = size + row.witness_bytes
                if total not in updated or candidate < updated[total][0]:
                    updated[total] = candidate, quotas + (n,)
                count = fewest[used] + row.min_long
                if total not in longs or count < longs[total]:
                    longs[total] = count
        best, fewest = updated, longs

    # Deal consecutive rows cyclically, then replay each child's plan in time order.
    # A wrap must not reverse that child's F counters.
    size, quotas = best[target]
    words = [""] * rounds
    start = 0
    for child, count in zip(children, quotas, strict=True):
        selected = sorted((start + i) % rounds for i in range(count))
        plan = dict(zip(selected, child.costs[count].byte_schedule, strict=True))
        empty = "-" * child.width
        for i in range(rounds):
            words[i] += plan.get(i, empty)
        start += count
    return Cost(size, fewest[target], tuple(words))


@dataclass(frozen=True)
class _Subtree(Profile):
    # Internal costs count only increments over empty arguments.
    width: int


def analyze_tree(
    policy, budgets, *, horizon=1, version=2, sequence=0xFFFFFFFD, hash_type=0, depth=0
):
    """Compute exact fresh limits and short cost curves. No signing, caches or fee caps."""
    uint(horizon, 16)
    suffix = uint(hash_type, 1)
    control = bytes(1 + 32 * uint(depth, 128))
    blocks = (relative_lock(version, sequence) or {}).get("blocks", 0)

    def visit(node):
        if isinstance(node, Slot):
            counts = {"F": 0, "L": 0}
            increments = []
            for key, mode in eligible(node, blocks):
                budget = budgets.get(policy.public[key], Budget())
                counts[mode] = budget.usable(mode, node.cap - suffix)
                if mode == "F":
                    wanted = min(counts["F"], horizon)
                    for length, n in budget.f_runs:
                        if len(increments) == wanted:
                            break
                        increments.extend([length + suffix + 2] * min(n, wanted - len(increments)))
            f, long_count = counts["F"], counts["L"]
            # Every permitted F is shorter than L. Preserve F order, even across runs.
            increments.extend([5777 + suffix + 2] * min(long_count, horizon - len(increments)))
            rows = tuple(
                Cost(size, max(0, n - f), tuple("F" * min(n, f) + "L" * max(0, n - f)))
                for n, size in enumerate(accumulate(increments, initial=0))
            )
            return _Subtree(f + long_count, f, long_count, rows, 1)
        children = [visit(child) for child in node.children]
        limits = [
            fresh_limit(node.k, [getattr(child, field) for child in children])
            for field in ("max_fresh", "only_f", "only_l")
        ]
        rows = tuple(_allocate(children, node.k, r) for r in range(1, min(horizon, limits[0]) + 1))
        return _Subtree(*limits, (Cost(0, 0, ()),) + rows, sum(c.width for c in children))

    result = visit(policy.root)
    base = len(witness([b""] * policy.width + [policy.script, control]))
    costs = tuple(
        Cost(row.witness_bytes + r * base, row.min_long, row.byte_schedule)
        for r, row in enumerate(result.costs)
    )
    return Profile(result.max_fresh, result.only_f, result.only_l, costs)


def completions(
    policy, offers, message, *, require=(), version=2, sequence=0xFFFFFFFD, hash_type=0
):
    """Count canonical mode patterns on one digest, including every required label."""
    available = read_offers(offers, policy.public, digest(message), uint(hash_type, 1))
    blocks = (relative_lock(version, sequence) or {}).get("blocks", 0)
    required = set(require)
    if not required <= {f"{key}.{mode}" for key in policy.public for mode in "FL"}:
        raise ValueError("unknown required key or mode")

    def visit(node):
        if isinstance(node, Slot):
            forced = required & {
                f"{key}.{mode}" for key in (node.f_key, node.l_key) if key for mode in "FL"
            }
            # Cached and fresh offers for one mode realize the same pattern.
            count = sum(
                forced <= {f"{key}.{mode}"}
                and any(c.length <= node.cap for c in available.get((key, mode), []))
                for key, mode in eligible(node, blocks)
            )
            return int(not forced), count
        # Degree k of the product of (unsigned dissatisfaction + satisfaction * x).
        coefficients = [1] + [0] * node.k
        for child in node.children:
            d, s = visit(child)
            for i in range(node.k, 0, -1):
                coefficients[i] = coefficients[i] * d + coefficients[i - 1] * s
            coefficients[0] *= d
        return coefficients[0], coefficients[node.k]

    return visit(policy.root)[1]
