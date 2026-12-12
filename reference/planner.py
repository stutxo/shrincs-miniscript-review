"""Compute a canonical witness template for one leaf. No signing or reservation."""

from dataclasses import dataclass
import re

from .script import Leaf, compact, compile_policy


def f_size(depth):
    if type(depth) is not int or not 1 <= depth <= 255:
        raise ValueError("invalid FXMSS depth")
    return 531 + (min(depth, 64) + 7) // 8 + 16 * depth


SIZES = {"F": tuple(f_size(d) for d in range(1, 256)), "L": (5777,)}


@dataclass(frozen=True)
class Choice:
    key: str
    mode: str
    length: int
    fresh: bool

    @property
    def label(self):
        return self.key + "." + self.mode


def fields(obj, required, optional=()):
    if not isinstance(obj, dict) or required - obj.keys() or obj.keys() - required - set(optional):
        raise ValueError(f"expected {sorted(required)} with optional {sorted(optional)}")


def uint(n, maximum):
    if type(n) is not int or not 0 <= n <= maximum:
        raise ValueError(f"expected an integer in 0..{maximum}")
    return n


def digest(s):
    if not isinstance(s, str) or not re.fullmatch("[0-9a-f]{64}", s):
        raise ValueError("expected a 32-byte lowercase digest")
    return s


def read_offers(offers, names, message, suffix):
    """At most one fresh quote and one verified cache entry per key and mode."""
    if not isinstance(offers, list):
        raise ValueError("offers must be a list")
    seen = set()
    available = {}
    for o in offers:
        fresh = isinstance(o, dict) and "remaining" in o
        fields(o, {"key", "mode", "length", "remaining" if fresh else "cached_for"})
        key, mode, n = o["key"], o["mode"], uint(o["length"], 5778)
        if not isinstance(key, str) or key not in names or mode not in ("F", "L"):
            raise ValueError("unknown key or mode")
        if n - suffix not in SIZES[mode]:
            raise ValueError("length does not match mode and hash type")
        if (key, mode, fresh) in seen:
            raise ValueError("ambiguous offer")
        seen.add((key, mode, fresh))
        if fresh:
            # An implementation limit on the quote does not establish the
            # actual remaining capacity of this key. The signer supplies that.
            maximum = (1 << 64) - 1 if mode == "F" else 1 << 40
            usable = uint(o["remaining"], maximum) > 0
        else:
            usable = digest(o["cached_for"]) == message
        if usable:
            available.setdefault((key, mode), []).append(Choice(key, mode, n, fresh))
    return available


def select(leaf: Leaf, alternatives, *, largest=False):
    """Choose k independent votes. A paired F also removes one empty item."""
    candidates = []
    for i, (slot, options) in enumerate(zip(leaf.slots, alternatives, strict=True)):
        if not options:
            continue
        # Every signature has a three-byte length prefix. L always costs
        # more than F, even at a CompactSize item-count transition.
        pick = (max if largest else min)(options, key=lambda c: (c.length, c.fresh))
        delta = pick.length + 2 - int(slot.paired and pick.mode == "F")
        candidates.append((-delta if largest else delta, pick.fresh, i, pick))
    if len(candidates) < leaf.k:
        return None
    chosen = {i: c for _, _, i, c in sorted(candidates)[: leaf.k]}
    return [chosen.get(i) for i in range(len(leaf.slots))]


def witness(leaf, choices, control):
    return witness_parts(leaf.script, leaf.slots, choices, control)


def witness_parts(script, slots, choices, control):
    """Serialize the argument layout after a planner has picked the active terminals."""
    args = []
    for slot, c in reversed(list(zip(slots, choices, strict=True))):
        args.append(c)
        if slot.paired and (c is None or c.mode == "L"):
            args.append(None)
    lengths = [c.length if c else 0 for c in args]
    items = lengths + [len(script), control]
    size = len(compact(len(items))) + sum(len(compact(n)) + n for n in items)
    return size, lengths, [c.label if c else None for c in args]


def relative_lock(version, sequence):
    """Return the transaction's relative lock separately from any conditional CSV."""
    uint(version, 0xFFFFFFFF)
    uint(sequence, 0xFFFFFFFF)
    if version < 2 or sequence & (1 << 31):
        return None
    units = sequence & 0xFFFF
    return {"seconds": units * 512} if sequence & (1 << 22) else {"blocks": units}


def eligible(slot, blocks):
    if slot.f_key:
        yield slot.f_key, "F"
    if slot.l_key and blocks >= slot.delay:
        yield slot.l_key, "L"


def plan(request: dict) -> dict:
    """Minimize this input's witness bytes, then fresh uses, then slot index."""
    fields(request, {"expression", "keys", "context", "offers"}, {"max_witness_bytes"})
    leaf = compile_policy(request["expression"], request["keys"])
    context = request["context"]
    fields(context, {"digest", "hash_type", "version", "sequence", "depth"})
    message = digest(context["digest"])
    suffix = uint(context["hash_type"], 1)
    control = 1 + 32 * uint(context["depth"], 128)
    relative = relative_lock(context["version"], context["sequence"])
    limit = uint(request.get("max_witness_bytes", 0xFFFFFFFF), 0xFFFFFFFF)
    names = {k for x in leaf.slots for k in (x.f_key, x.l_key) if k}
    offers = read_offers(request["offers"], names, message, suffix)

    blocks = (relative or {}).get("blocks", 0)

    ready = []
    possible = []
    for slot in leaf.slots:
        qualified, encodings = [], []
        for key, mode in eligible(slot, blocks):
            qualified.extend(c for c in offers.get((key, mode), []) if c.length <= slot.cap)
            sizes = [n + suffix for n in SIZES[mode] if n + suffix <= slot.cap]
            if sizes:
                encodings.extend(Choice(key, mode, n, False) for n in (sizes[0], sizes[-1]))
        ready.append(qualified)
        possible.append(encodings)

    result = dict(
        status="unavailable",
        script_hex=leaf.script.hex(),
        leaf_hash=leaf.leaf_hash,
        script_bytes=len(leaf.script),
        control_bytes=control,
        relative_lock=relative,
        encoding_range=None,
        fresh_requests=[],
        uses={},
    )
    if blocks < leaf.delay:
        return dict(result, reason="relative_lock")
    low, high = select(leaf, possible), select(leaf, possible, largest=True)
    if low is None:
        return dict(result, reason="no_eligible_encoding")
    result["encoding_range"] = [witness(leaf, c, control)[0] for c in (low, high)]
    choices = select(leaf, ready)
    if choices is None:
        return dict(result, reason="insufficient_eligible_votes")
    size, lengths, arguments = witness(leaf, choices, control)
    if size > limit:
        return dict(result, reason="witness_limit", minimum_offered_bytes=size)
    votes = "".join(c.mode if c else "-" for c in choices)
    cost = 75 * votes.count("F") + 750 * votes.count("L")
    fresh = [c for c in choices if c and c.fresh]
    return dict(
        result,
        status="planned",
        votes=votes,
        arguments=arguments,
        argument_lengths=lengths,
        witness_bytes=size,
        validation_cost=cost,
        validation_budget=50 + size,
        fresh_requests=[
            dict(key=c.key, mode=c.mode, length=c.length, digest=message) for c in fresh
        ],
        uses={c.label: 1 for c in fresh},
    )
