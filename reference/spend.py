"""Build a one-input synthetic P2MR spend from a compiler and signer quotes.

Only public test fixtures are supported. No external transactions or broadcast.
"""

from dataclasses import dataclass
from hashlib import sha256
from typing import Protocol

from .planner import plan, uint
from .script import compact, compile_policy
from .simulator import Quote, StaleQuote


def tagged(name, payload):
    return sha256(sha256(name).digest() * 2 + payload).digest()


def item(payload):
    return compact(len(payload)) + payload


def witness(items):
    return compact(len(items)) + b"".join(map(item, items))


class ScriptLeaf(Protocol):
    @property
    def script(self) -> bytes: ...

    @property
    def leaf_hash(self) -> str: ...


@dataclass(frozen=True)
class Spend:
    """Fixed test format. Version 2, input index 0, one change output, no annex."""

    leaf: ScriptLeaf
    outpoint: bytes
    prevout: bytes
    sequence: int
    output: bytes
    control: bytes
    hash_type: int

    @classmethod
    def synthetic(cls, leaf, tag, sequence, fee, siblings, hash_type):
        uint(sequence, 0xFFFFFFFF)
        uint(hash_type, 1)
        uint(fee, 999_999)
        uint(len(siblings), 128)
        root = bytes.fromhex(leaf.leaf_hash)
        for sibling in siblings:
            if not isinstance(sibling, bytes) or len(sibling) != 32:
                raise ValueError("expected 32-byte sibling hash")
            root = tagged(b"TapBranch", b"".join(sorted((root, sibling))))
        control = b"\xc1" + b"".join(siblings)
        script_pubkey = item(b"\x52\x20" + root)
        outpoint = sha256(b"SHRINCS public test outpoint/" + tag.encode()).digest() + bytes(4)
        prevout = (1_000_000).to_bytes(8, "little") + script_pubkey
        output = (1_000_000 - fee).to_bytes(8, "little") + script_pubkey
        return cls(leaf, outpoint, prevout, sequence, output, control, hash_type)

    @property
    def digest(self):
        # Epoch, hash type, nVersion and nLockTime, followed by the five BIP341 hashes.
        prefix = bytes([0, self.hash_type, 2, 0, 0, 0]) + bytes(4)
        fields = (
            self.outpoint,
            self.prevout[:8],
            self.prevout[8:],
            self.sequence.to_bytes(4, "little"),
            self.output,
        )
        body = b"".join(sha256(field).digest() for field in fields)
        # Script path, input index, TapLeaf, SHRINCS key version, no CODESEPARATOR.
        extension = b"\x02" + bytes(4) + bytes.fromhex(self.leaf.leaf_hash) + b"\x03" + b"\xff" * 4
        return tagged(b"TapSighash", prefix + body + extension)

    def serialize(self, stack=b""):
        marker = b"\x00\x01" if stack else b""
        txin = self.outpoint + b"\x00" + self.sequence.to_bytes(4, "little")
        return (
            (2).to_bytes(4, "little")
            + marker
            + b"\x01"
            + txin
            + b"\x01"
            + self.output
            + stack
            + bytes(4)
        )


@dataclass(frozen=True)
class Order:
    """The exact in-process decision. All fields are immutable, including the quotes."""

    spend: Spend
    arguments: tuple[Quote | None, ...]  # bottom to top
    witness_bytes: int
    limit: int


def preview(
    signer,
    expression,
    keys,
    allow,
    *,
    tag,
    sequence=0xFFFFFFFD,
    fee=10_000,
    siblings=(),
    hash_type=0,
    max_witness_bytes=0xFFFFFFFF,
):
    """Return the planner report and a proposed order. Nothing is reserved."""
    leaf = compile_policy(expression, keys)
    spend = Spend.synthetic(leaf, tag, sequence, fee, siblings, hash_type)
    digest = spend.digest
    context = dict(
        digest=digest.hex(), version=2, sequence=sequence, depth=len(siblings), hash_type=hash_type
    )
    offers = []
    quotes = {}
    for label in allow:
        key, _, mode = label.partition(".")
        if key not in keys or mode not in ("F", "L"):
            raise ValueError("expected a registered key and mode")
        q = signer.quote(bytes.fromhex(keys[key]["hex"]), mode, digest, hash_type)
        if q is not None:
            quotes[label] = q
            offers.append(q.offer(key))
    report = plan(
        dict(
            expression=expression,
            keys=keys,
            context=context,
            offers=offers,
            max_witness_bytes=max_witness_bytes,
        )
    )
    if report["status"] != "planned":
        return report, None
    args = tuple(quotes[name] if name else None for name in report["arguments"])
    return report, Order(spend, args, report["witness_bytes"], max_witness_bytes)


def complete(signer, order: Order):
    """Simulate approval of this specific order. Return the spent CTxOut and raw spend."""
    if not isinstance(order, Order):
        raise ValueError("a selected order is required")
    spend = order.spend
    digest = spend.digest
    tail = [spend.leaf.script, spend.control]
    lengths = [q.length if q else 0 for q in order.arguments] + list(map(len, tail))
    estimate = len(compact(len(lengths))) + sum(n + len(compact(n)) for n in lengths)
    if estimate != order.witness_bytes or estimate > order.limit:
        raise ValueError("witness does not match the approved size")
    # Preflight every selected quote. A concurrent use after this check can still
    # interrupt a batch. issue() checks each individual reservation again.
    for q in order.arguments:
        if q is None:
            continue
        if q.digest != digest or q.hash_type != spend.hash_type:
            raise StaleQuote("different signing message")
        current = signer.quote(*q.identity)
        if current != q and not (current and current.token is None and current.length == q.length):
            raise StaleQuote("selected quote changed")
    # Issue in script order, serialize in witness order. Empty items consume nothing.
    top_first = [signer.issue(q) if q else b"" for q in reversed(order.arguments)]
    stack = witness(top_first[::-1] + tail)
    if len(stack) != order.witness_bytes:
        raise ValueError("assembled witness changed size")
    return spend.prevout, spend.serialize(stack)
