"""Strict, intentionally small grammar. No signer, wallet or external modules."""

from dataclasses import dataclass
from hashlib import sha256
import re

CHECK = b"\xd2"
VERIFY = b"\xd3"
CHECKADD = b"\xd4"
# 5777 is 0x1691. Script numbers are little-endian signed magnitude.
SHORT = bytes.fromhex("82 02 91 16 9f")  # SIZE <5777> LESSTHAN
F_ONLY = SHORT + b"\x69"
L_ONLY = bytes.fromhex("82 51 02 91 16 a5 91 69")  # SIZE 1 <5777> WITHIN NOT VERIFY
IDENT = re.compile(r"[A-Za-z][A-Za-z0-9_]*")


def compact(n: int) -> bytes:
    if n < 253:
        return bytes([n])
    for tag, size in ((253, 2), (254, 4), (255, 8)):
        if n < 1 << (8 * size):
            return bytes([tag]) + n.to_bytes(size, "little")
    raise ValueError("CompactSize overflow")


def script_num(n: int) -> bytes:
    if n < 0:
        raise ValueError("expected nonnegative Script number")
    if n == 0:
        return b"\x00"
    if n <= 16:
        return bytes([0x50 + n])
    size = (n.bit_length() + 8) // 8
    return bytes([size]) + n.to_bytes(size, "little")


def nat(s: str, limit: int) -> int:
    if not re.fullmatch(r"[1-9][0-9]*", s) or len(s) > len(str(limit)) or int(s) > limit:
        raise ValueError(f"expected a canonical integer in 1..{limit}")
    return int(s)


def call(s: str):
    """Split one call at its outer commas. Wrappers are handled by the parent."""
    name, sep, rest = s.partition("(")
    if not sep or not rest.endswith(")") or not IDENT.fullmatch(name):
        raise ValueError(f"invalid fragment {s!r}")
    depth = start = 0
    parts = []
    for i, ch in enumerate(rest[:-1]):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(rest[start:i])
            start = i + 1
        if depth < 0:
            raise ValueError("unbalanced expression")
    parts.append(rest[start:-1])
    if depth or not all(parts):
        raise ValueError("unbalanced or missing argument")
    return name, parts


@dataclass(frozen=True)
class Slot:
    """One vote. The empty key name denotes a disabled mode."""

    script: bytes
    f_key: str
    l_key: str
    delay: int = 0
    cap: int = 5778
    paired: bool = False  # or_d consumes an extra empty item on L and dissatisfaction


def tapleaf_hash(script: bytes) -> str:
    tag = sha256(b"TapLeaf").digest()
    return sha256(tag + tag + b"\xc0" + compact(len(script)) + script).hexdigest()


@dataclass(frozen=True)
class Leaf:
    script: bytes
    slots: tuple[Slot, ...]
    k: int
    delay: int = 0  # unconditional block CSV, independent of slot delays

    @property
    def leaf_hash(self):
        return tapleaf_hash(self.script)


def compile_policy(expression: str, keys: dict) -> Leaf:
    """Compile one complete B expression, with explicit ownership metadata."""
    if not isinstance(expression, str) or not isinstance(keys, dict):
        raise ValueError("expected expression string and registered keys")
    seen, owners = set(), set()

    def register(*names):
        identities = set()
        pushes = []
        for name in names:
            match = re.fullmatch(r"shr\(([A-Za-z][A-Za-z0-9_]*)\)", name)
            if not match or match[1] not in keys:
                raise ValueError(f"expected a registered shr key, got {name}")
            label = match[1]
            record = keys[label]
            if not isinstance(record, dict) or record.keys() != {"hex", "owner"}:
                raise ValueError("key records need exactly hex and owner")
            raw, owner = record["hex"], record["owner"]
            if not isinstance(raw, str) or not re.fullmatch("[a-fA-F0-9]{96}", raw):
                raise ValueError("SHRINCS requires 48 public key bytes")
            if not isinstance(owner, str) or not IDENT.fullmatch(owner):
                raise ValueError("invalid owner")
            pub = bytes.fromhex(raw)
            if pub in seen:
                raise ValueError("duplicate public key or alias")
            seen.add(pub)
            identities.add(owner)
            pushes.append((label, b"\x30" + pub))
        if len(identities) != 1 or identities & owners:
            raise ValueError("require one owner per slot and one slot per owner")
        owners.update(identities)
        return pushes

    def atom(text):
        name, xs = call(text)
        if name == "or_d" and len(xs) == 2:
            first, a = call(xs[0])
            second, b = call(xs[1])
            if first != "pk_f" or second != "pk_l" or len(a) != 1 or len(b) != 1:
                raise ValueError("only or_d(pk_f(...),pk_l(...)) is supported")
            (f_key, p), (l_key, r) = register(a[0], b[0])
            code = F_ONLY + p + CHECK + b"\x73\x64" + L_ONLY + r + CHECK + b"\x68"
            return Slot(code, f_key, l_key, paired=True)
        if name == "pk_by_mode" and len(xs) == 2:
            (f_key, p), (l_key, r) = register(*xs)
            return Slot(SHORT + b"\x63" + p + b"\x67" + r + b"\x68" + CHECK, f_key, l_key)
        if name in ("pk", "pk_f", "pk_l") and len(xs) == 1:
            ((key, push),) = register(*xs)
            prefix = {"pk": b"", "pk_f": F_ONLY, "pk_l": L_ONLY}[name]
            return Slot(
                prefix + push + CHECK, "" if name == "pk_l" else key, "" if name == "pk_f" else key
            )
        if name == "pk_later" and len(xs) == 2:
            ((key, push),) = register(xs[0])
            delay = nat(xs[1], 65535)
            code = SHORT[:-1] + b"\xa2\x63" + script_num(delay) + b"\xb2\x75\x68"
            return Slot(code + push + CHECK, key, key, delay=delay)
        if name == "pk_cap" and len(xs) == 2:
            ((key, push),) = register(xs[0])
            cap = nat(xs[1], 5778)
            if cap < 548:
                raise ValueError("cap excludes every signature")
            return Slot(b"\x82" + script_num(cap) + b"\xa1\x69" + push + CHECK, key, key, cap=cap)
        raise ValueError(f"unsupported terminal {text!r}")

    name, args = call(expression)
    if name in ("multi_a", "thresh"):
        k = nat(args[0], len(args) - 1)
        if name == "multi_a":
            if len(args) - 1 > 999:
                raise ValueError("initial arguments plus key exceed the stack limit")
            slots = tuple(atom("pk(" + arg + ")") for arg in args[1:])
            code = slots[0].script + b"".join(x.script[:-1] + CHECKADD for x in slots[1:])
            return Leaf(code + script_num(k) + b"\x9c", slots, k)
        first = atom(args[1])
        slots = [first]
        code = bytearray(first.script)
        for arg in args[2:]:
            if not arg.startswith(("s:", "a:")):
                raise ValueError("missing threshold wrapper")
            x = atom(arg[2:])
            if x.paired != first.paired or arg[:2] != ("a:" if x.paired else "s:"):
                raise ValueError("use homogeneous one-item children with s: or or_d pairs with a:")
            slots.append(x)
            code += (b"\x6b" + x.script + b"\x6c" if x.paired else b"\x7c" + x.script) + b"\x93"
        # Conservative bound including the transient SIZE and WITHIN operands.
        if sum(1 + int(x.paired) for x in slots) + 3 > 1000:
            raise ValueError("threshold exceeds the reference stack bound")
        return Leaf(bytes(code) + script_num(k) + b"\x87", tuple(slots), k)
    # Each allowed left child ends in a single CHECK, even for the key selector.
    verifiable = ("v:pk(", "v:pk_f(", "v:pk_l(", "v:pk_by_mode(")
    if name == "and_v" and len(args) == 2 and args[0].startswith(verifiable):
        left = atom(args[0][2:])
        code = left.script[:-1] + VERIFY
        right, xs = call(args[1])
        if right == "older" and len(xs) == 1:
            delay = nat(xs[0], 65535)
            return Leaf(code + script_num(delay) + b"\xb2", (left,), 1, delay)
        tail = atom(args[1])
        return Leaf(code + tail.script, (left, tail), 2)
    x = atom(expression)
    return Leaf(x.script, (x,), 1)
