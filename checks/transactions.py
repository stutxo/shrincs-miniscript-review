"""Exercise the proposed 48-byte scripts with the pinned Python signer and C++ node.

The deterministic seeds below are public, disposable test fixtures. Never use
this generator, its keys or its in-memory counters to hold or move any funds.
See REPRODUCE.md for the two pinned dependencies.
"""

import hashlib
import itertools
import subprocess
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import shrincs
import test_framework.script as op
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut

CTX = b"bitcoin/tapscript"
CHECK = op.OP_CHECKSHRINCS
VERIFY = op.OP_CHECKSHRINCSVERIFY
ADD = op.OP_CHECKSHRINCSADD
F_ONLY = [op.OP_SIZE, 5777, op.OP_LESSTHAN, op.OP_VERIFY]
L_ONLY = [op.OP_SIZE, 1, 5777, op.OP_WITHIN, op.OP_NOT, op.OP_VERIFY]
L_LATER = [
    op.OP_SIZE,
    5777,
    op.OP_GREATERTHANOREQUAL,
    op.OP_IF,
    144,
    op.OP_CHECKSEQUENCEVERIFY,
    op.OP_DROP,
    op.OP_ENDIF,
]


class Fixture:
    def __init__(self, name, shape=0, depth=3):
        seed = hashlib.sha384(b"public miniscript lab v2/" + name.encode()).digest()
        self.sk, self.key = shrincs.shrincs_keygen(seed, bytes([shape, depth]))
        self.counter = 0

    def sign(self, case, mode, hash_type=0):
        # Never sign different requests with the same synthetic F slot.
        counter = None
        if mode in ("F", "exhausted"):
            counter = self.counter
            self.counter += 1
        digest = case.digest(hash_type)
        sig = shrincs.shrincs_sign(digest, CTX, self.sk, counter, None)
        assert isinstance(sig, bytes) and (sig[0] == 255) == (mode != "F")
        assert shrincs.shrincs_verify(digest, sig, CTX, self.key)
        return sig + (bytes([hash_type]) if hash_type else b"")


class Case:
    def __init__(self, scripts, seq=0xFFFFFFFD, selected=0, version=2):
        tree = [(i, op.CScript(s)) for i, s in enumerate(scripts)]
        leaves, root = op.taproot_tree_helper(tree)
        _, ver, self.script, path, _ = leaves[selected]
        self.control = bytes([ver | 1]) + path
        self.coin = CTxOut(1000000, op.CScript([2, root]))
        self.tx = CTransaction()
        self.tx.version = version
        self.tx.vin = [CTxIn(COutPoint(123, 0), b"", seq)]
        self.tx.vout = [CTxOut(900000, op.CScript([2, bytes(32)]))]

    def digest(self, hash_type=0):
        return op.TaprootSignatureHash(
            self.tx,
            [self.coin],
            hash_type,
            scriptpath=True,
            leaf_script=self.script,
            key_version=3,
            codeseparator_pos=0xFFFFFFFF,
        )

    def trial(self, name, args, valid, expected_size=None):
        w = CTxInWitness()
        w.scriptWitness.stack = [*args, self.script, self.control]
        self.tx.wit.vtxinwit = [w]
        size = len(w.serialize())
        if expected_size is not None:
            assert size == expected_size, (name, size, expected_size)
        line = self.coin.serialize().hex() + " " + self.tx.serialize().hex()
        return (name, valid, size, line)


def threshold(grouped):
    name = "pairs" if grouped else "composite"
    if grouped:
        # Actual 48-byte keys restricted using Script. Never substitute
        # hypothetical 32-byte keys in a draft SHRINCS opcode.
        pairs = [(Fixture(f"F{i}"), Fixture(f"L{i}")) for i in range(3)]
        script = []
        for i, (f, stateless) in enumerate(pairs):
            pair = F_ONLY + [f.key, CHECK, op.OP_IFDUP, op.OP_NOTIF]
            pair += L_ONLY + [stateless.key, CHECK, op.OP_ENDIF]
            if i:
                pair = [op.OP_TOALTSTACK] + pair + [op.OP_FROMALTSTACK, op.OP_ADD]
            script.extend(pair)
        script += [2, op.OP_EQUAL]
    else:
        keys = [Fixture(f"H{i}") for i in range(3)]
        pairs = [(k, k) for k in keys]
        a, b, c = keys
        script = [a.key, CHECK, b.key, ADD, c.key, ADD, 2, op.OP_NUMEQUAL]
    case = Case([script])
    assert len(case.script) == (359 if grouped else 152)
    choices = []
    for f, stateless in pairs:
        sf, sl = f.sign(case, "F"), stateless.sign(case, "L")
        choices.append(
            {"F": [sf], "L": [sl, b""], "-": [b"", b""]}
            if grouped
            else {"F": [sf], "L": [sl], "-": [b""]}
        )
    rows = []
    for plan in itertools.product("-FL", repeat=3):
        args = [item for i in (2, 1, 0) for item in choices[i][plan[i]]]
        valid = plan.count("-") == 1
        expected = None
        if valid:
            expected = 1469 + 5230 * plan.count("L") if grouped else 1259 + 5229 * plan.count("L")
        rows.append(case.trial(name + "/" + "".join(plan), args, valid, expected))
    return rows


def modes():
    key = Fixture("modes")
    case = Case([[key.key, CHECK]])
    f = key.sign(case, "F")
    stateless = key.sign(case, "L")
    rows = [
        case.trial("pk/F", [f], True, 605),
        case.trial("pk/L", [stateless], True, 5834),
        case.trial("pk/empty", [b""], False),
        case.trial("pk/both", [stateless, f], False),
    ]
    for i, guard in enumerate([F_ONLY, L_ONLY]):
        key = Fixture(f"guard{i}")
        case = Case([guard + [key.key, CHECK]])
        for mode in "FL":
            sig = key.sign(case, mode, hash_type=1)
            rows.append(case.trial(f"guard{i}/{mode}/explicit", [sig], mode == "FL"[i]))
    return rows


def delay():
    a, b = Fixture("time-A"), Fixture("time-B")
    script = [a.key, VERIFY] + L_LATER + [b.key, CHECK]
    fast, slow = Case([script]), Case([script], seq=144)
    af, bf, bl = a.sign(fast, "F"), b.sign(fast, "F"), b.sign(fast, "L")
    af2, bf2, bl2 = a.sign(slow, "F"), b.sign(slow, "F"), b.sign(slow, "L")
    assert fast.digest() != slow.digest()
    rows = [
        fast.trial("delay/disabled-F", [bf, af], True),
        fast.trial("delay/disabled-L", [bl, af], False),
        slow.trial("delay/old-A", [bl2, af], False),
        slow.trial("delay/144-F", [bf2, af2], True),
        slow.trial("delay/144-L", [bl2, af2], True),
    ]
    for ver, seq in [(2, 143), (1, 144), (2, (1 << 22) | 144)]:
        k = Fixture(f"time-{ver}-{seq}")
        case = Case([L_LATER + [k.key, CHECK]], seq=seq, version=ver)
        assert len(case.script) == 62
        rows.append(case.trial(f"delay/v{ver}-seq{seq}", [k.sign(case, "L")], False))
    return rows


def leaves():
    a, b = Fixture("tree-A"), Fixture("tree-B")
    scripts = [[a.key, VERIFY] + guard + [b.key, CHECK] for guard in (F_ONLY, L_ONLY)]
    f, stateless = Case(scripts), Case(scripts, selected=1)
    assert f.coin.serialize() == stateless.coin.serialize()
    assert f.tx.serialize_without_witness() == stateless.tx.serialize_without_witness()
    assert f.digest() != stateless.digest()
    af, bf = a.sign(f, "F"), b.sign(f, "F")
    af2, bl = a.sign(stateless, "F"), b.sign(stateless, "L")
    return [
        f.trial("tree/first", [bf, af], True),
        stateless.trial("tree/old-A", [bl, af], False),
        stateless.trial("tree/new-A", [bl, af2], True),
    ]


def cap(shape):
    """Two four-slot profiles constrained to a 564-byte signature element."""
    k = Fixture(f"cap-{shape}", shape, 3 if shape == 0 else 2)
    cap_script = [op.OP_SIZE, 564, op.OP_LESSTHANOREQUAL, op.OP_VERIFY, k.key, CHECK]
    rows = []
    for i in range(5):
        case = Case([cap_script], seq=1 + i)
        sig = k.sign(case, "F" if i < 4 else "exhausted")
        n = ([548, 564, 580, 580, 5777] if shape == 0 else [564] * 4 + [5777])[i]
        assert len(sig) == n
        rows.append(case.trial(f"cap/{shape}/{i}", [sig], n <= 564, n + 63))
    if shape == 1:
        other = Fixture("explicit-cap", 1, 2)
        case = Case([cap_script[:-2] + [other.key, CHECK]])
        sig = other.sign(case, "F", hash_type=1)
        assert len(sig) == 565
        rows.append(case.trial("cap/B2/explicit", [sig], False, 628))
    return rows


def run(group):
    return {
        "single": modes,
        "composite": lambda: threshold(False),
        "pairs": lambda: threshold(True),
        "delay": delay,
        "leaves": leaves,
        "U3": lambda: cap(0),
        "B2": lambda: cap(1),
    }[group]()


def choose_signer(use_hashcover):
    """Select the pinned test module in each worker, including with spawn."""
    global shrincs
    if use_hashcover:
        from test_framework.crypto import shrincs as hashcover

        shrincs = hashcover
    signer = Path(shrincs.__file__).read_bytes()
    blob = b"blob " + str(len(signer)).encode() + b"\0" + signer
    expected = (
        "9f2a9754d33ee195ee2c9d52cd2b8fb3a553c590"
        if use_hashcover
        else "414ed01cf03ab909cc4c3e1e248b890a33d9b04b"
    )
    assert hashlib.sha1(blob).hexdigest() == expected


def cases(use_hashcover=False):
    groups = ("single", "composite", "pairs", "delay", "leaves", "U3", "B2")
    with ProcessPoolExecutor(
        max_workers=6, initializer=choose_signer, initargs=(use_hashcover,)
    ) as executor:
        return [row for group in executor.map(run, groups) for row in group]


def main():
    if not __debug__:
        raise SystemExit("Run without -O.")
    if len(sys.argv) < 2 or sys.argv[2:] not in ([], ["--hashcover-test-signer"]):
        raise SystemExit("Usage: transactions.py CHECK_TX [--hashcover-test-signer]")
    rows = cases(use_hashcover=bool(sys.argv[2:]))
    payload = "".join(line + "\n" for _, _, _, line in rows)
    output = subprocess.run(
        [sys.argv[1]], input=payload, text=True, capture_output=True, check=True
    ).stdout.splitlines()
    assert len(output) == len(rows)
    for (name, valid, size, _), result in zip(rows, output):
        code, count, reason = result.split(" ", 2)
        assert (int(code), int(count)) == (valid, size), (name, result, valid, size)
        if valid:
            expected = "No error"
        elif name.endswith("/old-A"):
            expected = "Invalid SHRINCS signature"
        elif name.startswith("delay/"):
            expected = "Locktime requirement not satisfied"
        elif name.startswith(("guard", "cap/")):
            expected = "Script failed an OP_VERIFY operation"
        elif name == "pk/both":
            expected = "Stack size must be exactly one after execution"
        else:
            expected = (
                "Script evaluated without error but finished with a false/empty top stack element"
            )
        assert reason == expected, (name, reason)
        print(f"{name:27} {size:5}   {reason}")
    print(f"Matched {len(rows)} cases, {sum(x[1] for x in rows)} accepted.")
    print("Fixture digest", hashlib.sha256(payload.encode()).hexdigest())


if __name__ == "__main__":
    main()
