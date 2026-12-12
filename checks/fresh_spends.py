"""Compare public test spends. With RUN, issue real test signatures and call Hashcover."""

import argparse
from hashlib import sha256, sha384
from pathlib import Path
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory

from reference.capacity import Budget, analyze
from reference.script import compile_policy
from reference.simulator import Simulator
from reference.spend import complete, preview
from reference.vectors import read_stack

CTX = b"bitcoin/tapscript"
SIGNER_SHA256 = "37fd6d8a771bafaf73ab1baf4524ca7d17f482d6e8128be27427c14701e13020"

# Alice always uses composite A. Only Bob's part of the expression changes.
LAYOUTS = {
    "composite": ("pk(shr(B))",),
    "selector": ("pk_by_mode(shr(B),shr(RB))",),
    "paired": ("or_d(pk_f(shr(B)),pk_l(shr(RB)))",),
    "siblings": ("pk_f(shr(B))", "pk_l(shr(RB))"),
}


class Placeholders:
    """Recognizable stack items for offline accounting. No cryptography."""

    def key(self):
        return secrets.token_bytes(48)

    def sign(self, public, digest, counter):
        indicator = 255 if counter is None else (254, 253, 252, 252)[counter]
        size = {255: 5777, 254: 548, 253: 564, 252: 580}[indicator]
        return (bytes([indicator]) + b"TEST ONLY" + public + digest).ljust(size, b"\0")

    def verify(self, public, digest, raw):
        return raw[1:90] == b"TEST ONLY" + public + digest


class PublicFixtures:
    """A fresh namespace per execution. No imported wallet keys or external messages."""

    def __init__(self, run):
        if sha256((run / "shrincs.py").read_bytes()).hexdigest() != SIGNER_SHA256:
            raise ValueError("expected the pinned SHRINCS Python test signer")
        sys.path[:0] = [str(run), str(run / "bitcoin/test/functional")]
        import shrincs

        self.impl = shrincs
        self.namespace = secrets.token_bytes(16)
        self.keys = {}

    def key(self):
        seed = sha384(
            b"public SHRINCS Miniscript comparison/"
            + self.namespace
            + len(self.keys).to_bytes(4, "big")
        ).digest()
        sk, pk = self.impl.shrincs_keygen(seed, b"\x00\x03")
        self.keys[pk] = sk
        return pk

    def sign(self, public, digest, counter):
        return self.impl.shrincs_sign(digest, CTX, self.keys[public], counter, None)

    def verify(self, public, digest, raw):
        return self.impl.shrincs_verify(digest, raw, CTX, public)


def setup(folder, backend, name, labels, a_limit=4):
    public = {k: backend.key() for k in labels}
    keys = {k: {"hex": p.hex(), "owner": k[-1]} for k, p in public.items()}
    quotas = {p: (a_limit if k == "A" else 4, 1) for k, p in public.items()}
    sim = Simulator.create(folder / (name + ".sqlite"), backend, quotas)
    return keys, public, sim


def check_hashcover(run, spend, coin_hex, tx_hex, size):
    """Compare with the fork's independent transaction serializer and signature hash."""
    from test_framework.messages import CTxOut, from_hex, tx_from_hex
    from test_framework.script import CScript, TaprootSignatureHash

    tx, coin = tx_from_hex(tx_hex), from_hex(CTxOut(), coin_hex)
    assert tx.serialize_without_witness() == spend.serialize()
    assert tx.serialize().hex() == tx_hex and coin.serialize().hex() == coin_hex
    assert tx.get_vsize() == (4 * 94 + 2 + size + 3) // 4
    assert (
        TaprootSignatureHash(
            tx,
            [coin],
            spend.hash_type,
            scriptpath=True,
            leaf_script=CScript(spend.leaf.script),
            key_version=3,
            codeseparator_pos=0xFFFFFFFF,
        )
        == spend.digest
    )
    answer = subprocess.run(
        [run / "check_tx"],
        input=f"{coin_hex} {tx_hex}\n",
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    assert answer == f"1 {size} No error", answer


def execute(run, sim, public, report, order):
    """Check actual reservations, arguments, serialization, and an exact retry."""
    before = sim.counts()
    coin, raw = complete(sim, order)
    after = sim.counts()
    expected = before.copy()
    for label, n in report["uses"].items():
        key, mode = label.split(".")
        expected[public[key], mode] += n
    assert after == expected
    retried = complete(sim, order)
    assert retried == (coin, raw) and sim.counts() == after
    spend = order.spend
    wire = raw[92:-4]  # One empty scriptSig and one 34-byte change script.
    *args, script, control = read_stack(wire)
    assert (script, control) == (spend.leaf.script, spend.control)
    assert list(map(len, args)) == report["argument_lengths"]
    assert len(wire) == report["witness_bytes"]
    if run:
        check_hashcover(run, spend, coin.hex(), raw.hex(), len(wire))
    return args


def compare(folder, backend, run, name, a_limit=4, modes="FL"):
    """Two alternative witnesses of the same unsigned spend within each layout."""
    labels = ("A", "B") if name == "composite" else ("A", "B", "RB")
    tag = f"{name}-{a_limit}-{modes}"
    keys, public, sim = setup(folder, backend, tag, labels, a_limit)
    exprs = [f"and_v(v:pk(shr(A)),{tail})" for tail in LAYOUTS[name]]
    hashes = [bytes.fromhex(compile_policy(e, keys).leaf_hash) for e in exprs]
    previous = None
    sizes = []
    for mode in modes:
        i = int(mode == "L" and len(exprs) == 2)
        siblings = (hashes[1 - i],) if len(exprs) == 2 else ()
        bob = "RB" if mode == "L" and name != "composite" else "B"
        before = sim.counts()
        report, order = preview(
            sim, exprs[i], keys, ["A.F", bob + "." + mode], tag=tag, siblings=siblings
        )
        assert sim.counts() == before
        if order is None:
            assert name == "siblings" and mode == "L" and a_limit == 1
            assert report["fresh_requests"] == []
            sizes.append(None)
            break
        assert report["votes"] == "F" + mode
        args = execute(run, sim, public, report, order)
        sizes.append(report["witness_bytes"])
        if previous:
            earlier, alice = previous
            assert earlier.prevout == order.spend.prevout
            assert earlier.serialize() == order.spend.serialize()
            same = name != "siblings"
            assert (earlier.digest == order.spend.digest) == same
            assert (alice == args[-1]) == same
            assert ("A.F" not in report["uses"]) == same
        previous = order.spend, args[-1]
    counts = sim.counts()
    assert counts[public["A"], "F"] == 1 + int(name == "siblings" and modes == "FL" and a_limit > 1)
    assert counts[public["B"], "F"] == int("F" in modes)
    assert counts[public[bob], "L"] == int(sizes[-1] is not None)
    return sizes, a_limit - counts[public["A"], "F"]


def run_experiment(folder, backend, run=None):
    print("layout      FF bytes  FL bytes  A.F left  FL with one initial A.F")
    for name, expected in [
        ("composite", (1206, 6435, 3)),
        ("selector", (1263, 6492, 3)),
        ("paired", (1273, 6503, 3)),
        ("siblings", (1244, 6491, 2)),
    ]:
        (ff, fl), left = compare(folder, backend, run, name)
        assert (ff, fl, left) == expected
        (first, second), remaining = compare(folder, backend, run, name, a_limit=1)
        assert first == ff and remaining == 0
        assert second == (None if name == "siblings" else fl)
        print(f"{name:10} {ff:9} {fl:9} {left:9}  {second or 'unavailable'}")

    sizes, left = compare(folder, backend, run, "siblings", a_limit=1, modes="L")
    assert sizes == [6475] and left == 0
    print("siblings    FL chosen first 6475, after FF 6491")

    keys, public, sim = setup(folder, backend, "threshold", "ABC")
    policy = "multi_a(2,shr(A),shr(B),shr(C))"
    before = sim.counts()
    for cap in (1258, 1259):
        report, order = preview(
            sim, policy, keys, ["C.F", "B.F", "A.F"], tag="threshold", max_witness_bytes=cap
        )
        assert sim.counts() == before
        if cap == 1258:
            assert order is None and report["reason"] == "witness_limit"
        else:
            assert report["votes"] == "FF-" and report["witness_bytes"] == 1259
            execute(run, sim, public, report, order)
            assert sim.counts()[public["C"], "F"] == 0
    report, order = preview(sim, policy, keys, ["A.F", "B.L"], tag="threshold")
    assert report["uses"] == {"B.L": 1} and report["witness_bytes"] == 6488
    execute(run, sim, public, report, order)
    print("2-of-3      cap 1258 unavailable, cap 1259 FF-, then FL- 6488 with A cached")

    # A separate planning horizon, with fixed authorization and no cached responses.
    budgets = {
        public["A"]: Budget(((548, 1), (564, 1), (580, 2))),
        public["B"]: Budget(((548, 1),), 1),
        public["C"]: Budget(((548, 1),), 1),
    }
    bound = analyze(policy, keys, budgets)
    assert (bound["max_fresh"], bound["only_f"], bound["only_l"]) == (4, 2, 1)
    print("2-of-3 fresh rounds with budgets (4,0) (1,1) (1,1)    either 4, F only 2, L only 1")

    keys, public, sim = setup(folder, backend, "quota", "A", a_limit=1)
    for tag, vote, size in [("first", "F", 606), ("second", "L", 5835), ("third", None, None)]:
        report, order = preview(sim, "pk(shr(A))", keys, ["A.F", "A.L"], tag=tag, hash_type=1)
        if vote is None:
            assert order is None and report["fresh_requests"] == []
        else:
            assert report["votes"] == vote and report["witness_bytes"] == size
            execute(run, sim, public, report, order)
    print("one F, one L  ALL 606, 5835, then unavailable")
    print("20 new witnesses matched their plans and retried without additional uses.")


def main():
    if not __debug__:
        raise SystemExit("Run without -O.")
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("run", type=Path, nargs="?", help="completed reproduce.sh --full directory")
    args = cli.parse_args()
    run = args.run.resolve() if args.run else None
    backend = PublicFixtures(run) if run else Placeholders()
    with TemporaryDirectory() as tmp:
        run_experiment(Path(tmp), backend, run)
    if run:
        print("Hashcover verified all 20 spends and matched every digest.")
    else:
        print("Offline placeholders only. Supply RUN for real test signatures and Hashcover.")


if __name__ == "__main__":
    main()
