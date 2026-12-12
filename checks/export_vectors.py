"""Rebuild the public fixtures from the hand translations and Hashcover.

This exporter deliberately never imports the reference planner or compiler.
Run from a completed build with PYTHONPATH as documented in vectors/README.md.
"""

import argparse
import gzip
import hashlib
import json
from pathlib import Path
import subprocess

import mode_select
import transactions
from test_framework import script as op
from test_framework.messages import CTxOut, from_hex, tx_from_hex

HERE = Path(__file__).resolve().parents[1] / "vectors"


def identify(name):
    """Return leaf label, policy, key labels in push order, and requested modes."""
    family, case = name.split("/", 1)
    if family == "pk":
        return "single", "pk(shr(A))", ["A"], case
    if family in ("guard0", "guard1"):
        mode = case[0]
        kind = "pk_f" if family == "guard0" else "pk_l"
        return kind, f"{kind}(shr(A))", ["A"], mode
    if family == "composite":
        return family, "multi_a(2,shr(A),shr(B),shr(C))", list("ABC"), case
    if family in ("pairs", "selected"):
        if family == "pairs":
            form, wrapper = "or_d(pk_f(shr({0})),pk_l(shr(R{0})))", "a:"
        else:
            form, wrapper = "pk_by_mode(shr({0}),shr(R{0}))", "s:"
        terms = [(wrapper if i else "") + form.format(key) for i, key in enumerate("ABC")]
        return family, "thresh(2," + ",".join(terms) + ")", ["A", "RA", "B", "RB", "C", "RC"], case
    if family == "select-one":
        return family, "pk_by_mode(shr(A),shr(RA))", ["A", "RA"], case
    if family == "delay":
        if case.startswith("v"):
            return case, "pk_later(shr(A),144)", ["A"], "L"
        return family, "and_v(v:pk(shr(A)),pk_later(shr(B),144))", ["A", "B"], "F" + case[-1]
    if family == "tree":
        mode = "F" if case == "first" else "L"
        return (
            "tree-" + mode,
            f"and_v(v:pk(shr(A)),pk_{mode.lower()}(shr(B)))",
            ["A", "B"],
            "F" + mode,
        )
    if family == "cap":
        return "cap-" + case.split("/")[0], "pk_cap(shr(A),564)", ["A"], "F"
    raise ValueError(name)


def generate(exe):
    base = transactions.cases()
    extra, *_ = mode_select.cases()
    extra = [(("selected/" if len(n) == 3 else "select-one/") + n, *rest) for n, *rest in extra]
    rows = base + extra
    assert (len(base), len(extra), len(set(r[0] for r in rows))) == (84, 130, 214)
    payload = "".join(line + "\n" for _, _, _, line in rows)
    errors = subprocess.run(
        [exe], input=payload, check=True, text=True, capture_output=True
    ).stdout.splitlines()
    assert len(errors) == len(rows)
    leaves = {}
    for (name, ok, n, line), answer in zip(rows, errors):
        code, count, reason = answer.split(" ", 2)
        assert (int(code), int(count)) == (ok, n)
        coin_hex, tx_hex = line.split()
        tx = tx_from_hex(tx_hex)
        coin = from_hex(CTxOut(), coin_hex)
        wit = tx.wit.vtxinwit[0]
        assert len(wit.serialize()) == n
        *args, raw, control = wit.scriptWitness.stack
        script = op.CScript(raw)
        leaf_id, expr, names, modes = identify(name)
        pushes = [data for _, data, _ in script.raw_iter() if data and len(data) == 48]
        assert len(pushes) == len(names)
        keys = {k: {"owner": k[-1], "hex": v.hex()} for k, v in zip(names, pushes)}
        leaf_hash = op.TaggedHash("TapLeaf", b"\xc0" + op.ser_string(raw)).hex()
        leaf = dict(expression=expr, keys=keys, script_hex=raw.hex(), leaf_hash=leaf_hash)
        assert leaves.setdefault(leaf_id, leaf) == leaf
        hash_type = int(
            name.endswith("/explicit") or (name.startswith("select-one/") and args[0] != b"")
        )
        digest = op.TaprootSignatureHash(
            tx,
            [coin],
            hash_type,
            scriptpath=True,
            leaf_script=script,
            key_version=3,
            codeseparator_pos=0xFFFFFFFF,
        )
        yield dict(
            id=name,
            leaf=leaf_id,
            valid=ok,
            error=None if ok else reason,
            votes=modes if ok else None,
            version=tx.version,
            sequence=tx.vin[0].nSequence,
            hash_type=hash_type,
            digest=digest.hex(),
            control_hex=control.hex(),
            argument_lengths=list(map(len, args)),
            witness_bytes=n,
            tx_vbytes=tx.get_vsize(),
            prevout_hex=coin_hex,
            tx_hex=tx_hex,
        )
    yield leaves


def main():
    if not __debug__:
        raise SystemExit("Run without -O.")
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("verifier", help="Path to the compiled check_tx adapter")
    cli.add_argument("--write", action="store_true", help="Replace the two checked-in fixtures")
    args = cli.parse_args()
    *rows, leaves = list(generate(args.verifier))
    index = (json.dumps(leaves, indent=2, sort_keys=True) + "\n").encode()
    body = b"".join((json.dumps(r, separators=(",", ":")) + "\n").encode() for r in rows)
    a, b = HERE / "leaves.json", HERE / "transactions.jsonl.gz"
    if args.write:
        a.write_bytes(index)
        with (
            b.open("wb") as file,
            gzip.GzipFile(filename="", mode="wb", fileobj=file, mtime=0) as out,
        ):
            out.write(body)
    assert a.read_bytes() == index
    assert gzip.decompress(b.read_bytes()) == body
    print(
        len(leaves),
        "leaves,",
        len(rows),
        "transactions,",
        sum(r["valid"] for r in rows),
        "accepted",
    )
    print("Decompressed SHA-256", hashlib.sha256(body).hexdigest())


if __name__ == "__main__":
    main()
