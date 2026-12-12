"""Check the published one-input fixtures offline. Signature verification needs --replay."""

import argparse
import gzip
from hashlib import sha256
import io
import json
from pathlib import Path
import subprocess

from .planner import f_size, plan
from .script import compact, compile_policy

DATA = Path(__file__).resolve().parents[1] / "vectors"


def records():
    with gzip.open(DATA / "transactions.jsonl.gz", "rt", encoding="ascii") as file:
        yield from map(json.loads, file)


def tagged(name, payload):
    return sha256(sha256(name).digest() * 2 + payload).digest()


def read_stack(raw):
    """Decode the witness only. This module assumes the fixed test transaction shape."""
    reader = io.BytesIO(raw)

    def take(n):
        result = reader.read(n)
        if len(result) != n:
            raise ValueError("truncated witness")
        return result

    def count():
        tag = take(1)[0]
        if tag < 253:
            return tag
        payload = take({253: 2, 254: 4, 255: 8}[tag])
        n = int.from_bytes(payload, "little")
        if compact(n) != bytes([tag]) + payload:
            raise ValueError("noncanonical CompactSize")
        return n

    items = [take(count()) for _ in range(count())]
    if reader.read(1):
        raise ValueError("trailing witness bytes")
    return items


def check_wire(row, leaf):
    """Independently compute P2MR commitment, digest, serialized size and vsize."""
    raw = bytes.fromhex(row["tx_hex"])
    coin = bytes.fromhex(row["prevout_hex"])
    assert raw[4:7] == b"\x00\x01\x01" and raw[43] == 0 and raw[48] == 1 and raw[57] == 34
    assert int.from_bytes(raw[:4], "little") == row["version"]
    assert int.from_bytes(raw[44:48], "little") == row["sequence"]
    wire = raw[92:-4]
    *args, script, control = read_stack(wire)
    assert script == leaf.script and control.hex() == row["control_hex"]
    assert list(map(len, args)) == row["argument_lengths"] and len(wire) == row["witness_bytes"]
    assert (4 * 94 + 2 + len(wire) + 3) // 4 == row["tx_vbytes"]
    assert control[0] == 0xC1 and (len(control) - 1) % 32 == 0
    root = leaf_hash = bytes.fromhex(leaf.leaf_hash)
    for i in range(1, len(control), 32):
        root = tagged(b"TapBranch", b"".join(sorted((root, control[i : i + 32]))))
    assert coin[8:] == b"\x22\x52\x20" + root

    # BIP341/342 extension for the pinned draft, no annex, DEFAULT or ALL.
    assert row["hash_type"] in (0, 1)
    fields = [raw[7:43], coin[:8], coin[8:], raw[44:48], raw[49:92]]
    msg = b"\x00" + bytes([row["hash_type"]]) + raw[:4] + raw[-4:]
    msg += b"".join(sha256(field).digest() for field in fields)
    msg += b"\x02" + bytes(4) + leaf_hash + b"\x03" + b"\xff" * 4
    assert tagged(b"TapSighash", msg).hex() == row["digest"]
    return args


def make_request(row, spec, offers):
    context = {k: row[k] for k in ("digest", "version", "sequence", "hash_type")}
    context["depth"] = (len(bytes.fromhex(row["control_hex"])) - 1) // 32
    return dict(expression=spec["expression"], keys=spec["keys"], context=context, offers=offers)


def planner_cases(rows):
    """Expand the hand-authored planner expectations without calling the planner."""
    index = json.loads((DATA / "leaves.json").read_text())
    by_id = {r["id"]: r for r in rows}
    for case in json.loads((DATA / "plans.json").read_text()):
        row = by_id[case["context_from"]]
        request = make_request(row, index[row["leaf"]], case["offers"])
        if "max_witness_bytes" in case:
            request["max_witness_bytes"] = case["max_witness_bytes"]
        yield dict(id=case["id"], request=request, expect=case["expect"])


def request_for(row, spec, leaf, args):
    """Simulate offers for the selected votes. Their budgets are synthetic."""
    assert row["valid"]
    stack = list(args)
    offers = []
    for slot, mode in zip(leaf.slots, row["votes"], strict=True):
        if slot.paired and mode != "F":
            assert stack.pop() == b""
        sig = stack.pop()
        if mode == "-":
            assert not sig
            continue
        assert mode in ("F", "L") and (sig[0] == 255) == (mode == "L")
        expected = 5777 if mode == "L" else f_size(255 - sig[0])
        assert len(sig) == expected + row["hash_type"]
        if row["hash_type"]:
            assert sig[-1] == row["hash_type"]
        key = slot.f_key if mode == "F" else slot.l_key
        offers.append(dict(key=key, mode=mode, length=len(sig), remaining=1))
    assert not stack
    return make_request(row, spec, offers)


def check_all(rows):
    if not __debug__:
        raise RuntimeError("Run without -O.")
    index = json.loads((DATA / "leaves.json").read_text())
    assert len(index) == 16 and set(index) == {r["leaf"] for r in rows}
    assert len(rows) == len({r["id"] for r in rows}) == 214
    assert sum(r["valid"] for r in rows) == 53
    compiled = {}
    for name, spec in index.items():
        leaf = compile_policy(spec["expression"], spec["keys"])
        assert (leaf.script.hex(), leaf.leaf_hash) == (spec["script_hex"], spec["leaf_hash"]), name
        compiled[name] = leaf
    for row in rows:
        label = row["leaf"]
        try:
            args = check_wire(row, compiled[label])
            if row["valid"]:
                assert row["error"] is None
                request = request_for(row, index[label], compiled[label], args)
                result = plan(request)
                assert result["status"] == "planned"
                for k in ("votes", "argument_lengths", "witness_bytes"):
                    assert result[k] == row[k], k
                assert result["validation_cost"] <= result["validation_budget"]
            else:
                assert row["votes"] is None and row["error"]
        except (AssertionError, ValueError, IndexError) as exc:
            raise ValueError(f"fixture mismatch at {row['id']}") from exc


def replay(rows, executable):
    payload = "".join(f"{r['prevout_hex']} {r['tx_hex']}\n" for r in rows)
    lines = subprocess.run(
        [executable], input=payload, text=True, stdout=subprocess.PIPE, check=True
    ).stdout.splitlines()
    for row, line in zip(rows, lines, strict=True):
        expected = f"{int(row['valid'])} {row['witness_bytes']} {row['error'] or 'No error'}"
        if line != expected:
            raise ValueError(f"{row['id']} expected {expected!r}, received {line!r}")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    action = cli.add_mutually_exclusive_group()
    action.add_argument(
        "--replay", metavar="CHECK_TX", help="path to the compiled Hashcover adapter"
    )
    action.add_argument("--case", metavar="ID", help="print one complete fixture as JSON")
    action.add_argument(
        "--plans", action="store_true", help="print standalone planner tests as JSON Lines"
    )
    args = cli.parse_args()
    rows = list(records())
    if args.plans:
        for test in planner_cases(rows):
            print(json.dumps(test))
        return
    if args.case:
        for row in rows:
            if row["id"] == args.case:
                print(json.dumps(row, indent=2))
                return
        cli.error("unknown case ID")
    check_all(rows)
    print("Matched 16 scripts, 214 wire encodings and digests, and 53 witness plans.")
    if args.replay:
        replay(rows, args.replay)
        print("Hashcover matched 53 acceptances, 161 rejections, all sizes and error strings.")
    else:
        print(
            "Offline checks only. Supply --replay CHECK_TX for script and signature verification."
        )


if __name__ == "__main__":
    main()
