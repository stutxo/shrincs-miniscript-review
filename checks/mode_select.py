"""Hand-compiled variant of the six-key policy. See REVIEW.md for setup.
Imports the public test-only key generator from checks/transactions.py.
"""

from concurrent.futures import ProcessPoolExecutor
from hashlib import sha256
from itertools import product
import subprocess
import sys

from transactions import CHECK, Case, Fixture, op


def pk_by_mode(primary, recovery):
    return [
        op.OP_SIZE,
        5777,
        op.OP_LESSTHAN,
        op.OP_IF,
        primary.key,
        op.OP_ELSE,
        recovery.key,
        op.OP_ENDIF,
        CHECK,
    ]


def threshold_keys(owners):
    script = []
    for i, (a, b) in enumerate(owners):
        if i:
            script.append(op.OP_SWAP)
        script += pk_by_mode(a, b)
        if i:
            script.append(op.OP_ADD)
    return script + [2, op.OP_EQUAL]


def construct(index):
    # Generate a single owner's items per worker. The labels are public
    # and independent of the keys used in the 84 original transcript rows.
    htype, i = divmod(index, 3)
    owners = [
        (Fixture(f"select-pri-{htype}-{j}"), Fixture(f"select-rec-{htype}-{j}")) for j in range(3)
    ]
    primary, recovery = owners[i]
    if htype == 0:
        case = Case([threshold_keys(owners)])
        assert len(case.script) == 327
    else:
        case = Case([pk_by_mode(primary, recovery)])
        assert i == 0 and len(case.script) == 107
    # Lower case deliberately pairs a genuine signature with the other key.
    items = {
        "-": b"",
        "F": primary.sign(case, "F", htype),
        "L": recovery.sign(case, "L", htype),
        "f": recovery.sign(case, "F", htype),
        "l": primary.sign(case, "L", htype),
    }
    return case, items


def cases():
    with ProcessPoolExecutor(max_workers=4) as pool:
        tests = list(pool.map(construct, range(4)))
    multi = tests[0][0]
    assert all(case.script == multi.script for case, _ in tests[:3])
    rows = []
    sizes = set()
    for vector in product("-FLfl", repeat=3):
        plan = "".join(vector)
        args = [tests[i][1][v] for i, v in enumerate(vector)]
        good = not any(c.islower() for c in plan) and plan.count("-") == 1
        predicted = 333 + sum({"-": 1, "F": 551, "L": 5780}[c.upper()] for c in plan)
        if good:
            sizes.add(predicted)
        rows.append(multi.trial(plan, args[::-1], good, predicted))
    assert sizes == {1436, 6665, 11894}
    single, items = tests[3]
    for tag, sig in items.items():
        predicted = {"F": 663, "L": 5892, "-": 112}[tag.upper()]
        rows.append(single.trial(tag, [sig], tag in ("F", "L"), predicted))
    return rows, len(multi.script), len(single.script), sizes, len(items)


def main():
    if not __debug__:
        raise SystemExit("Run without -O.")
    rows, multi_size, single_size, sizes, singles = cases()
    msg = "".join(line + "\n" for _, _, _, line in rows)
    log = subprocess.run(
        [sys.argv[1]], input=msg, text=True, capture_output=True, check=True
    ).stdout.splitlines()
    assert len(log) == len(rows)
    for (label, good, size, _), actual in zip(rows, log):
        answer, n, reason = actual.split(" ", 2)
        assert (int(answer), int(n)) == (good, size), (label, actual)
        if good:
            assert reason == "No error"
        elif any(c.islower() for c in label):
            assert reason == "Invalid SHRINCS signature", (label, reason)
        else:
            assert "false/empty" in reason, (label, reason)
    print("Threshold cases:", len(rows) - singles, "accepted:", sum(r[1] for r in rows[:-singles]))
    print("Threshold script:", multi_size, "witness FF/FL/LL:", sorted(sizes))
    print(
        "Single-key-pair script:",
        single_size,
        "cases:",
        singles,
        "accepted:",
        sum(r[1] for r in rows[-singles:]),
    )
    print("Fixture digest:", sha256(msg.encode()).hexdigest())


if __name__ == "__main__":
    main()
