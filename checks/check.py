"""Reproduce the design note with Python 3.10+. No keys, signatures or consensus code.

Scripts are lists of one-byte opcode names and small direct pushes (bytes).
Witness serialization uses dummy payloads of the indicated lengths. F and L
stand for stateful FXMSS and stateless SLH-DSA respectively.
"""

from functools import cache
from itertools import combinations, product


def fx_size(depth):
    assert 1 <= depth <= 255
    return 1 + 16 + (min(depth, 64) + 7) // 8 + 2 + 512 + 16 * depth


F, L = fx_size(1), 5777
SIZES = {"F": F, "L": L}


def compact(n):
    if n < 253:
        return bytes([n])
    if n <= 65535:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 4294967295:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def script_size(script):
    # All data in these examples have direct push opcodes, including
    # the minimally encoded positive Script numbers 69, 144 and 5777.
    assert all(
        isinstance(x, str) or 2 <= len(x) <= 75 or x == bytes([69]) for x in script
    )
    return sum(1 if isinstance(x, str) else 1 + len(x) for x in script)


def witness(script, args, depth=0):
    """Serialized P2MR input witness only. args is bottom to top in bytes."""
    assert 0 <= depth <= 128
    sizes = [*args, script_size(script), 1 + 32 * depth]
    return len(compact(len(sizes)) + b"".join(compact(n) + bytes(n) for n in sizes))


def key(suite, op="CHECK"):
    assert suite in ("H", "F", "L")
    return [bytes(48 if suite == "H" else 32), op + "_" + suite]


def multi_a(modes):
    script = key(modes[0])
    for suite in modes[1:]:
        script.extend(key(suite, "CHECKADD"))
    return script + ["2", "NUMEQUAL"]


def pair():
    return key("F") + ["IFDUP", "NOTIF"] + key("L") + ["ENDIF"]


def threshold():
    child = ["TOALTSTACK"] + pair() + ["FROMALTSTACK", "ADD"]
    return pair() + child * 2 + ["2", "EQUAL"]


def pair_args(choice):
    return {"F": [F], "L": [L, 0], "-": [0, 0]}[choice]


def check_single():
    h = key("H")
    assert (F, fx_size(255), L) == (548, 4619, 5777)
    assert [fx_size(min(i + 1, 3)) for i in range(4)] == [548, 564, 580, 580]
    assert [fx_size(d) for d in (8, 9, 64, 65)] == [660, 677, 1563, 1579]
    size_l = L.to_bytes(2, "little")
    delay = (144).to_bytes(2, "little")  # 90 00 keeps the sign bit clear.
    f_guard = ["SIZE", size_l, "LESSTHAN", "VERIFY"] + h
    l_guard = ["SIZE", "1", size_l, "WITHIN", "NOT", "VERIFY"] + h
    delayed = [
        "SIZE", size_l, "GREATERTHANOREQUAL", "IF", delay, "CSV", "DROP", "ENDIF"
    ] + h
    split_i = ["IF"] + key("F") + ["ELSE"] + key("L") + ["ENDIF"]
    recovery = key("L", "CHECKVERIFY") + [delay, "CSV"]
    # Check classification on every allowed size, including explicit hash type.
    for size in [0, L, *(fx_size(d) for d in range(1, 256))]:
        for suffix in range(1 + int(size != 0)):
            n = size + suffix
            assert (n < L) == (size != L)
            assert (not (1 <= n < L)) == (size in (0, L))
    cases = [
        # name, F script and extra arguments, L script and extras, depth, result
        ("SHRINCS", h, [], h, [], 0, (605, 5834)),
        ("single component", key("F"), [], key("L"), [], 0, (589, 5818)),
        ("split or_i", split_i, [1], split_i, [0], 0, (628, 5856)),
        ("split or_d", pair(), [], pair(), [0], 0, (626, 5856)),
        ("split leaves", key("F"), [], key("L"), [], 1, (621, 5850)),
        ("guarded leaves", f_guard, [], l_guard, [], 1, (643, 5874)),
        ("delayed mode", delayed, [], delayed, [], 0, (617, 5846)),
        ("delayed split leaves", key("F"), [], recovery, [], 1, (621, 5854)),
    ]
    print("One signer                script F/L    depth     witness F/L")
    for name, fs, fa, ls, la, depth, expected in cases:
        result = witness(fs, [F] + fa, depth), witness(ls, [L] + la, depth)
        assert result == expected, (name, result)
        print(
            f"{name:25} {script_size(fs):3}/{script_size(ls):<3}"
            f"        {depth}       {result[0]}/{result[1]}"
        )
    assert witness(h, [fx_size(255)]) == 4676
    assert witness(h, [L + 1]) == 5835
    assert witness(h, [F], 8) - witness(h, [F], 7) == 34
    assert (witness(h, [F], 1), witness(h, [L], 1)) == (637, 5866)


def plans(leaves):
    """Canonical two-signer plans allowed by a family of 2-of-3 leaves."""
    result = set()
    for leaf in leaves:
        for i, j in combinations(range(3), 2):
            for x, y in product("FL", repeat=2):
                if leaf[i] in ("H", x) and leaf[j] in ("H", y):
                    choices = ["-"] * 3
                    choices[i], choices[j] = x, y
                    result.add("".join(choices))
    return result


def available(choices, signers):
    """Filter by each person's usable modes, including total key loss."""
    return {
        p for p in choices
        if all(mode == "-" or mode in allowed for mode, allowed in zip(p, signers))
    }


def check_threshold():
    combined = ["HHH"]
    uniform = ["FFF", "LLL"]
    cover = ["FFF", "FLL", "LFL", "LLF"]
    assert len(plans(combined)) == 12 and len(plans(uniform)) == 6
    assert plans(cover) == plans(combined)
    # Each signer may have both modes, just one mode or neither.
    for signers in product(("", "F", "L", "FL"), repeat=3):
        choices = available(plans(combined), signers)
        assert choices == available(plans(cover), signers)
        assert bool(choices) == (sum(map(bool, signers)) >= 2)
        if choices:
            h = sum("F" in allowed for allowed in signers)
            assert min(p.count("L") for p in choices) == max(0, 2 - h)
    assert available(plans(cover), ("F", "L", "")) == {"FL-"}
    assert not available(plans(uniform), ("F", "L", ""))
    assert available(plans(uniform), ("FL", "L", "")) == {"LL-"}
    candidates = list(product("FL", repeat=3))
    assert all(len(plans(ls)) < 12 for ls in combinations(candidates, 3))
    rows = [
        ("SHRINCS", combined, 0, (1259, 6488, 11717)),
        ("three or_d pairs", None, 0, (1329, 6559, 11789)),
        ("two uniform leaves", uniform, 1, (1243, None, 11701)),
        ("four mixed leaves", cover, 2, (1275, 6504, 11733)),
    ]
    print("\nTwo of three                script    depth      FF     FL     LL")
    for name, leaves, depth, expected in rows:
        script = threshold() if leaves is None else multi_a(leaves[0])
        totals = [set(), set(), set()]
        for p in plans(leaves or combined):
            if leaves is None:
                args = [n for choice in p[::-1] for n in pair_args(choice)]
            else:
                args = [SIZES.get(choice, 0) for choice in p[::-1]]
            totals[p.count("L")].add(witness(script, args, depth))
        assert totals == [set() if v is None else {v} for v in expected], totals
        values = " ".join(f"{x or '-':>6}" for x in expected)
        print(f"{name:25} {script_size(script):7}        {depth}  {values}")

    large = key("H") + key("H", "CHECKADD") * 68 + [bytes([69]), "NUMEQUAL"]
    sizes = witness(large, [F] * 69), witness(large, [L] * 69)
    assert sizes == (41478, 402279)
    assert sizes[0] < 400000 < sizes[1]
    print(f"\n69-of-69 witness (all F / all L)    {sizes[0]} / {sizes[1]} bytes")
    print("All 64 two-of-three signer availability cases checked.")


@cache
def feasible(remaining, k, rounds):
    """Independent search. Each round takes one slot from k distinct people."""
    if rounds == 0:
        return True
    eligible = [i for i, n in enumerate(remaining) if n > 0]
    for quorum in combinations(eligible, k):
        after = tuple(n - (i in quorum) for i, n in enumerate(remaining))
        if feasible(after, k, rounds - 1):
            return True
    return False


def check_capacity():
    checked = 0
    for n in range(1, 5):
        for remaining in product(range(5), repeat=n):
            for k, rounds in product(range(1, n + 1), range(6)):
                test = sum(min(c, rounds) for c in remaining) >= k * rounds
                assert feasible(remaining, k, rounds) == test
                checked += 1
    assert feasible((4, 1, 1), 2, 2) and not feasible((4, 1, 1), 2, 3)
    print(f"{checked:,} capacity cases checked by exhaustive schedule search.")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O so the checks are active.")
    check_single()
    check_threshold()
    check_capacity()
