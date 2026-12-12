"""Independent scheduling check and examples of the capacity property."""

from functools import cache
from itertools import combinations, product
import unittest

from checks.check import key, witness
from reference.capacity import Budget, analyze, fresh_limit
from reference.script import compile_policy
from reference.spend import witness as serialize_witness


@cache
def search(k, counts):
    """Try every allowed quorum until fewer than k owners remain."""
    available = [i for i, n in enumerate(counts) if n]
    best = 0
    for quorum in combinations(available, k):
        after = tuple(sorted(n - int(i in quorum) for i, n in enumerate(counts)))
        best = max(best, 1 + search(k, after))
    return best


class CapacityTests(unittest.TestCase):
    def setUp(self):
        self.keys = {
            k: {"hex": f"{i:096x}", "owner": k[-1]} for i, k in enumerate(["A", "B", "RA", "C"], 1)
        }
        self.public = {k: bytes.fromhex(v["hex"]) for k, v in self.keys.items()}
        self.ux = Budget(((548, 1), (564, 1), (580, 2)), 1)
        self.bx = Budget(((564, 4),), 1)

    def test_cut_bound_by_enumeration(self):
        checked = 0
        for n in range(1, 6):
            for counts in product(range(5), repeat=n):
                for k in range(1, n + 1):
                    self.assertEqual(fresh_limit(k, counts), search(k, tuple(sorted(counts))))
                    checked += 1
        self.assertEqual(checked, 18555)

    def test_vote_limit(self):
        self.assertEqual(fresh_limit(2, [1 << 40, 1, 1]), 2)
        self.assertEqual(fresh_limit(2, [1 << 40] * 3), 3 << 39)
        self.assertEqual(fresh_limit(2, [4, 0, 0]), 0)
        for k, values in [(0, [1]), (2, [1]), (1, [True]), (1, [-1])]:
            with self.assertRaises(ValueError):
                fresh_limit(k, values)

    def test_single_vote_size_comparison(self):
        for exprs, expected in [
            (("pk(shr(A))",), (605, 5834)),
            (("pk_by_mode(shr(A),shr(RA))",), (662, 5891)),
            (("or_d(pk_f(shr(A)),pk_l(shr(RA)))",), (672, 5902)),
            (("pk_f(shr(A))", "pk_l(shr(RA))"), (643, 5874)),
        ]:
            sizes = []
            for i, n in enumerate((548, 5777)):
                leaf = compile_policy(exprs[i % len(exprs)], self.keys)
                args = [bytes(n)]
                if i and leaf.slots[0].paired:
                    args.append(b"")
                control = bytes(1 + 32 * (len(exprs) - 1))
                sizes.append(len(serialize_witness(args + [leaf.script, control])))
            self.assertEqual(tuple(sizes), expected)

        # Independent size-only model for hypothetical 32-byte verifiers.
        for mode, n, single, two in (("F", 548, 621, 1222), ("L", 5777, 5850, 6451)):
            self.assertEqual(witness(key(mode), [n], depth=1), single)
            leaf = key("H", "CHECKVERIFY") + key(mode)
            self.assertEqual(witness(leaf, [n, 548], depth=1), two)
        self.assertEqual(witness(key("H", "CHECKVERIFY") + key("L"), [5777, 564], depth=1), 6467)

    def test_ordered_capacity_and_suffix(self):
        for profile, expected in [(self.ux, [2, 1]), (self.bx, [4, 0])]:
            got = [
                analyze("pk_cap(shr(A),564)", self.keys, {self.public["A"]: profile}, hash_type=s)[
                    "max_fresh"
                ]
                for s in (0, 1)
            ]
            self.assertEqual(got, expected)

    def test_same_budget_distinct_modes_and_vote_grouping(self):
        budgets = {self.public["A"]: self.ux, self.public["RA"]: self.bx}
        for expr in (
            "pk(shr(A))",
            "pk_by_mode(shr(A),shr(RA))",
            "or_d(pk_f(shr(A)),pk_l(shr(RA)))",
        ):
            result = analyze(expr, self.keys, budgets)
            self.assertEqual((result["max_fresh"], result["only_f"], result["only_l"]), (5, 4, 1))
        expr = "thresh(2,pk_by_mode(shr(A),shr(RA)),s:pk(shr(B)))"
        self.assertEqual(analyze(expr, self.keys, budgets)["max_fresh"], 0)
        budgets[self.public["B"]] = Budget((), 2)
        self.assertEqual(analyze(expr, self.keys, budgets)["max_fresh"], 2)

    def test_fixed_sequence_guard(self):
        budgets = {self.public["A"]: self.ux}
        expr = "pk_later(shr(A),144)"
        self.assertEqual(analyze(expr, self.keys, budgets)["max_fresh"], 4)
        self.assertEqual(analyze(expr, self.keys, budgets, sequence=144)["max_fresh"], 5)
        expr = "and_v(v:pk(shr(A)),older(144))"
        self.assertEqual(analyze(expr, self.keys, budgets, sequence=143)["max_fresh"], 0)
        self.assertEqual(analyze(expr, self.keys, budgets, sequence=144)["max_fresh"], 5)
