"""Independent binary-tree and chronological checks for the shared budget experiments."""

from contextlib import redirect_stdout
from fractions import Fraction
from functools import cache
from io import StringIO
from itertools import combinations_with_replacement, product
from random import Random
import unittest

from checks.nested import EXAMPLE
from checks.shared import CYCLE, MIXED, frontier
from checks.shared_spends import OPEN, STRICT, compare, expressions
from checks.paths import PLANS, expression, leaves
from reference.capacity import Budget
from reference.composition import analyze_tree, compile_tree
from reference.script import compile_policy
from reference.shared import Allowance, Request, analyze_batch
from reference.spend import witness

KEYS = {
    k: dict(hex=f"{i:096x}", owner=k[-1])
    for i, k in enumerate(("A", "B", "C", "D", "RA", "RB", "RC"), 1)
}
PUBLIC = {k: bytes.fromhex(record["hex"]) for k, record in KEYS.items()}
BOTH = Budget(((548, 1),), 1)
EXPECTED = {
    "composite": ([(157, 157)], [(157, 157)]),
    "separate": ([(246, 246), (248, 214), (307, 182)], [(246, 246), (248, 245), (280, 214)]),
    "model32": ([(173, 173), (200, 168), (237, 136)], [(173, 173), (205, 168)]),
}


@cache
def coverage(family, code, depth):
    """Measure the script and control directly. The 32-byte family is size-only."""
    n = 3 - code.count("-")
    if family == "model32":
        size = 34 * n + 42 * code.count("D")
        if n == 3:
            size += 6 if "D" in code else 2
        script = bytes(size)
    else:
        script = compile_policy(expression(code), KEYS).script
    control = bytes(1 + 32 * depth)
    overhead = len(witness([bytes(548), bytes(5777)] + [b""] * (n - 2) + [script, control])) - 6331
    patterns = {
        p
        for p in PLANS
        if all(mode == "-" or mode == key or key in "DH" for mode, key in zip(p, code))
    }
    return patterns, overhead


def fits(family, required, universal, mixed):
    """Grow actual binary subtrees bottom up. No Kraft weights or set-cover solver."""
    alphabet = "-H" if family == "composite" else "-DFL"
    codes = ["".join(s) for s in product(alphabet, repeat=3) if s.count("-") <= 1]
    targets = (1 << len(PLANS)) - 1
    children = []
    for d in reversed(range(12)):
        masks = {a | b for a, b in combinations_with_replacement(children, 2)}
        for code in codes:
            options, overhead = coverage(family, code, d)
            mask = sum(
                1 << i
                for i, p in enumerate(PLANS)
                if p in options
                and overhead <= universal
                and (p not in required or overhead <= mixed)
            )
            masks.add(mask)
        if targets in masks:
            return True  # Moving a subtree up cannot make any proof larger.
        children = []
        for x in sorted(masks, key=int.bit_count, reverse=True):
            if not any((y & x) == x for y in children):
                children.append(x)
    return False


def oracle_rows(tree, family, length, caps):
    """Try all ordered sequences of complete quorum patterns, no shared planner calls."""
    prices = {}
    for shape, depth in leaves(tree):
        patterns, overhead = coverage(family, shape, depth)
        for word in patterns:
            cost = overhead + 551 * word.count("F") + 5780 * word.count("L")
            prices[word] = min(prices.get(word, cost), cost)
    rows = []
    for words in product(prices, repeat=length):
        uses = {k + m for word in words for k, m in zip("ABC", word) if m != "-"}
        if len(uses) != 2 * length:
            continue  # Each counter has at most one use in this comparison.
        sizes = [prices[w] for w in words]
        if all(n <= bound for n, bound in zip(sizes, caps)):
            rows.append((uses, words[0], sum(sizes), max(sizes), sum(w.count("L") for w in words)))
    return rows


def word(step):
    labels = {label.split(".")[0][-1]: label[-1] for label in step.uses}
    return "".join(labels.get(k, "-") for k in "ABC")


class SharedTests(unittest.TestCase):
    def test_frontiers_by_binary_tree_recursion(self):
        for family, pairs in EXPECTED.items():
            for required, expected in zip((CYCLE, MIXED), pairs):
                solutions = frontier(family, required)
                self.assertEqual([(u, m) for u, m, _ in solutions], expected)
                # Disprove each gap just below the next corner, including the two extremes.
                self.assertFalse(fits(family, required, expected[0][0] - 1, 10**6))
                for i, (u, m, tree) in enumerate(solutions):
                    actual = {}
                    for code, d in leaves(tree):
                        patterns, size = coverage(family, code, d)
                        for p in patterns:
                            actual[p] = min(actual.get(p, size), size)
                    self.assertEqual(set(actual), set(PLANS))
                    self.assertEqual(max(actual.values()), u)
                    self.assertEqual(max(actual[p] for p in required), m)
                    next_u = solutions[i + 1][0] if i + 1 < len(solutions) else 10**6
                    self.assertFalse(fits(family, required, next_u - 1, m - 1))

    def test_chronological_enumeration(self):
        layouts = [
            ("HHH", 6488),
            ("DDD", 6665),
            (("FFF", "LLL"), 6578),
            ((("FFF", "FLL"), ("LFL", "LLF")), 6578),
            (frontier("separate", CYCLE)[-1][2], 6513),
            (frontier("separate", MIXED)[-1][2], 6545),
        ]
        checked = 0
        for layout, peak in layouts:
            family = "composite" if layout == "HHH" else "separate"
            tree = expressions(layout)
            for n in (1, 2, 3):
                for caps in [(20000,) * n, (peak,) * n, (peak - 1,) * n, (1500, 7000, 12000)[:n]]:
                    requests = [Request(tree, limit) for limit in caps]
                    rows = oracle_rows(layout, family, n, caps)
                    for bits in product((0, 1), repeat=6):
                        allowed = {
                            name
                            for bit, name in zip(bits, ("AF", "AL", "BF", "BL", "CF", "CL"))
                            if bit
                        }
                        budgets = {}
                        for k in "ABC":
                            f = ((548, 1),) if k + "F" in allowed else ()
                            long_count = int(k + "L" in allowed)
                            if family == "composite":
                                budgets[PUBLIC[k]] = Budget(f, long_count)
                            else:
                                budgets[PUBLIC[k]] = Budget(f)
                                budgets[PUBLIC["R" + k]] = Budget((), long_count)
                        result = analyze_batch(requests, KEYS, budgets)
                        feasible = [r for r in rows if r[0] <= allowed]
                        checked += 1
                        if not feasible:
                            self.assertIsNone(result)
                            continue
                        self.assertEqual({word(s) for s in result.first}, {r[1] for r in feasible})
                        sizes = [s.witness_bytes for s in result.cheapest]
                        self.assertEqual(
                            (sum(sizes), max(sizes)), min((r[2], r[3]) for r in feasible)
                        )
                        self.assertEqual(result.min_peak, min(r[3] for r in feasible))
                        self.assertEqual(result.min_long, min(r[4] for r in feasible))
        self.assertEqual(checked, 4608)

    def test_overlapping_allowances_and_changing_availability(self):
        # Try each nonempty shared allowance and every first-message permission set.
        # An additional fixed allowance covers both of A's modes.
        names = tuple(k + m for k in "ABC" for m in "FL")

        def pools(labels):
            return frozenset((PUBLIC[k], m) for k, m in labels)

        sets = [{x for x, bit in zip(names, bits) if bit} for bits in product((0, 1), repeat=6)]
        rows = oracle_rows("HHH", "composite", 2, (6488, 6488))
        tree = expression("HHH")
        budgets = {PUBLIC[k]: BOTH for k in "ABC"}
        fixed = {"AF", "AL"}
        second = set(names) - {"CL"}
        checked = 0
        for group in sets[1:]:
            quotas = [Allowance(pools(fixed), 1), Allowance(pools(group), 1)]
            eligible_rows = []
            for uses, pattern, total, peak, longs in rows:
                start = {k + m for k, m in zip("ABC", pattern) if m != "-"}
                if len(uses & fixed) <= 1 and len(uses & group) <= 1 and uses - start <= second:
                    eligible_rows.append((start, pattern, total, peak, longs))
            for initial in sets:
                requests = [Request(tree, 6488, allowed=pools(keys)) for keys in (initial, second)]
                answer = analyze_batch(requests, KEYS, budgets, allowances=quotas)
                valid = [r for r in eligible_rows if r[0] <= initial]
                checked += 1
                if not valid:
                    self.assertIsNone(answer)
                    continue
                self.assertEqual({word(x) for x in answer.first}, {r[1] for r in valid})
                self.assertEqual(
                    sum(s.witness_bytes for s in answer.cheapest), min(r[2] for r in valid)
                )
                self.assertEqual(answer.min_peak, min(r[3] for r in valid))
                self.assertEqual(answer.min_long, min(r[4] for r in valid))
        self.assertEqual(checked, 4032)

    def test_quota_costs_and_validation(self):
        requests = [Request(expression("HHH"))] * 3
        budgets = {PUBLIC[k]: Budget(((548, 1),), 2) for k in "ABC"}
        self.assertEqual(analyze_batch(requests, KEYS, budgets).min_peak, 6488)
        short = frozenset((PUBLIC[k], "F") for k in "ABC")
        result = analyze_batch(requests, KEYS, budgets, allowances=[Allowance(short, 2)])
        self.assertEqual((result.min_peak, result.min_long), (11717, 4))
        # Distinct keys share one wallet authorization while retaining separate counters.
        single = Request("pk_by_mode(shr(A),shr(RA))")
        both = {PUBLIC["A"]: BOTH, PUBLIC["RA"]: BOTH}
        shared = frozenset(((PUBLIC["A"], "F"), (PUBLIC["RA"], "L")))
        self.assertIsNotNone(analyze_batch([single] * 2, KEYS, both))
        self.assertIsNone(
            analyze_batch([single] * 2, KEYS, both, allowances=[Allowance(shared, 1)])
        )
        for quota in [Allowance(short, -1), Allowance(frozenset(), 1), Allowance(shared, 1)]:
            with self.assertRaises(ValueError):
                analyze_batch(requests, KEYS, budgets, allowances=[quota])
        with self.assertRaises(ValueError):
            analyze_batch([Request(expression("HHH"), allowed=shared)], KEYS, budgets)

    def test_uniform_leaves_and_integer_matching(self):
        uniform = expressions(("FFF", "LLL"))
        parity = expressions((("FFF", "FLL"), ("LFL", "LLF")))
        budgets = {pub: BOTH for pub in PUBLIC.values()}
        edges = [set(k + m for k, m in zip("ABC", p) if m != "-") for p in PLANS if p not in MIXED]
        self.assertEqual(len(edges), 6)
        half = Fraction(1, 2)
        for pool in ("AF", "BF", "CF", "AL", "BL", "CL"):
            self.assertEqual(sum(half for edge in edges if pool in edge), 1)
        self.assertEqual(len(edges) * half, 3)
        self.assertIsNotNone(analyze_batch([Request(uniform)] * 2, KEYS, budgets))
        self.assertIsNone(analyze_batch([Request(uniform)] * 3, KEYS, budgets))
        self.assertIsNotNone(analyze_batch([Request(parity)] * 3, KEYS, budgets))
        self.assertIsNone(analyze_batch([Request(parity)] * 4, KEYS, budgets))

    def test_unions_and_shared_counters(self):
        # Each leaf is feasible in isolation. Both requests need the same sole A.F.
        other = dict(KEYS, Alias=dict(KEYS["A"]))
        left, right = "pk_f(shr(A))", "pk_cap(shr(Alias),564)"
        scarce = {PUBLIC["A"]: Budget(((548, 1),))}
        self.assertIsNone(analyze_batch([Request((left, right))] * 2, other, scarce))
        self.assertIsNone(analyze_batch([Request(left), Request(right)], other, scarce))
        other["Alias"]["owner"] = "Z"
        with self.assertRaisesRegex(ValueError, "conflicting owner"):
            analyze_batch([Request((left, right))], other, scarce)
        with self.assertRaises(ValueError):
            compile_tree("or_b(pk(shr(A)),a:pk(shr(A)))", KEYS)

    def test_shifting_cap_and_suffix(self):
        budgets = {PUBLIC["A"]: BOTH}
        one = "pk(shr(A))"
        # Only a voluntary L now preserves an F for the later tighter request.
        out = analyze_batch([Request(one, 5834), Request(one, 605)], KEYS, budgets)
        self.assertEqual([s.uses for s in out.cheapest], [("A.L",), ("A.F",)])
        self.assertEqual(len(out.first), 1)
        self.assertIsNone(
            analyze_batch([Request(one, 5834), Request(one, 605, hash_type=1)], KEYS, budgets)
        )
        # The same pool on two leaves can have different remaining prefix limits.
        b = {PUBLIC["A"]: Budget(((548, 1), (564, 1))), PUBLIC["B"]: BOTH, PUBLIC["C"]: BOTH}
        result = analyze_batch([Request((OPEN, STRICT))] * 2, KEYS, b)
        self.assertEqual([s.expression for s in result.first], [STRICT])
        self.assertEqual([s.witness_bytes for s in result.cheapest], [1250, 1260])

    def test_independent_subtree_agreement(self):
        # In the fixed, disjoint case the two algorithms should give the same costs.
        rng = Random(4205)
        policies = [
            EXAMPLE,
            "and_b(or_b(pk_cap(shr(A),564),a:pk_by_mode(shr(B),shr(RB))),"
            "a:or_b(pk_later(shr(C),144),a:pk_l(shr(D))))",
            "thresh(2,pk_cap(shr(A),564),a:pk_by_mode(shr(B),shr(RB)),a:pk_later(shr(C),144))",
        ]
        for _ in range(160):
            expr = rng.choice(policies)
            tree = compile_tree(expr, KEYS)
            budgets = {}
            for public in sorted(tree.public.values()):
                runs = tuple((n, 1) for n in (548, 564, 580, 580)[: rng.randrange(5)])
                budgets[public] = Budget(runs, rng.randrange(3))
            context = dict(hash_type=rng.randrange(2), sequence=rng.choice((143, 144)))
            profile = analyze_tree(tree, budgets, horizon=3, **context)
            for n in (1, 2, 3):
                result = analyze_batch([Request(expr, **context)] * n, KEYS, budgets)
                self.assertEqual(result is not None, n <= profile.max_fresh)
                if result is not None:
                    self.assertEqual(
                        sum(s.witness_bytes for s in result.cheapest),
                        profile.costs[n].witness_bytes,
                    )
                    self.assertEqual(result.min_long, profile.costs[n].min_long)

    def test_nested_and_paired(self):
        budgets = {pub: BOTH for pub in PUBLIC.values()}
        profile = analyze_tree(compile_tree(EXAMPLE, KEYS), budgets, horizon=3)
        for n in range(1, 4):
            result = analyze_batch([Request(EXAMPLE)] * n, KEYS, budgets)
            self.assertEqual(
                sum(s.witness_bytes for s in result.cheapest), profile.costs[n].witness_bytes
            )
            self.assertEqual(result.min_long, profile.costs[n].min_long)
        paired = "or_d(pk_f(shr(A)),pk_l(shr(RA)))"
        result = analyze_batch([Request(paired)] * 2, KEYS, budgets)
        self.assertEqual({s.arguments for s in result.first}, {("A.F",), ("RA.L", None)})
        self.assertEqual(result.min_peak, 5902)
        self.assertEqual(result.min_long, 1)

    def test_locks_large_pools_and_bounds(self):
        long_only = {PUBLIC["A"]: Budget((), 1 << 40)}
        for policy in ("pk_later(shr(A),144)", "and_v(v:pk(shr(A)),older(144))"):
            self.assertIsNone(analyze_batch([Request(policy, sequence=143)], KEYS, long_only))
            self.assertEqual(
                analyze_batch([Request(policy, sequence=144)] * 8, KEYS, long_only).min_long, 8
            )
        for cases in (
            [],
            [Request("pk(shr(A))")] * 9,
            [Request(("pk(shr(A))",))],
            [Request("pk(shr(A))", hash_type=2)],
            [Request("pk(shr(A))", -1)],
        ):
            with self.assertRaises(ValueError):
                analyze_batch(cases, KEYS, long_only)

    def test_placeholder_spends(self):
        with redirect_stdout(StringIO()) as captured:
            compare()
        self.assertIn("Offline placeholders only", captured.getvalue())
