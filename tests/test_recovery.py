"""Check the planner against direct enumeration of the two final witnesses."""

from contextlib import redirect_stdout
from dataclasses import replace
from io import StringIO
from itertools import permutations, product
import unittest

from checks.recovery import frontier, model, ordered_minima
from checks.recovery_spends import compare
from reference.capacity import Budget
from reference.recovery import assess
from reference.script import compile_policy
from reference.shared import Allowance, Request
from reference.uncertainty import Stage

# Witness overhead independent of the mode and counter. AB is the shallow pair.
OVERHEAD = {
    "threshold": {"ABC": 157},
    "pairs": {"AB": 136, "AC": 168, "BC": 168},
    "selectors": {"ABC": 334},
    "split-pairs": {"AB": 250, "AC": 282, "BC": 282},
}
PAIRS = ("AB", "AC", "BC")
ITEMS = (551, 567, 583)  # serialized first, second and third F items


def brute_force(layout, stock, opening):
    """Price all orders of owners and modes directly. One L across all issuances."""
    choices = [
        (leaf, tuple(zip(pair, modes)))
        for leaf in OVERHEAD[layout]
        for pair in PAIRS
        if set(pair) <= set(leaf)
        for modes in ("FF", "FL", "LF")
    ]
    signed_leaf, early = opening
    result = []
    for event in ("retained", "revised", "interrupted"):
        best = dict.fromkeys(PAIRS)
        for (first, now), (second, later) in product(choices, repeat=2):
            pending = {"retained": (), "revised": early, "interrupted": early[-1:]}[event]
            kept = early[: len(early) - len(pending)]
            if kept and (first != signed_leaf or not set(kept) <= set(now)):
                continue
            if event == "interrupted" and first == signed_leaf and early[-1] in now:
                continue
            prices = [OVERHEAD[layout][first], OVERHEAD[layout][second]]
            used = dict.fromkeys("ABC", 0)
            longs = 0
            for pos, votes in enumerate((pending, now, later)):
                for k, mode in votes:
                    if mode == "F":
                        price = ITEMS[used[k]]
                        used[k] += 1
                    else:
                        price = 5780
                        longs += 1
                    if pos:
                        prices[pos - 1] += price
            if longs > 1 or max(prices) > 7000 or any(used[k] > n for k, n in zip("ABC", stock)):
                continue
            pair = "".join(k for k, _ in later)
            if best[pair] is None or sum(prices) < best[pair]:
                best[pair] = sum(prices)
        result.append(tuple(best.values()))
        if event == "retained" and None in best.values():
            return None
    return tuple(result)


PUBLIC = bytes.fromhex("01" * 48)
KEYS = {k: dict(owner="A", hex=PUBLIC.hex()) for k in ("A", "Alias")}
THREE = {PUBLIC: Budget(((548, 1), (564, 1), (580, 1)))}
F = "pk_f(shr(A))"


def problem(tree):
    return Stage(Request(tree), (Stage(Request(F)),), 1)


class RecoveryTests(unittest.TestCase):
    def test_exhaustive_openings_and_prices(self):
        checked = 0
        for name, count in product(OVERHEAD, (1, 2)):
            leaves = OVERHEAD[name]
            for stock in product(range(4), repeat=3):
                public, keys, plans = model(name, stock, count)
                owners = {p: k[-1] for k, p in public.items()}
                actual = {}
                for plan in plans:
                    first = tuple(pool for pool in plan.opening.pools if pool != plan.last)
                    early = tuple((owners[p], mode) for p, mode in (*first, plan.last))
                    leaf = plan.retained[0].current
                    self.assertEqual(
                        plan.opening.leaf_hash, compile_policy(leaf.expression, keys).leaf_hash
                    )
                    pair = "".join(sorted(x.split(".")[0][-1] for x in leaf.uses))
                    opening = ("ABC" if "ABC" in leaves else pair, early)
                    self.assertNotIn(opening, actual)
                    actual[opening] = tuple(
                        tuple(s.total if s else None for s in row)
                        for row in (plan.retained, plan.revised, plan.interrupted)
                    )
                    costs = sum(actual[opening], ())
                    self.assertEqual(plan.worst, None if None in costs else max(costs))
                for shape in leaves:
                    modes = ("F", "L") if count == 1 else ("FF", "FL", "LF")
                    for people, modes_used in product(permutations(shape, count), modes):
                        opening = (shape, tuple(zip(people, modes_used)))
                        exact = brute_force(name, stock, opening)
                        self.assertEqual(actual.pop(opening, None), exact, (name, stock, opening))
                        checked += 1
                self.assertFalse(actual)
        self.assertEqual(checked, 2304 + 4608)

    def test_minimum_reserves(self):
        two_spares = {(1, 2, 2), (2, 1, 2), (2, 2, 1)}
        alice = {(2, 1, 1), (1, 2, 2)}
        for name, shapes in OVERHEAD.items():
            rows = frontier(name)
            for who in ("A", "ABC"):
                retained = {(1, 1, 1)} if "ABC" in shapes else {(2, 1, 1), (1, 2, 1), (1, 1, 2)}
                self.assertEqual(set(rows["retained", who]), retained)
                self.assertEqual(set(rows["revision", who]), alice if who == "A" else two_spares)
                expected = alice if who == "A" and "ABC" not in shapes else two_spares
                self.assertEqual(set(rows["all", who]), expected)

    def test_either_call_may_be_interrupted(self):
        for name, fixed, any_order in (
            ("threshold", 7779, 7779),
            ("pairs", 7769, 7801),
            ("selectors", 8133, 8133),
            ("split-pairs", 7997, 8029),
        ):
            self.assertEqual(
                ordered_minima(name),
                {"AB": {(2, 2, 1): fixed}, "any": {(2, 2, 2): any_order}},
            )

            # Check the lower bounds and the attaining stocks by pricing both
            # prefixes directly on the same leaf for every designated order.
            for stock in product(range(1, 4), repeat=3):
                prices = {}
                for a, b in permutations("ABC", 2):
                    for leaf in OVERHEAD[name]:
                        if a not in leaf or b not in leaf:
                            continue
                        one = brute_force(name, stock, (leaf, ((a, "F"),)))
                        two = brute_force(name, stock, (leaf, ((a, "F"), (b, "F"))))
                        if not one or not two or any(None in row for row in one + two):
                            continue
                        prices[a + b] = max(max(row) for row in one + two)
                if sum(stock) <= 5:
                    self.assertEqual(prices.get("AB"), fixed if stock == (2, 2, 1) else None)
                if sum(stock) <= 6:
                    self.assertEqual(len(prices) == 6, stock == (2, 2, 2))
                    if len(prices) == 6:
                        self.assertEqual(max(prices.values()), any_order)

    def test_same_public_bytes_and_script_block_every_proof(self):
        root = problem((F, (F, "pk_f(shr(Alias))")))
        (plan,) = assess(root, KEYS, THREE)
        self.assertEqual(plan.retained[0].total, 611 + 32 + 627)
        # Lost 548. The two remaining votes require lengths 564 and 580.
        self.assertEqual(plan.revised[0].total, 627 + 32 + 643)
        self.assertIsNone(plan.interrupted[0])
        self.assertIsNone(plan.worst)

    def test_different_leaf_permits_fresh_response(self):
        other = "pk(shr(Alias))"
        root = problem((F, other))
        plans = assess(root, KEYS, THREE)
        self.assertEqual(len(plans), 2)
        for option in plans:
            replacement = option.interrupted[0].current
            self.assertNotEqual(
                compile_policy(replacement.expression, KEYS).leaf_hash, option.opening.leaf_hash
            )
            self.assertEqual(option.interrupted[0].following.uses, ("A.F",))
            self.assertIsNotNone(option.worst)

    def test_cap_and_hash_suffix_after_loss(self):
        root = problem("pk_cap(shr(A),564)")
        (plain,) = assess(root, KEYS, THREE)
        self.assertIsNotNone(plain.revised[0])
        explicit = replace(root, request=replace(root.request, hash_type=1))
        (signed,) = assess(explicit, KEYS, THREE)
        self.assertEqual(signed.retained[0].total, plain.retained[0].total + 1)
        self.assertIsNone(signed.revised[0])

    def test_overlap_includes_abandoned_response(self):
        root = problem(F)
        all_uses = Allowance(frozenset([(PUBLIC, "F"), (PUBLIC, "L")]), 3)
        f_only = Allowance(frozenset([(PUBLIC, "F")]), 2)
        root = replace(root, cases=(Stage(Request("pk(shr(A))")),))
        for budgets in ([all_uses, f_only], [replace(all_uses, remaining=2)]):
            (plan,) = assess(root, KEYS, THREE, allowances=iter(budgets))
            self.assertIsNotNone(plan.retained[0])
            self.assertIsNone(plan.revised[0])
        (plan,) = assess(root, KEYS, THREE, allowances=[all_uses])
        self.assertIsNotNone(plan.revised[0])

    def test_long_response_counts_against_wallet_limit(self):
        root = problem("pk_l(shr(A))")
        budget = {PUBLIC: Budget(((548, 1),), 2)}
        (free,) = assess(root, KEYS, budget)
        self.assertIsNotNone(free.revised[0])
        self.assertIsNone(free.interrupted[0])
        limit = Allowance(frozenset([(PUBLIC, "L")]), 1)
        (restricted,) = assess(root, KEYS, budget, allowances=[limit])
        self.assertIsNone(restricted.revised[0])

    def test_shape_and_missing_capacity(self):
        root = problem(F)
        self.assertEqual(assess(root, KEYS, {}), ())
        for other in (
            None,
            replace(root, cases=()),
            replace(root, cases=(root,)),
            replace(root, reveal_after=0),
            replace(root, reveal_after=True),
        ):
            with self.assertRaises(ValueError):
                assess(other, KEYS, THREE)

    def test_placeholder_recoveries(self):
        with redirect_stdout(StringIO()) as log:
            compare()
        self.assertIn("180 trials", log.getvalue())
