"""Check observable decisions against independent complete-schedule enumeration."""

from contextlib import redirect_stdout
from dataclasses import replace
from io import StringIO
from itertools import combinations, product
import unittest

from checks.paths import expression, leaves
from checks.uncertain_spends import compare, scenario
from checks.uncertainty import (
    CAP,
    LAYOUTS,
    PAIRS,
    TIMES,
    any_first_bound,
    choices,
    enumerate_plans,
    lower_bound,
)
from reference.capacity import Budget
from reference.script import compile_policy
from reference.shared import Allowance, Request, analyze_batch
from reference.uncertainty import Stage, protect

KEYS = {
    k: dict(hex=f"{i:096x}", owner=k[-1])
    for i, k in enumerate(("A", "B", "C", "RA", "RB", "RC"), 1)
}
PUBLIC = {k: bytes.fromhex(v["hex"]) for k, v in KEYS.items()}
BOTH = Budget(((548, 1),), 1)
STOCK = {pub: BOTH for pub in PUBLIC.values()}


def schedules(family, layout):
    """Build one list of complete schedules for each possible next pair."""
    options = choices(family, layout)
    rows = {pair: [] for pair in PAIRS}
    for ((leaf, a), w1), ((_, b), w2) in product(options.items(), repeat=2):
        now = {k + m for k, m in zip("ABC", a) if m != "-"}
        later = {k + m for k, m in zip("ABC", b) if m != "-"}
        if now & later:
            continue
        pair = "".join(sorted(x[0] for x in later))
        rows[pair].append((now | later, w1 + w2, (leaf, a), {(leaf, x) for x in now}))
    return rows


def attainable(possible, timing):
    """Choose a whole schedule for every future. Reject conflicting early actions."""
    for paths in product(*possible):
        if timing == 1 and not set.intersection(*(p[3] for p in paths)):
            continue
        if timing is None and len({p[2] for p in paths}) != 1:
            continue
        yield max(p[1] for p in paths)


class UncertaintyTests(unittest.TestCase):
    def test_all_budget_and_pair_subsets(self):
        checked = 0
        for family in ("composite", "separate"):
            for layout in LAYOUTS[family].values():
                rows = schedules(family, layout)
                base = scenario(family, layout, PUBLIC, None)
                for bits in product((0, 1), repeat=6):
                    enabled = {
                        k for bit, k in zip(bits, ("AF", "AL", "BF", "BL", "CF", "CL")) if bit
                    }
                    budgets = {}
                    for k in "ABC":
                        runs = ((548, 1),) if k + "F" in enabled else ()
                        long_count = int(k + "L" in enabled)
                        if family == "composite":
                            budgets[PUBLIC[k]] = Budget(runs, long_count)
                        else:
                            budgets[PUBLIC[k]] = Budget(runs)
                            budgets[PUBLIC["R" + k]] = Budget((), long_count)
                    available = [[s for s in rows[pair] if s[0] <= enabled] for pair in PAIRS]
                    for n in (1, 2, 3):
                        for indexes in combinations(range(3), n):
                            possible = [available[i] for i in indexes]
                            cases = tuple(base.cases[i] for i in indexes)
                            for timing in TIMES:
                                answer = protect(Stage(base.request, cases, timing), KEYS, budgets)
                                exact = min(attainable(possible, timing), default=None)
                                self.assertEqual(answer.strategy.worst if answer else None, exact)
                                checked += 1
        self.assertEqual(checked, 9408)

    def test_scores_and_one_long_rule(self):
        for family in ("composite", "separate"):
            long_keys = [("R" if family == "separate" else "") + k for k in "ABC"]
            limit = Allowance(frozenset((PUBLIC[k], "L") for k in long_keys), 1)
            for layout in LAYOUTS[family].values():
                for timing in TIMES:
                    root = scenario(family, layout, PUBLIC, timing)
                    scores = tuple(
                        protect(root, KEYS, STOCK, objective=metric).strategy.worst
                        for metric in ("total", "peak", "long")
                    )
                    self.assertEqual(scores, enumerate_plans(family, layout, timing))
                    limited = protect(root, KEYS, STOCK, allowances=[limit])
                    self.assertEqual(limited is not None, scores[2] == 1)
                    if timing == 1:
                        # Three owners per leaf capable of all three F checks. EARLY
                        # has two such leaves, each committing to a different digest.
                        expected = {
                            (compile_policy(expression(shape), KEYS).leaf_hash, ((PUBLIC[k], "F"),))
                            for shape, _ in leaves(layout)
                            if all(x in "HDF" for x in shape)
                            for k in "ABC"
                        }
                        starts = limited.first if limited else ()
                        self.assertEqual({(c.leaf_hash, c.pools) for c in starts}, expected)
                        self.assertEqual(len(starts), len(expected))
                    if timing is None:
                        two = protect(replace(root, reveal_after=2), KEYS, STOCK)
                        self.assertEqual(two.strategy.worst, scores[0])

    def test_lower_bounds(self):
        for family, expected in (("composite", 7747), ("separate", 7858), ("model32", 7742)):
            name = "threshold" if family == "composite" else "early"
            value = enumerate_plans(family, LAYOUTS[family][name], 1)[0]
            self.assertEqual(value, expected)
            self.assertEqual(lower_bound(family), expected)

    def test_designated_starter(self):
        for family, expected in (("composite", 7747), ("separate", 7890), ("model32", 7774)):
            name = "threshold" if family == "composite" else "any-first"
            self.assertEqual(any_first_bound(family), expected)
            for layout, tree in LAYOUTS[family].items():
                for k in "ABC":
                    value = enumerate_plans(family, tree, 1, starter=k)[0]
                    if layout == name:
                        self.assertEqual(value, expected)
                    if family != "model32":
                        root = scenario(family, tree, PUBLIC, 1)
                        advice = protect(root, KEYS, STOCK)
                        actual = min(
                            d.worst for d in advice.options if d.now.pools == ((PUBLIC[k], "F"),)
                        )
                        self.assertEqual(actual, value)

    def test_peak_price_of_missing_information(self):
        # A or B must use F on the next request. One F and one L each.
        request = Request(expression("HHH"))
        budgets = {PUBLIC[k]: BOTH for k in "AB"}
        futures = tuple(
            Stage(
                replace(
                    request,
                    allowed=frozenset(
                        (PUBLIC[k], m) for k in "AB" for m in "FL" if k != required or m == "F"
                    ),
                )
            )
            for required in "AB"
        )
        for future in futures:
            plan = analyze_batch([request, future.request], KEYS, budgets)
            self.assertEqual(plan.min_peak, 6488)
        unknown = Stage(request, futures)
        answer = protect(unknown, KEYS, budgets, objective="peak")
        self.assertEqual(answer.strategy.worst, 11717)
        self.assertEqual(answer.strategy.now.complete.uses, ("A.L", "B.L"))
        self.assertIsNone(
            protect(
                replace(unknown, request=replace(request, max_witness_bytes=CAP)), KEYS, budgets
            )
        )
        known = replace(unknown, reveal_after=0)
        self.assertEqual(protect(known, KEYS, budgets, objective="peak").strategy.worst, 6488)

    def test_reveal_only_the_next_request(self):
        # All known batches even agree on B.F first. The conflict is one level deeper.
        first = Request("pk_f(shr(B))")
        second = Request("pk(shr(A))")
        ends = (Stage(Request("pk_f(shr(A))")), Stage(Request("pk_l(shr(A))")))
        for end in ends:
            known = analyze_batch([first, second, end.request], KEYS, STOCK)
            self.assertEqual(known.cheapest[0].uses, ("B.F",))
        hidden = Stage(first, (Stage(second, ends),))
        self.assertIsNone(protect(hidden, KEYS, STOCK))
        self.assertIsNone(protect(replace(hidden, reveal_after=0), KEYS, STOCK))
        revealed = Stage(first, (Stage(second, ends, 0),))
        self.assertEqual(protect(revealed, KEYS, STOCK).strategy.worst, 611 + 605 + 5842)
        with self.assertRaisesRegex(ValueError, "identical next requests"):
            protect(Stage(first, tuple(Stage(second, (end,)) for end in ends)), KEYS, STOCK)

    def test_leaf_commitment_and_aliases(self):
        keys = dict(KEYS, Alias=dict(KEYS["A"]))
        normal, alias, guard = "pk(shr(A))", "pk(shr(Alias))", "pk_f(shr(A))"
        request = Request((normal, (alias, guard)), allowed=frozenset([(PUBLIC["A"], "F")]))
        result = protect(Stage(request, (Stage(Request("pk(shr(B))")),), 1), keys, STOCK)
        # Two proofs and two labels for one script still give a single early response.
        # The guard changes the script and needs a distinct commitment.
        self.assertEqual(len(result.first), 2)
        self.assertEqual(len({c.leaf_hash for c in result.first}), 2)
        self.assertTrue(all(c.pools == ((PUBLIC["A"], "F"),) for c in result.first))
        self.assertEqual(result.strategy.worst, 637 + 605)

    def test_partial_signatures_are_charged_once(self):
        req = Request("pk_f(shr(A))")
        root = Stage(req, (Stage(req),), 1)
        self.assertIsNone(protect(root, KEYS, STOCK))
        budget = {PUBLIC["A"]: Budget(((548, 1), (564, 1)))}
        result = protect(root, KEYS, budget)
        self.assertEqual(result.strategy.worst, 611 + 627)
        self.assertFalse(protect(replace(root, reveal_after=2), KEYS, budget))
        self.assertIsNone(
            protect(root, KEYS, budget, allowances=[Allowance(frozenset([(PUBLIC["A"], "F")]), 1)])
        )

    def test_reject_malformed_observations(self):
        req = Request("pk(shr(A))")
        for n in (True, -1, 7):
            with self.assertRaises(ValueError):
                protect(Stage(req, (Stage(req),), n), KEYS, STOCK)
        with self.assertRaises(ValueError):
            protect(Stage(req, (), 0), KEYS, STOCK)
        with self.assertRaises(ValueError):
            protect(Stage(req), KEYS, STOCK, objective="unsupported")
        root = Stage(req)
        for _ in range(8):
            root = Stage(req, (root,))
        with self.assertRaises(ValueError):
            protect(root, KEYS, STOCK)

    def test_placeholder_scenarios(self):
        with redirect_stdout(StringIO()) as output:
            compare()
        self.assertIn("Offline placeholders only", output.getvalue())
