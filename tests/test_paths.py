"""Check tree witnesses and independent lower bounds without trusting the optimizer."""

from contextlib import redirect_stdout
from functools import cache
from io import StringIO
from itertools import combinations, product
import unittest

from checks import paths
from checks.path_spends import compare
from reference.planner import plan
from reference.script import compile_policy

KEYS = {
    k: dict(hex=f"{i:096x}", owner=k[-1])
    for i, k in enumerate(("A", "B", "C", "RA", "RB", "RC"), 1)
}
EXPECTED = {
    "composite": (157, 157, 157, 157),
    "separate": (246, 282, 317, 334),
    "model32": (173, 220, 229, 239),
}


def group_weight(family, goal, group):
    """Units of 1/32 of the tree. See docs/path-proofs.md."""
    if goal == "alice":
        if len(group) == 1:
            return 0
        return 16 if next(iter(group))[0] == "F" else 32
    if goal == "any":
        return 16
    if goal == "fresh" and family == "separate":
        return 2 + next(iter(group)).count("L")
    return 4


def wire_overhead(family, shape, depth):
    """Count prefixes directly, independently of paths.overhead and the solver."""
    if family != "model32":
        size = len(compile_policy(paths.expression(shape), KEYS).script)
    else:
        size = sum({"F": 34, "L": 34, "D": 76, "-": 0}[m] for m in shape)
        if "-" not in shape:
            size += 6 if "D" in shape else 2
    return (
        1
        + int("-" not in shape)
        + size
        + (1 if size < 253 else 3)
        + 1
        + 32 * depth
        + (1 if depth < 8 else 3)
    )


def covered(family, shape):
    """Evaluate each actual compiler slot independently of the catalog matcher."""
    if family == "model32":
        return {
            p
            for p in paths.PLANS
            if all(v == "-" or v == m or m == "D" for v, m in zip(p, shape, strict=True))
        }
    leaf = compile_policy(paths.expression(shape), KEYS)
    votes = {KEYS[x.f_key]["owner"] + "F" for x in leaf.slots if x.f_key}
    votes.update(KEYS[x.l_key]["owner"] + "L" for x in leaf.slots if x.l_key)
    available = set()
    for p in paths.PLANS:
        if {k + m for k, m in zip("ABC", p, strict=True) if m != "-"} <= votes:
            available.add(p)
    return available


class PathTests(unittest.TestCase):
    def test_choose_before_committing(self):
        pair = ("-DD", ("DD-", "D-D"))
        alice = ("FDD", "LDD")
        group = ["FF-", "FL-"]
        self.assertEqual(paths.common_leaves("separate", pair, group), [(282, "DD-", 2)])
        group += ["F-F", "F-L"]
        self.assertEqual(paths.common_leaves("separate", pair, group), [])
        self.assertEqual(paths.common_leaves("separate", alice, group), [(315, "FDD", 1)])
        self.assertEqual(paths.common_leaves("separate", alice, ["FF-", "LF-"]), [])
        for invalid in [[], ["FF-", "FFF"], ["---"]]:
            with self.assertRaises(ValueError):
                paths.common_leaves("separate", alice, invalid)
        with self.assertRaises(ValueError):
            paths.common_leaves("composite", pair, group)
        with self.assertRaises(ValueError):
            paths.common_leaves("separate", ("DD-", "-DD", "D-D"), group)

    def test_groups(self):
        self.assertEqual(len(set(paths.PLANS)), 12)
        for goal, n in zip(paths.GOALS, (12, 12, 6, 6), strict=True):
            groups = paths.requirements(goal)
            self.assertEqual(len(set(groups)), n)
            self.assertEqual(set.union(*(set(g) for g in groups)), set(paths.PLANS))
            for group in groups:
                fixed = [x[0] for x in zip(*group) if len(set(x)) == 1 and x[0] != "-"]
                if len(group) > 1:
                    self.assertEqual(len(fixed), 1)
                if goal == "partner":
                    self.assertEqual(len(group), 2)
                    self.assertEqual(len({p.index("-") for p in group}), 1)
                if goal == "any":
                    self.assertEqual(len(group), 4)

    def test_catalog_sizes_and_votes(self):
        for family, n in zip(paths.FAMILIES, (4, 54, 54), strict=True):
            self.assertEqual(len(set(paths.catalog(family))), n)
            for shape in paths.catalog(family):
                self.assertEqual(
                    covered(family, shape), {p for p in paths.PLANS if paths.supports(shape, p)}
                )
                for d in (0, 1, 2, 7, 8, 128):
                    self.assertEqual(
                        wire_overhead(family, shape, d), paths.overhead(family, shape, d)
                    )

    def test_minima_and_lower_bound_certificates(self):
        # At one byte below each reported bound, every eligible leaf covers
        # at most its Kraft weight. All required groups together exceed one.
        for family, goal in product(paths.FAMILIES, paths.GOALS):
            expected = EXPECTED[family][paths.GOALS.index(goal)]
            bound, tree = paths.solve(family, goal)
            self.assertEqual(bound, expected)
            groups = paths.requirements(goal)
            weights = {g: group_weight(family, goal, g) for g in groups}
            self.assertGreater(sum(weights.values()), 32)
            for shape in paths.catalog(family):
                valid = covered(family, shape)
                weight = sum(n for g, n in weights.items() if g <= valid)
                for d in range(129):
                    if wire_overhead(family, shape, d) >= expected:
                        break
                    self.assertLessEqual(weight * (1 << d), 32, (family, goal, shape, d))
            for group in groups:
                self.assertTrue(
                    any(
                        group <= covered(family, s) and wire_overhead(family, s, d) <= bound
                        for s, d in paths.leaves(tree)
                    )
                )

    def test_one_early_signature_bounds(self):
        # Independent of the four-leaf and density arguments in uncertainty-bounds.md.
        # Enumerate every affordable opening. Cover the outstanding second witnesses
        # using the least possible tree space, in units of 2**-128.
        expected = {"composite": (7747, 7747), "separate": (7858, 7890), "model32": (7742, 7774)}
        for family, targets in expected.items():
            catalog = []
            for shape in paths.catalog(family):
                prices = []
                for d in range(129):
                    cost = wire_overhead(family, shape, d)
                    if cost > max(targets) - 7433:
                        break
                    prices.append((cost, 1 << (128 - d)))
                catalog.append((covered(family, shape), prices))

            @cache
            def cover(cap, pending):
                if not pending:
                    return 0
                best = 1 << 129
                for votes, prices in catalog:
                    if pending[0] in votes:
                        rest = tuple(p for p in pending if p not in votes)
                        for price, weight in prices:
                            if price <= cap:
                                best = min(best, weight + cover(cap, rest))
                return best

            def fits(bound, any_first):
                for votes, prices in catalog:
                    if not {"FF-", "F-F"} <= votes:
                        continue
                    if any_first:
                        groups = [("LF-", "L-F", "FL-", "F-L", "-FL", "-LF")]
                    else:
                        groups = [("LF-", "L-F", "-FL"), ("LF-", "L-F", "-LF")]
                        if {"FL-", "F-L"} & votes:
                            groups.append(("LF-", "L-F", "-FF"))
                    for cost, weight in prices:
                        cap = bound - 7433 - cost
                        for group in groups:
                            rest = tuple(p for p in group if cost > cap or p not in votes)
                            if weight + cover(cap, rest) <= 1 << 128:
                                return True
                return False

            for anyone, target in enumerate(targets):
                self.assertFalse(fits(target - 1, anyone), (family, anyone))
                self.assertTrue(fits(target, anyone), (family, anyone))

    def test_inventory_bounds(self):
        # Any assignment of plans to leaves gives a partition. Check every
        # possible nonempty part, including partial use of an eligible leaf.
        for bound in (246, 247):
            checked = 0
            for shape in paths.catalog("separate"):
                plans = covered("separate", shape)
                self.assertFalse(len(plans) == 12 and wire_overhead("separate", shape, 0) <= bound)
                depth = max(
                    (d for d in range(1, 6) if wire_overhead("separate", shape, d) <= bound),
                    default=0,
                )
                self.assertLess(depth, 5)
                if not depth:
                    continue
                for n in range(1, len(plans) + 1):
                    for group in combinations(plans, n):
                        checked += 1
                        uses = [(i, m) for p in group for i, m in enumerate(p) if m != "-"]
                        if bound == 246:
                            base = sum(2 if "F" not in p else 1 for p in group)
                            extra = (16 >> depth) - base
                            self.assertGreaterEqual(extra, 0)
                            self.assertLessEqual(len(uses) - len(set(uses)), 3 * extra)
                            self.assertLessEqual(max(uses.count(u) - 1 for u in uses), extra)
                        else:
                            self.assertLessEqual(max(uses.count(u) for u in uses), 2)
            self.assertEqual(checked, 104)
        for bound, tree in paths.inventory_trees().values():
            self.assertEqual(paths.bound_for_tree("separate", "fresh", tree), bound)

    def test_one_f_each_needs_one_open_leaf(self):
        # A unique F response for owner i must work with all four partners.
        groups = [{p for p in paths.PLANS if p[i] == "F"} for i in range(3)]
        for shape in paths.catalog("separate"):
            needed = sum(g <= covered("separate", shape) for g in groups)
            if wire_overhead("separate", shape, 0) < 334 and needed:
                self.assertEqual(needed, 1)
                self.assertGreaterEqual(wire_overhead("separate", shape, 2), 334)

    def test_verify_forms(self):
        for name in ("pk_f(shr(A))", "pk_l(shr(A))", "pk_by_mode(shr(A),shr(RA))"):
            expr = f"and_v(v:{name},pk(shr(B)))"
            script = compile_policy(expr, KEYS).script
            self.assertTrue(script.startswith(compile_policy(name, KEYS).script[:-1] + b"\xd3"))
            result = plan(
                dict(
                    expression=expr,
                    keys=KEYS,
                    context=dict(
                        digest="00" * 32, version=2, sequence=0xFFFFFFFF, depth=0, hash_type=0
                    ),
                    offers=[dict(key="B", mode="F", remaining=1, length=548)],
                )
            )
            self.assertEqual(result["status"], "unavailable")
        with self.assertRaises(ValueError):
            compile_policy("and_v(v:or_d(pk_f(shr(A)),pk_l(shr(RA))),pk(shr(B)))", KEYS)

    def test_witness_totals(self):
        with redirect_stdout(StringIO()):
            rows = compare()
        for (family, goal), (n, issued, f_counts, l_counts) in rows.items():
            special = paths.inventory_trees()
            _, tree = special[goal] if goal in special else paths.solve(family, goal)
            assigned = [(s, p) for s, d in paths.leaves(tree) for p in covered(family, s)]
            costs = paths.response_sets(family, assigned)
            self.assertEqual(len(assigned), n)
            self.assertEqual(sum(map(len, costs.values())), issued)
            for mode, counts in (("F", f_counts), ("L", l_counts)):
                self.assertEqual(tuple(len(costs[k, mode]) for k in "ABC"), counts)
        with self.assertRaises(ValueError):
            paths.response_sets("separate", [("DD-", "F-F")])
        self.assertEqual(rows["separate", "three-F"], (12, 21, (3, 3, 3), (4, 4, 4)))
        self.assertEqual(rows["separate", "two-F"], (12, 12, (2, 2, 2), (2, 2, 2)))
        self.assertEqual(rows["separate", "any"], (12, 6, (1, 1, 1), (1, 1, 1)))
