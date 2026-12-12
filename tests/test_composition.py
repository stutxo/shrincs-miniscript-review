"""Check the compositional rules against full round-by-round search on small trees."""

from contextlib import redirect_stdout
from functools import cache
from io import StringIO
from itertools import product
import unittest

from checks.nested import EXAMPLE, compare
from reference.capacity import Budget
from reference.composition import analyze_tree, compile_tree, completions
from reference.spend import witness

KEYS = {
    label: dict(hex=f"{i:096x}", owner=label[-1])
    for i, label in enumerate([*"ABCDEFGHIJKL", "RA", "RB"], 1)
}
MESSAGE = "00" * 32
SHAPES = (
    (EXAMPLE, ("AB", "ACD", "BCD")),
    ("or_b(and_b(pk(shr(A)),a:pk(shr(B))),a:and_b(pk(shr(C)),a:pk(shr(D))))", ("AB", "CD")),
    (
        "and_b(or_b(pk(shr(A)),a:pk(shr(B))),a:or_b(pk(shr(C)),a:pk(shr(D))))",
        ("AC", "AD", "BC", "BD"),
    ),
    (
        "thresh(2,pk(shr(A)),a:thresh(1,pk(shr(B)),a:pk(shr(C))),a:pk(shr(D)))",
        ("AB", "AC", "AD", "BD", "CD"),
    ),
)


def patterns(groups):
    for group in groups:
        for modes in product("FL", repeat=len(group)):
            active = dict(zip(group, modes))
            yield "".join(active.get(key, "-") for key in "ABCD")


def transition(state, word):
    """One fresh message. State interleaves the remaining F and L balances."""
    remaining, lengths = list(state), []
    for i, mode in enumerate(word):
        if mode == "-":
            lengths.append(0)
            continue
        pos = 2 * i + (mode == "L")
        if not remaining[pos]:
            return None
        # Two available F means [548, 564]. One means only the second remains.
        lengths.append(5777 if mode == "L" else (564 if remaining[pos] == 1 else 548))
        remaining[pos] -= 1
    return tuple(remaining), lengths


def oracle(tree, words):
    """Enumerate complete satisfactions in time order. No threshold or quota formula."""

    @cache
    def search(state):
        sizes, longs = [0], [0]
        for word in words:
            step = transition(state, word)
            if step is None:
                continue
            remaining, lengths = step
            size = len(witness([bytes(n) for n in lengths[::-1]] + [tree.script, b"\xc1"]))
            for r, (future_bytes, future_l) in enumerate(search(remaining), 1):
                if r == len(sizes):
                    sizes.append(float("inf"))
                    longs.append(float("inf"))
                sizes[r] = min(sizes[r], size + future_bytes)
                longs[r] = min(longs[r], word.count("L") + future_l)
        return tuple(zip(sizes, longs))

    return search


class CompositionTests(unittest.TestCase):
    def test_independent_round_search(self):
        checked = 0
        for expr, groups in SHAPES:
            tree = compile_tree(expr, KEYS)
            words = set(patterns(groups))
            search = oracle(tree, words)
            # All 3^8 states on the main example and 2^8 on each control shape.
            for state in product(range(3 if expr == EXAMPLE else 2), repeat=8):
                budgets = {}
                for i, key in enumerate("ABCD"):
                    f, long_count = state[2 * i : 2 * i + 2]
                    budgets[tree.public[key]] = Budget(((548, 1), (564, 1))[2 - f :], long_count)
                result = analyze_tree(tree, budgets, horizon=16)
                expected = search(state)
                self.assertEqual(result.max_fresh, len(expected) - 1)
                self.assertEqual(
                    result.only_f,
                    len(search(tuple(n if i % 2 == 0 else 0 for i, n in enumerate(state)))) - 1,
                )
                self.assertEqual(
                    result.only_l,
                    len(search(tuple(n if i % 2 else 0 for i, n in enumerate(state)))) - 1,
                )
                self.assertEqual(
                    tuple((row.witness_bytes, row.min_long) for row in result.costs), expected
                )
                for r, row in enumerate(result.costs):
                    self.assertEqual(len(row.byte_schedule), r)
                    size, available = 0, state
                    for word in row.byte_schedule:
                        self.assertIn(word, words)
                        available, lengths = transition(available, word)
                        size += len(
                            witness([bytes(n) for n in lengths[::-1]] + [tree.script, b"\xc1"])
                        )
                    self.assertEqual(size, row.witness_bytes)
                checked += 1
            search.cache_clear()
        self.assertEqual(checked, 7329)

    def test_conditioned_counts(self):
        offers = [
            dict(key=k, mode=m, remaining=1, length=n)
            for k in "ABCD"
            for m, n in (("F", 548), ("L", 5777))
        ]
        for expr, groups in SHAPES:
            tree = compile_tree(expr, KEYS)
            sets = [
                {k + "." + m for k, m in zip("ABCD", word) if m != "-"} for word in patterns(groups)
            ]
            for mask in product((False, True), repeat=8):
                selected = [o for on, o in zip(mask, offers) if on]
                labels = {o["key"] + "." + o["mode"] for o in selected}
                self.assertEqual(
                    completions(tree, selected, MESSAGE), sum(s <= labels for s in sets)
                )
                self.assertEqual(
                    completions(tree, offers, MESSAGE, require=labels),
                    sum(labels <= s for s in sets),
                )

    def test_cache_constraints_and_aliases(self):
        tree = compile_tree("and_b(pk_by_mode(shr(A),shr(RA)),a:pk_later(shr(B),144))", KEYS)
        offers = [
            dict(key="RA", mode="L", length=5777, cached_for=MESSAGE),
            dict(key="B", mode="L", length=5777, remaining=1),
        ]
        self.assertEqual(completions(tree, offers, MESSAGE), 0)
        self.assertEqual(completions(tree, offers, MESSAGE, sequence=144, require=["RA.L"]), 1)
        self.assertEqual(completions(tree, offers, MESSAGE, sequence=144, require=["A.L"]), 0)
        self.assertEqual(completions(tree, offers, "11" * 32, sequence=144), 0)
        offers.append(dict(key="RA", mode="L", length=5777, remaining=1))
        self.assertEqual(completions(tree, offers, MESSAGE, sequence=144), 1)
        self.assertEqual(analyze_tree(tree, {}, sequence=144).max_fresh, 0)
        with self.assertRaises(ValueError):
            completions(tree, offers, MESSAGE, require=["C.F"])
        alias = {**KEYS, "C": dict(KEYS["RA"], owner="C")}
        with self.assertRaisesRegex(ValueError, "public key"):
            compile_tree("or_b(pk_by_mode(shr(A),shr(RA)),a:pk(shr(C)))", alias)
        for expr in (
            "or_b(pk(shr(A)),a:pk(shr(RA)))",
            "or_b(pk(shr(A)),pk(shr(B)))",
            "thresh(3,pk(shr(A)),a:pk(shr(B)))",
            "thresh(1,pk(shr(A)),s:pk(shr(B)))",
            "and_v(v:pk(shr(A)),pk(shr(B)))",
            "or_d(pk_f(shr(A)),pk_l(shr(RA)))",
        ):
            with self.assertRaises(ValueError):
                compile_tree(expr, KEYS)

    def test_caps_and_lock(self):
        tree = compile_tree("and_b(pk_cap(shr(A),564),a:pk_later(shr(B),144))", KEYS)
        budgets = {
            pub: Budget(((548, 1), (564, 1), (580, 1), (548, 1)), 1) for pub in tree.public.values()
        }
        budgets[tree.public["B"]] = Budget((), 2)
        self.assertEqual(analyze_tree(tree, budgets, sequence=143).max_fresh, 0)
        self.assertEqual(analyze_tree(tree, budgets, sequence=144).max_fresh, 2)
        report = analyze_tree(tree, budgets, sequence=144, hash_type=1, depth=8)
        self.assertEqual(report.max_fresh, 1)
        self.assertEqual(
            report.costs[1].witness_bytes,
            len(witness([bytes(5778), bytes(549), tree.script, bytes(257)])),
        )
        self.assertEqual(report.costs[1].byte_schedule, ("FL",))
        offers = [
            dict(key="A", mode="F", length=565, remaining=1),
            dict(key="B", mode="L", length=5778, remaining=1),
        ]
        self.assertEqual(completions(tree, offers, MESSAGE, sequence=144, hash_type=1), 0)

    def test_scalars_do_not_determine_cost(self):
        tree = compile_tree("and_b(pk(shr(A)),a:pk(shr(B)))", KEYS)
        a = Budget(((548, 1),), 1)
        for b, minimum in [(Budget(((548, 1),), 2), 2), (Budget(((548, 1), (564, 1)), 1), 1)]:
            result = analyze_tree(tree, {tree.public["A"]: a, tree.public["B"]: b}, horizon=2)
            self.assertEqual((result.max_fresh, result.only_f, result.only_l), (2, 1, 1))
            self.assertEqual(result.costs[2].min_long, minimum)

    def test_independent_objectives_and_large_budgets(self):
        # Eleven short signatures can outweigh one long signature.
        right = "thresh(11,pk(shr(B))" + "".join(f",a:pk(shr({x}))" for x in "CDEFGHIJKL") + ")"
        tree = compile_tree(f"or_b(pk_l(shr(A)),a:{right})", KEYS)
        budgets = {pub: Budget(((548, 1),), 1 << 40) for pub in tree.public.values()}
        result = analyze_tree(tree, budgets)
        self.assertEqual(result.max_fresh, (1 << 41) + 1)
        self.assertEqual(len(result.costs), 2)
        self.assertEqual(result.costs[1].min_long, 0)
        self.assertEqual(result.costs[1].byte_schedule, ("L" + "-" * 11,))
        self.assertEqual(len(analyze_tree(tree, budgets, horizon=0).costs), 1)
        with self.assertRaises(ValueError):
            analyze_tree(tree, budgets, horizon=17)

    def test_prefix_costs_need_not_be_sorted(self):
        tree = compile_tree("or_b(pk_f(shr(A)),a:pk_f(shr(B)))", KEYS)
        result = analyze_tree(
            tree,
            {tree.public["A"]: Budget(((580, 1), (548, 1))), tree.public["B"]: Budget(((564, 1),))},
            horizon=2,
        )
        self.assertEqual(result.costs[1].byte_schedule, ("-F",))
        self.assertEqual(result.costs[2].byte_schedule, ("F-", "F-"))

    def test_hypothetical_component_layouts(self):
        # Pure length models. No component key is passed to a draft opcode.
        f, long_sig, empty = bytes(548), bytes(5777), b""
        component = 1 + 32 + 1  # push, key and one type-specific check
        pair = 2 * component + 3  # two checks plus either OR construction
        selector = 2 * component + 5 + 3  # SIZE comparison, IF, ELSE, ENDIF
        cases = (
            (selector, {"-": [empty], "F": [f], "L": [long_sig]}, (1425, 7204, 17662)),
            (
                pair,
                {"-": [empty, empty], "F": [empty, f], "L": [long_sig, empty]},
                (1409, 7188, 17646),
            ),
            (pair, {"-": [empty, empty], "F": [f], "L": [long_sig, empty]}, (1407, 7186, 17646)),
        )
        for terminal, items, expected in cases:
            # Three altstack wrappers, two ADDs, BOOLAND, 2, EQUAL.
            script = bytes(4 * terminal + 3 * 2 + 2 + 1 + 2)

            def size(word):
                args = [arg for m in reversed(word) for arg in items[m]]
                return len(witness(args + [script, b"\xc1"]))

            self.assertEqual(tuple(size(w) for w in ("FF--", "L-FF", "-LLL")), expected)
            self.assertEqual(max(map(size, patterns(SHAPES[0][1]))), expected[2])

        # A two-input OR can accept both signatures while still providing only one vote.
        expected_words = set(patterns(SHAPES[0][1]))
        accepted = canonical = 0
        for states in product(("-", "F", "L", "FL"), repeat=4):
            a, b, c, d = (m != "-" for m in states)
            accepted += a + b + (c and d) == 2
            canonical += "FL" not in states and "".join(states) in expected_words
        self.assertEqual((accepted, canonical), (117, 20))

    def test_placeholder_experiments(self):
        with redirect_stdout(StringIO()) as output:
            compare()
        self.assertIn("Offline placeholders only", output.getvalue())
