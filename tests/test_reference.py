"""Offline conformance and independent enumeration for the proposed subset."""

from copy import deepcopy
from itertools import product
import json
import unittest

from reference.planner import f_size, plan
from reference.script import compile_policy, compact, script_num
from reference.vectors import DATA, check_all, make_request, planner_cases, records

LEAVES = json.loads((DATA / "leaves.json").read_text())
ROWS = {r["id"]: r for r in records()}


def request(case="pk/F", offers=None):
    row = ROWS[case]
    return make_request(row, deepcopy(LEAVES[row["leaf"]]), [] if offers is None else offers)


def quote(key="A", mode="F", length=548):
    return dict(key=key, mode=mode, length=length, remaining=1)


class CorpusTests(unittest.TestCase):
    def test_hand_translations(self):
        check_all(list(ROWS.values()))

    def test_portable_plans(self):
        cases = list(planner_cases(ROWS.values()))
        self.assertEqual(len(cases), 12)
        self.assertEqual(len({c["id"] for c in cases}), len(cases))
        for case in cases:
            with self.subTest(case=case["id"]):
                result = plan(case["request"])
                for key, value in case["expect"].items():
                    self.assertEqual(result[key], value, key)

    def test_example_is_a_pure_query(self):
        req = json.loads((DATA.parent / "examples" / "mixed.json").read_text())
        old = deepcopy(req)
        result = plan(req)
        self.assertEqual(result, plan(req))
        self.assertEqual(old, req)
        row = ROWS["composite/FL-"]
        for k in ("votes", "argument_lengths", "witness_bytes"):
            self.assertEqual(result[k], row[k])
        self.assertEqual(result["uses"], {"A.F": 1, "B.L": 1})
        self.assertEqual(result["validation_budget"], 6538)
        self.assertEqual([o["digest"] for o in result["fresh_requests"]], [row["digest"]] * 2)


class CompilerTests(unittest.TestCase):
    def test_reject_ambiguous_syntax(self):
        keys = LEAVES["selected"]["keys"]
        for expr in [
            "pk(A)",
            "pk(shr(D))",
            "pk(shr(A),)",
            "pk(shr(A)))",
            "pk(shr(A)) ",
            "pk_cap(shr(A),547)",
            "pk_later(shr(A),0)",
            "pk_later(shr(A),65536)",
            "multi_a(02,shr(A),shr(B))",
            "multi_a(1,shr(A),shr(A))",
            "multi_a(1,shr(A),shr(RA))",
            "multi_a(2,shr(A))",
            "thresh(0,pk(shr(A)))",
            "thresh(1,pk(shr(A)),a:pk(shr(B)))",
            "thresh(2,pk(shr(A)),pk(shr(B)))",
            "pk_by_mode(shr(A),shr(B))",
            "or_d(pk(shr(A)),pk_l(shr(RA)))",
            "thresh(2,pk(shr(A)),s:or_d(pk_f(shr(B)),pk_l(shr(RB))))",
        ]:
            with self.subTest(expr=expr), self.assertRaises(ValueError):
                compile_policy(expr, keys)

    def test_aliases_and_unsupported_keys(self):
        req = request("composite/FF-")
        for value in ("00" * 32, "00" * 49, "zz" * 48, req["keys"]["B"]["hex"].upper()):
            req["keys"]["A"]["hex"] = value
            with self.assertRaises(ValueError):
                plan(req)

    def test_encodings(self):
        self.assertEqual(
            [script_num(i).hex() for i in (0, 1, 16, 17, 128, 144, 65535)],
            ["00", "51", "60", "0111", "028000", "029000", "03ffff00"],
        )
        self.assertEqual(
            [len(compact(n)) for n in (252, 253, 65535, 65536, 2**32)], [1, 3, 3, 5, 9]
        )
        self.assertEqual(
            [f_size(d) for d in (1, 8, 9, 16, 17, 64, 65, 254, 255)],
            [548, 660, 677, 789, 806, 1563, 1579, 4603, 4619],
        )

    def test_threshold_stack_and_item_count(self):
        def large(n):
            req = request(offers=[quote("K0")])
            req["keys"] = {f"K{i}": {"owner": f"P{i}", "hex": f"{i:096x}"} for i in range(n)}
            req["expression"] = "multi_a(1," + ",".join(f"shr({k})" for k in req["keys"]) + ")"
            return plan(req)

        # Adding one owner adds a 50-byte check, one empty, and two count bytes.
        self.assertEqual(large(251)["witness_bytes"] - large(250)["witness_bytes"], 53)
        self.assertEqual(len(large(999)["arguments"]), 999)
        with self.assertRaises(ValueError):
            large(1000)


class PlannerTests(unittest.TestCase):
    def test_invalid_offers_and_context(self):
        for offer in [
            quote(length=549),
            quote(mode="L"),
            quote(key="D"),
            quote(mode="X"),
            dict(quote(), remaining=-1),
            dict(quote(mode="L", length=5777), remaining=(1 << 40) + 1),
            dict(quote(), remaining=True),
            dict(quote(), cached_for="00" * 32),
            dict(quote(), unknown=1),
            None,
        ]:
            with self.subTest(offer=offer), self.assertRaises(ValueError):
                plan(request(offers=[offer]))
        with self.assertRaises(ValueError):
            plan(request(offers=[quote(), quote()]))
        for name, value in [
            ("digest", "0"),
            ("depth", 129),
            ("hash_type", 2),
            ("version", -1),
            ("sequence", 2**32),
            ("sequence", False),
        ]:
            req = request()
            req["context"][name] = value
            with self.assertRaises(ValueError):
                plan(req)

    def test_csv_and_transaction_age_are_separate(self):
        for case in ("delay/v1-seq144", "delay/v2-seq143", "delay/v2-seq4194448"):
            req = request(case, [quote(mode="L", length=5777)])
            self.assertEqual(plan(req)["status"], "unavailable")
            req["offers"] = [quote()]
            self.assertEqual(plan(req)["status"], "planned")
        self.assertEqual(plan(req)["relative_lock"], {"seconds": 144 * 512})
        req = request("delay/disabled-L", [quote(), quote("B", "L", 5777)])
        self.assertEqual(plan(req)["status"], "unavailable")
        req["expression"] = "and_v(v:pk(shr(A)),older(144))"
        req["offers"] = [quote()]
        self.assertEqual(plan(req)["reason"], "relative_lock")
        req["context"]["sequence"] = 144
        self.assertEqual(plan(req)["relative_lock"], {"blocks": 144})
        self.assertEqual(plan(req)["status"], "planned")

    def test_minimum_encoding_and_control_prefix(self):
        req = request(offers=[quote()])
        req["context"]["depth"] = 7
        self.assertEqual(plan(req)["witness_bytes"], 605 + 224)
        req["context"]["depth"] = 8
        self.assertEqual(plan(req)["witness_bytes"], 605 + 256 + 2)
        req["expression"] = "pk_cap(shr(A),548)"
        req["context"]["hash_type"] = 1
        req["offers"] = [quote(length=549)]
        self.assertEqual(plan(req)["reason"], "no_eligible_encoding")

    def test_avoid_new_issuance_on_ties(self):
        req = request("composite/FF-", [quote("C"), quote("B"), quote("A")])
        self.assertEqual(plan(req)["votes"], "FF-")
        req["offers"].append(
            dict(key="C", mode="F", length=548, cached_for=req["context"]["digest"])
        )
        answer = plan(req)
        self.assertEqual(answer["votes"], "F-F")
        self.assertEqual(answer["uses"], {"A.F": 1})
        self.assertEqual(answer["validation_cost"], 150)

    def test_guards_do_not_authorize_the_other_mode(self):
        for case, quote_only in [
            ("guard0/L/explicit", quote("A", "L", 5778)),
            ("guard1/F/explicit", quote("A", "F", 549)),
            ("select-one/F", quote("RA", "F", 549)),
            ("select-one/L", quote("A", "L", 5778)),
        ]:
            with self.subTest(case=case):
                result = plan(request(case, [quote_only]))
                self.assertEqual(result["status"], "unavailable")
                self.assertEqual(result["fresh_requests"], [])

    def test_enumerate_three_layouts(self):
        # Find the true minimum in the accepted rows for every availability mask.
        for layout in ("composite", "pairs", "selected"):
            options = [r for r in ROWS.values() if r["leaf"] == layout and r["valid"]]
            for masks in product(("", "F", "L", "FL"), repeat=3):
                offers = []
                for label, mask in zip("ABC", masks, strict=True):
                    if "F" in mask:
                        offers.append(quote(label))
                    if "L" in mask:
                        key = label if layout == "composite" else "R" + label
                        offers.append(quote(key, "L", 5777))
                expected = [
                    r["witness_bytes"]
                    for r in options
                    if all(v == "-" or v in m for v, m in zip(r["votes"], masks, strict=True))
                ]
                actual = plan(request(layout + "/FF-", offers))
                with self.subTest(layout=layout, masks=masks):
                    self.assertEqual(actual.get("witness_bytes"), min(expected, default=None))
                    self.assertEqual(len(actual["fresh_requests"]), 2 if expected else 0)
