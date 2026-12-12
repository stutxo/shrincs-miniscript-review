"""Public placeholder tests. The separate full run uses SHRINCS and VerifyScript."""

from contextlib import redirect_stdout
from dataclasses import replace
from io import StringIO
import multiprocessing
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from checks.fresh_spends import Placeholders, run_experiment
from reference.simulator import Simulator, StaleQuote
from reference.spend import complete, preview


class CountingBackend(Placeholders):
    def __init__(self):
        self.calls = []

    def sign(self, public, digest, counter):
        self.calls.append((public, digest, counter))
        return super().sign(public, digest, counter)


class Interrupted(Placeholders):
    def sign(self, *args):
        os._exit(41)  # Executed only in a spawned test process.


def crash_after_reservation(path, q):
    Simulator(path, Interrupted()).issue(q)


def compete(path, q, gate):
    gate.wait(timeout=10)
    try:
        Simulator(path, Placeholders()).issue(q)
    except StaleQuote:
        raise SystemExit(42)


class IssuanceTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.path = self.folder / "pool.sqlite"
        self.backend = CountingBackend()
        self.a, self.b = self.backend.key(), self.backend.key()
        self.keys = {k: dict(hex=p.hex(), owner=k) for k, p in [("A", self.a), ("B", self.b)]}
        self.sim = Simulator.create(self.path, self.backend, {self.a: (4, 1), self.b: (1, 1)})

    def single(self, tag="first", **kwargs):
        return preview(self.sim, "pk(shr(A))", self.keys, ["A.F"], tag=tag, **kwargs)

    def test_layout_comparison(self):
        with redirect_stdout(StringIO()):
            run_experiment(self.folder, self.backend)

    def test_no_use_on_search_or_rejected_limit(self):
        before = self.sim.counts()
        for _ in range(3):
            self.single()
        report, order = self.single(max_witness_bytes=604)
        self.assertEqual(report["reason"], "witness_limit")
        self.assertIsNone(order)
        self.assertEqual(self.sim.counts(), before)
        self.assertFalse(self.backend.calls)

    def test_changed_transaction_or_limit_is_not_issued(self):
        _, order = self.single()
        _, other = self.single(fee=10_001)
        with self.assertRaises(StaleQuote):
            complete(self.sim, replace(order, spend=other.spend))
        with self.assertRaises(ValueError):
            complete(self.sim, replace(order, limit=604))
        self.assertFalse(self.backend.calls)
        self.assertEqual(self.sim.counts()[self.a, "F"], 0)

    def test_lost_delivery_reopen_and_alias(self):
        _, order = self.single()
        original = complete(self.sim, order)
        self.sim = Simulator(self.path, self.backend)
        self.assertEqual(complete(self.sim, order), original)
        report, again = preview(self.sim, "pk(shr(Z))", {"Z": self.keys["A"]}, ["Z.F"], tag="first")
        self.assertEqual(report["uses"], {})
        self.assertEqual(complete(self.sim, again), original)
        self.assertEqual(len(self.backend.calls), 1)
        self.assertEqual(self.sim.counts()[self.a, "F"], 1)
        with self.assertRaises(FileExistsError):
            Simulator.create(self.path, self.backend, {self.a: (4, 1)})
        with self.assertRaises(sqlite3.OperationalError):
            Simulator(self.folder / "absent", self.backend).counts()

    def test_same_length_stale_quote(self):
        for tag in ("first", "second"):
            complete(self.sim, self.single(tag)[1])
        _, old = self.single("old")
        complete(self.sim, self.single("third")[1])
        _, new = self.single("new")
        self.assertEqual(old.witness_bytes, new.witness_bytes)
        with self.assertRaises(StaleQuote):
            complete(self.sim, old)
        complete(self.sim, new)
        self.assertEqual([c[2] for c in self.backend.calls], [0, 1, 2, 3])
        self.assertIsNone(self.single("fifth")[1])

    def test_restore_and_explicit_l_limit(self):
        _, old = self.single()
        self.sim.lose_f_state(self.a)
        with self.assertRaises(StaleQuote):
            complete(self.sim, old)
        self.assertIsNone(self.single()[1])
        for tag in ("first", "second"):
            report, order = preview(self.sim, "pk(shr(A))", self.keys, ["A.F", "A.L"], tag=tag)
            if tag == "first":
                self.assertEqual(report["votes"], "L")
                complete(self.sim, order)
            else:
                self.assertIsNone(order)
        self.assertEqual(self.sim.counts()[self.a, "F"], 0)
        self.assertEqual(self.sim.counts()[self.a, "L"], 1)

    def test_partial_completion_then_replan(self):
        # State changes after preflight, between two independent issuances.
        original = self.backend.sign

        def sign_and_disable_b(pub, digest, counter):
            self.sim.lose_f_state(self.b)
            return original(pub, digest, counter)

        self.backend.sign = sign_and_disable_b
        expr = "multi_a(2,shr(A),shr(B))"
        _, order = preview(self.sim, expr, self.keys, ["A.F", "B.F"], tag="partial")
        with self.assertRaises(StaleQuote):
            complete(self.sim, order)
        self.assertEqual(len(self.backend.calls), 1)
        self.backend.sign = original
        report, updated = preview(self.sim, expr, self.keys, ["A.F", "B.L"], tag="partial")
        self.assertEqual(report["uses"], {"B.L": 1})
        complete(self.sim, updated)
        self.assertEqual([c[2] for c in self.backend.calls], [0, None])
        self.assertEqual(self.sim.counts()[self.b, "F"], 0)

    def test_bad_response_burns_reservation(self):
        _, order = self.single()
        self.backend.sign = lambda *args: bytes(548)
        with self.assertRaises(ValueError):
            complete(self.sim, order)
        self.assertIsNone(self.single()[1])
        self.assertEqual(self.sim.counts()[self.a, "F"], 1)

    def test_process_exit_does_not_rewind(self):
        _, order = self.single()
        child = multiprocessing.get_context("spawn").Process(
            target=crash_after_reservation, args=(self.path, order.arguments[0])
        )
        child.start()
        child.join(timeout=15)
        self.assertEqual(child.exitcode, 41)
        self.sim = Simulator(self.path, self.backend)
        self.assertEqual(self.sim.counts()[self.a, "F"], 1)
        self.assertIsNone(self.single()[1])
        with self.assertRaises(StaleQuote):
            complete(self.sim, order)
        complete(self.sim, self.single("next")[1])
        self.assertEqual([x[2] for x in self.backend.calls], [1])

    def test_two_processes_one_slot(self):
        ctx = multiprocessing.get_context("spawn")
        gate = ctx.Barrier(2)
        children = []
        for i in (1, 2):
            q = self.sim.quote(self.b, "F", bytes([i]) * 32, 0)
            children.append(ctx.Process(target=compete, args=(self.path, q, gate)))
        for child in children:
            child.start()
        for child in children:
            child.join(timeout=15)
        self.assertEqual(sorted(p.exitcode for p in children), [0, 42])
        self.assertEqual(self.sim.counts()[self.b, "F"], 1)
