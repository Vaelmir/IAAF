import json
import os
import tempfile
import unittest

from iaaf.context.events import EventWriter, recover
from iaaf.context.icm import ICMContext
from iaaf.context.hypothesis import Hypothesis
from iaaf.context.handoff import build_handoff
from iaaf.context.views import results_tsv, summary


class TestEvents(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.path = os.path.join(self.d, "events.jsonl")

    def test_durable_append(self):
        w = EventWriter(self.path)
        w.emit("r1", "round_started")
        w.emit("r1", "round_completed", {"commit": "abc", "metric": 1.0,
                                         "sec": "1ms", "status": "keep",
                                         "description": "base"})
        res = recover(self.path)
        self.assertEqual(len(res.events), 2)
        self.assertFalse(res.truncated)

    def test_crash_recovery_synthesizes_interrupted(self):
        w = EventWriter(self.path)
        w.emit("r1", "round_started")
        w.emit("r1", "evaluation_started")
        # no terminal -> recovery synthesizes round_interrupted (idempotent)
        res1 = recover(self.path)
        res2 = recover(self.path)
        self.assertEqual(len(res1.synthesized), 1)
        self.assertEqual(res1.synthesized[0].type, "round_interrupted")
        self.assertEqual(len(res2.synthesized), 1)  # idempotent, not duplicated in file

    def test_partial_trailing_record(self):
        w = EventWriter(self.path)
        w.emit("r1", "round_started")
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write('{"event_id": "x", "round')  # incomplete
        res = recover(self.path)
        self.assertTrue(res.truncated)


class TestICM(unittest.TestCase):
    def test_levels(self):
        c = ICMContext("g")
        c.add_evidence("VERIFIED", "claim", "src")
        with self.assertRaises(ValueError):
            c.add_evidence("MAYBE", "x", "y")
        self.assertEqual(c.to_dict()["evidence"][0]["level"], "VERIFIED")


class TestHandoff(unittest.TestCase):
    def test_15_lines(self):
        h = build_handoff("abc", ["d1"], ["n1"], 3)
        self.assertLessEqual(len(h.splitlines()), 15)
        self.assertIn("best_commit: abc", h)


class TestViews(unittest.TestCase):
    def test_results_tsv(self):
        p = os.path.join(tempfile.mkdtemp(), "events.jsonl")
        w = EventWriter(p)
        w.emit("r1", "round_completed", {"commit": "a", "metric": 1.0,
                                         "sec": "1ms", "status": "keep",
                                         "description": "base"})
        tsv = results_tsv(p)
        self.assertIn("commit\tmetric", tsv)
        self.assertIn("a\t1.0", tsv)
        s = summary(p)
        self.assertEqual(s["counts"]["round_completed"], 1)


if __name__ == "__main__":
    unittest.main()