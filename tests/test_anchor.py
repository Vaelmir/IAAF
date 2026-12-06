import json
import os
import tempfile
import unittest
from pathlib import Path

from iaaf.anchor.local_mock import LocalMockAnchor
from iaaf.anchor.base import AnchorCheckpoint, AnchorError, AnchorUnavailable, compute_hash
from iaaf.anchor.verifier import verify_events, verify_checkpoint, assert_continuity
from iaaf.context.events import EventWriter, recover


def make_events(n=3):
    d = tempfile.mkdtemp()
    p = os.path.join(d, "events.jsonl")
    w = EventWriter(p)
    for i in range(n):
        w.emit("r1", "round_started" if i == 0 else "evaluation_started",
               {"i": i})
    return recover(p).events


class TestAnchor(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.anchor = LocalMockAnchor(self.dir)

    def test_submit_and_verify(self):
        evs = make_events()
        cp = self.anchor.submit(evs)
        self.assertEqual(cp.seq, 1)
        self.assertEqual(cp.prev_hash, "GENESIS")
        self.assertTrue(verify_checkpoint(cp))
        self.assertTrue(verify_events(cp, evs))
        self.assertEqual(self.anchor.latest().hash, cp.hash)

    def test_chain_continuity(self):
        evs = make_events()
        cp1 = self.anchor.submit(evs)
        cp2 = self.anchor.submit(evs)
        self.assertEqual(cp2.seq, 2)
        self.assertEqual(cp2.prev_hash, cp1.hash)
        assert_continuity(cp2, cp1)  # no raise

    def test_modified_detected(self):
        evs = make_events()
        cp = self.anchor.submit(evs)
        evs[1].data["i"] = 999
        self.assertFalse(verify_events(cp, evs))

    def test_deleted_detected(self):
        evs = make_events()
        cp = self.anchor.submit(evs)
        self.assertFalse(verify_events(cp, evs[:-1]))

    def test_reordered_detected(self):
        evs = make_events()
        cp = self.anchor.submit(evs)
        self.assertFalse(verify_events(cp, list(reversed(evs))))

    def test_interrupted_tail_fails_closed(self):
        evs = make_events()
        self.anchor.submit(evs)
        with self.anchor.path.open("a", encoding="utf-8") as fh:
            fh.write('{"anchor_id": "mock-anchor", "seq": 2')  # partial
        with self.assertRaises(AnchorUnavailable):
            self.anchor.latest()

    def test_missing_checkpoint_unavailable(self):
        empty = LocalMockAnchor(tempfile.mkdtemp())
        with self.assertRaises(AnchorUnavailable):
            empty.latest()

    def test_conflicting_sequence_fails_closed(self):
        evs = make_events()
        cp1 = self.anchor.submit(evs)
        # craft a conflicting seq-1 checkpoint with a different hash
        ts = cp1.ts
        bad = AnchorCheckpoint(
            anchor_id=self.anchor.anchor_id, seq=1, ts=ts,
            event_count=cp1.event_count, first_event_id=cp1.first_event_id,
            last_event_id=cp1.last_event_id, events_hash="deadbeef",
            prev_hash="GENESIS",
            hash=compute_hash(self.anchor.anchor_id, 1, ts, "deadbeef", "GENESIS"),
            is_mock=True,
        )
        with self.assertRaises(AnchorError):
            assert_continuity(bad, cp1)  # seq not prev+1 and prev_hash mismatch

    def test_sequence_gap_fails_closed(self):
        evs = make_events()
        cp1 = self.anchor.submit(evs)
        cp3 = self.anchor.submit(evs)
        cp3.seq = 3
        with self.assertRaises(AnchorError):
            assert_continuity(cp3, cp1)

    def test_cli_anchor_submit_verify(self):
        from iaaf import cli
        repo = tempfile.mkdtemp()
        w = EventWriter(Path(repo, ".iaaf", "events.jsonl"))
        w.emit("r1", "round_started", {})
        adir = tempfile.mkdtemp()
        self.assertEqual(cli.main(["anchor", "--repo", repo,
                                   "--anchor-dir", adir, "submit"]), 0)
        self.assertEqual(cli.main(["anchor", "--repo", repo,
                                   "--anchor-dir", adir, "verify"]), 0)


if __name__ == "__main__":
    unittest.main()