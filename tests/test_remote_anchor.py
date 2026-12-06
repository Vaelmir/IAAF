import os
import tempfile
import unittest
from pathlib import Path

from iaaf.anchor import ed25519
from iaaf.anchor.base import AnchorError, AnchorUnavailable
from iaaf.anchor.mockserver import MockRemoteServer
from iaaf.anchor.remote import HttpRemoteAnchor, RemoteConfig
from iaaf.anchor.receipt import verify_receipt, Receipt
from iaaf.context.events import EventWriter, recover


def make_events(n=2):
    d = tempfile.mkdtemp()
    p = os.path.join(d, "events.jsonl")
    w = EventWriter(p)
    for i in range(n):
        w.emit("r1", "round_started", {"i": i})
    return recover(p).events


class TestRemoteAnchor(unittest.TestCase):
    def setUp(self):
        self.srv = MockRemoteServer().start()
        self.pk = self.srv.public_key
        self.cfg = RemoteConfig(self.srv.base_url, public_key_hex=self.pk.hex())
        self.anchor = HttpRemoteAnchor(self.cfg)

    def tearDown(self):
        self.srv.stop()

    def test_submit_and_latest(self):
        evs = make_events()
        cp, receipt = self.anchor.submit(evs, 1, "GENESIS", "idem1")
        self.assertEqual(cp.seq, 1)
        self.assertTrue(verify_receipt(receipt, self.pk))
        latest = self.anchor.latest()
        self.assertEqual(latest.hash, cp.hash)

    def test_duplicate_idempotent(self):
        evs = make_events()
        cp1, _ = self.anchor.submit(evs, 1, "GENESIS", "same")
        cp2, _ = self.anchor.submit(evs, 1, "GENESIS", "same")
        self.assertEqual(cp1.seq, cp2.seq)
        self.assertEqual(len(self.srv.state.order), 1)

    def test_conflict_sequence(self):
        evs = make_events()
        self.anchor.submit(evs, 1, "GENESIS", "a")
        with self.assertRaises(AnchorError):
            self.anchor.submit(evs, 3, "GENESIS", "b")  # wrong seq

    def test_outage_then_recovery(self):
        evs = make_events()
        self.srv.stop()
        with self.assertRaises(AnchorUnavailable):
            self.anchor.submit(evs, 1, "GENESIS", "x")
        # recovery: a fresh server accepts from seq 1 again
        srv2 = MockRemoteServer().start()
        try:
            a2 = HttpRemoteAnchor(RemoteConfig(srv2.base_url,
                                               public_key_hex=srv2.public_key.hex()))
            cp, _ = a2.submit(evs, 1, "GENESIS", "y")
            self.assertEqual(cp.seq, 1)
        finally:
            srv2.stop()

    def test_tampered_receipt_detected(self):
        evs = make_events()
        _, receipt = self.anchor.submit(evs, 1, "GENESIS", "t")
        bad = Receipt(**{**receipt.to_dict(), "signature": "00" * 64})
        self.assertFalse(verify_receipt(bad, self.pk))

    def test_rotation_and_revocation(self):
        evs = make_events()
        _, old = self.anchor.submit(evs, 1, "GENESIS", "r1")
        old_pk = self.pk
        self.srv.rotate(bytes(range(1, 33)))  # revoke k1, new key
        new_pk = self.srv.public_key
        # old receipt fails under old key once revoked
        self.assertFalse(verify_receipt(old, old_pk, revoked_key_ids={"k1"}))
        # new key verifies new receipts
        a2 = HttpRemoteAnchor(RemoteConfig(self.srv.base_url,
                                           public_key_hex=new_pk.hex()))
        _, new = a2.submit(make_events(), 2, self.srv.state.checkpoints[1]["hash"], "r2")
        self.assertTrue(verify_receipt(new, new_pk))

    def test_client_holds_only_public_key(self):
        # client never has the private seed
        self.assertIsNone(os.environ.get("IAAF_ANCHOR_PRIVATE_SEED"))
        self.assertNotEqual(self.pk, bytes(range(32)))


if __name__ == "__main__":
    unittest.main()