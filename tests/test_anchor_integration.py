import json
import os
import tempfile
import unittest
from pathlib import Path

from iaaf.anchor.local_mock import LocalMockAnchor
from iaaf.anchor.mode import AnchorMode
from iaaf.anchor.receipt import sign_receipt, verify_receipt, load_public_key
from iaaf.anchor.remote import HttpRemoteAnchor, RemoteConfig
from iaaf.anchor.base import AnchorUnavailable, AnchorError
from iaaf.orchestrator import Config, Orchestrator, AnchorHalt
from iaaf.context.events import EventWriter
import subprocess


def make_repo():
    d = tempfile.mkdtemp()
    def g(*a): return subprocess.run(["git", "-C", d, *a], capture_output=True, text=True)
    g("init", "-q"); g("config", "user.email", "a@b.c"); g("config", "user.name", "t")
    Path(d, "target.py").write_text("def metric():\n    return 1.0\n")
    Path(d, "eval.py").write_text("import target\nprint('metric:', target.metric())\n")
    g("add", "-A"); g("commit", "-qm", "base")
    return d


def cfg(repo, **kw):
    base = dict(repo=Path(repo), rounds=1, workdir_root=Path(tempfile.mkdtemp()))
    base.update(kw)
    return Config(**base)


class TestReceipt(unittest.TestCase):
    def test_sign_verify(self):
        seed = bytes(range(32))
        from iaaf.anchor import ed25519
        pk = ed25519.publickey(seed)
        r = sign_receipt(seed, "a", 1, "h", "GENESIS", key_id="k1")
        self.assertTrue(verify_receipt(r, pk))
        r.signature = "00" * 64
        self.assertFalse(verify_receipt(r, pk))

    def test_load_public_key_absent(self):
        self.assertIsNone(load_public_key("IAAF_NOPE_XYZ"))


class TestOrchestratorAnchor(unittest.TestCase):
    def test_disabled_is_unanchored(self):
        repo = make_repo()
        r = Orchestrator(cfg(repo)).run()
        self.assertTrue(r["rounds"][0]["decision"] in ("keep", "discard"))

    def test_mock_anchor_receipts(self):
        repo = make_repo()
        anchor = LocalMockAnchor(Path(repo, ".iaaf", "anchor"))
        r = Orchestrator(cfg(repo, anchor_mode=int(AnchorMode.MOCK),
                             anchor=anchor)).run()
        receipts = Path(repo, ".iaaf", "receipts.jsonl").read_text().splitlines()
        self.assertEqual(len(receipts), 1)
        rec = json.loads(receipts[0])
        self.assertTrue(rec["is_mock"])

    def test_external_required_no_endpoint_fails_closed(self):
        repo = make_repo()
        anchor = HttpRemoteAnchor(None)  # unconfigured
        with self.assertRaises(RuntimeError):
            Orchestrator(cfg(repo, anchor_mode=int(AnchorMode.EXTERNAL_REQUIRED),
                             anchor=anchor)).run()

    def test_external_required_unreachable_fails_closed(self):
        repo = make_repo()
        anchor = HttpRemoteAnchor(RemoteConfig("http://127.0.0.1:1", timeout_s=2))
        with self.assertRaises(AnchorHalt):
            Orchestrator(cfg(repo, anchor_mode=int(AnchorMode.EXTERNAL_REQUIRED),
                             anchor=anchor)).run()

    def test_no_silent_fallback_to_mock(self):
        # EXTERNAL_REQUIRED with a mock anchor must still fail closed (no downgrade)
        repo = make_repo()
        anchor = LocalMockAnchor(tempfile.mkdtemp())
        # mock anchor.submit(events) signature differs from remote; force error path
        with self.assertRaises(AnchorHalt):
            Orchestrator(cfg(repo, anchor_mode=int(AnchorMode.EXTERNAL_REQUIRED),
                             anchor=anchor)).run()


class TestHttpRemoteProtocol(unittest.TestCase):
    def test_unconfigured_identity_raises(self):
        with self.assertRaises(AnchorUnavailable):
            HttpRemoteAnchor(None).identity()


if __name__ == "__main__":
    unittest.main()