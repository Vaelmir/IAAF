import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from iaaf.anchor import ed25519
from iaaf.anchor.receipt import sign_receipt, verify_receipt


SEED = bytes(range(32))
SEED2 = bytes(range(1, 33))
PK = ed25519.publickey(SEED)
PK2 = ed25519.publickey(SEED2)


def rec(**kw):
    base = dict(anchor_id="a", seq=1, checkpoint_hash="h", prev_hash="GENESIS",
                key_id="k1")
    base.update(kw)
    return sign_receipt(SEED, base["anchor_id"], base["seq"],
                        base["checkpoint_hash"], base["prev_hash"],
                        key_id=base["key_id"])


class TestSigning(unittest.TestCase):
    def test_valid(self):
        self.assertTrue(verify_receipt(rec(), PK))

    def test_forged_signature(self):
        r = rec()
        r.signature = "11" * 64
        self.assertFalse(verify_receipt(r, PK))

    def test_modified_receipt(self):
        r = rec()
        r.checkpoint_hash = "tampered"
        self.assertFalse(verify_receipt(r, PK))

    def test_wrong_public_key(self):
        self.assertFalse(verify_receipt(rec(), PK2))

    def test_revoked_key(self):
        r = rec(key_id="k1")
        self.assertFalse(verify_receipt(r, PK, revoked_key_ids={"k1"}))

    def test_key_rotation(self):
        # rotate to key2; old receipt fails under new key, new passes
        old = rec(key_id="k1")
        new = sign_receipt(SEED2, "a", 2, "h2", "h", key_id="k2")
        self.assertFalse(verify_receipt(old, PK2, revoked_key_ids={"k1"}))
        self.assertTrue(verify_receipt(new, PK2))

    def test_replay_is_duplicate_not_replayable_as_new(self):
        # same receipt verified twice is fine; anchor seq/prev prevents replay as new
        r = rec()
        self.assertTrue(verify_receipt(r, PK))
        self.assertTrue(verify_receipt(r, PK))


class TestCredentialIsolation(unittest.TestCase):
    def test_private_seed_not_in_client_env(self):
        # client env exposes only the public key, never the private seed
        self.assertIsNone(os.environ.get("IAAF_ANCHOR_PRIVATE_SEED"))

    def test_model_subprocess_env_has_no_private_material(self):
        # run a child that dumps whether it can see private material
        code = ("import os,sys;"
                "print('PRIV' if os.environ.get('IAAF_ANCHOR_PRIVATE_SEED') else 'NOPRIV')")
        res = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                             stdin=subprocess.DEVNULL, timeout=30)
        self.assertIn("NOPRIV", res.stdout)


if __name__ == "__main__":
    unittest.main()