import subprocess
import sys
import unittest

from iaaf.anchor import ed25519, ed25519_ref
from iaaf.anchor.rfc8032_vectors import VECTORS


class TestVectors(unittest.TestCase):
    def test_all_rfc8032_7_1_vectors(self):
        self.assertEqual(len(VECTORS), 5)
        for name, sk_h, pk_h, msg_h, sig_h in VECTORS:
            seed = bytes.fromhex(sk_h)
            pk = ed25519.publickey(seed)
            self.assertEqual(pk.hex(), pk_h, msg=name)
            sig = ed25519.sign(seed, bytes.fromhex(msg_h))
            self.assertEqual(sig.hex(), sig_h, msg=name)
            self.assertTrue(ed25519.verify(pk, sig, bytes.fromhex(msg_h)), msg=name)
            # reference implementation agrees and cross-verifies
            self.assertEqual(ed25519_ref.sign(seed, bytes.fromhex(msg_h)).hex(), sig_h, msg=name)
            self.assertTrue(ed25519_ref.verify(pk, sig, bytes.fromhex(msg_h)), msg=name)

    def test_tampered_inputs_fail(self):
        for name, sk_h, pk_h, msg_h, sig_h in VECTORS:
            seed = bytes.fromhex(sk_h)
            pk = ed25519.publickey(seed)
            sig = ed25519.sign(seed, bytes.fromhex(msg_h))
            bad = bytearray(sig)
            bad[0] ^= 1
            self.assertFalse(ed25519.verify(pk, bytes(bad), bytes.fromhex(msg_h)), msg=name)
            self.assertFalse(ed25519.verify(pk, sig, b"tampered"), msg=name)

    def test_malformed(self):
        seed = bytes(range(32))
        pk = ed25519.publickey(seed)
        self.assertFalse(ed25519.verify(pk, b"\x00" * 63, b"m"))
        self.assertFalse(ed25519.verify(b"\x00" * 31, b"\x00" * 64, b"m"))
        self.assertFalse(ed25519.verify(pk, b"\x00" * 64, b"m"))

    def test_production_never_imports_reference(self):
        code = ("import sys, iaaf.anchor.ed25519; "
                "print('REF' if 'iaaf.anchor.ed25519_ref' in sys.modules else 'NOREF')")
        res = subprocess.run([sys.executable, "-c", code], capture_output=True,
                             text=True, stdin=subprocess.DEVNULL, timeout=60)
        self.assertIn("NOREF", res.stdout)


if __name__ == "__main__":
    unittest.main()