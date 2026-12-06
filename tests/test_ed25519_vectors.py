import unittest

from iaaf.anchor import ed25519, ed25519_ref

# RFC 8032 section 7.1 test vector (TEST 1).
VECTORS = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
]


class TestVectors(unittest.TestCase):
    def test_rfc_vectors(self):
        for seed_h, pk_h, msg_h, sig_h in VECTORS:
            seed = bytes.fromhex(seed_h)
            pk = ed25519.publickey(seed)
            self.assertEqual(pk.hex(), pk_h)
            sig = ed25519.sign(seed, bytes.fromhex(msg_h))
            self.assertEqual(sig.hex(), sig_h)
            self.assertTrue(ed25519.verify(pk, sig, bytes.fromhex(msg_h)))

    def test_interop_library_and_reference(self):
        seed = bytes(range(32))
        msg = b"interop"
        lib_sig = ed25519.sign(seed, msg)
        ref_sig = ed25519_ref.sign(seed, msg)
        # both implementations agree byte-for-byte and cross-verify
        self.assertEqual(lib_sig, ref_sig)
        self.assertTrue(ed25519.verify(ed25519.publickey(seed), ref_sig, msg))
        self.assertTrue(ed25519_ref.verify(ed25519.publickey(seed), lib_sig, msg))

    def test_malformed_and_invalid(self):
        seed = bytes(range(32))
        pk = ed25519.publickey(seed)
        self.assertFalse(ed25519.verify(pk, b"\x00" * 63, b"m"))      # short sig
        self.assertFalse(ed25519.verify(b"\x00" * 31, b"\x00" * 64, b"m"))  # bad pk len
        self.assertFalse(ed25519.verify(pk, ed25519.sign(seed, b"a"), b"b"))  # wrong msg


if __name__ == "__main__":
    unittest.main()