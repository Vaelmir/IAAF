import os
import tempfile
import unittest

from iaaf.verification.statistical import (
    direction_sign, sample_std, g_directional, accept_noisy, accept_deterministic,
)
from iaaf.verification.manifest import build_manifest, ManifestError
from iaaf.verification.integrity import ArtifactIntegrity
from iaaf.verification.simplicity import SimplicityPolicy
from iaaf.verification.report import ProvisionalReport


class TestStats(unittest.TestCase):
    def test_direction(self):
        self.assertEqual(direction_sign("higher"), 1)
        self.assertEqual(direction_sign("lower"), -1)
        self.assertEqual(g_directional(10, 8, "higher"), 2)
        self.assertEqual(g_directional(8, 10, "lower"), 2)

    def test_sample_std(self):
        self.assertEqual(sample_std([5]), 0.0)
        self.assertAlmostEqual(sample_std([1, 2, 3]), 1.0)

    def test_noisy_accept_higher(self):
        # baseline ~1.0, candidate ~2.0 -> accept
        r = accept_noisy([2.0, 2.1, 1.9], [1.0, 1.1, 0.9], "higher",
                         delta_min=0.5, epsilon0=1e-9)
        self.assertTrue(r["accept"])
        self.assertEqual(r["basis"], "sigma_base")

    def test_noisy_zero_variance_uses_epsilon0(self):
        r = accept_noisy([2.0, 2.0, 2.0], [1.0, 1.0, 1.0], "higher",
                         delta_min=0.5, epsilon0=1e-9)
        self.assertEqual(r["basis"], "epsilon0")
        self.assertTrue(r["accept"])

    def test_delta_min_blocks_tiny(self):
        # gain 0.3 but delta_min 0.5 -> reject
        r = accept_noisy([1.3, 1.3, 1.3], [1.0, 1.0, 1.0], "higher",
                         delta_min=0.5, epsilon0=1e-9)
        self.assertFalse(r["accept"])

    def test_deterministic(self):
        self.assertTrue(accept_deterministic([2.0, 2.0], 1.0, "higher", 0.5)["accept"])
        self.assertFalse(accept_deterministic([2.0, 1.9], 1.0, "higher", 0.5)["accept"])


class TestManifest(unittest.TestCase):
    def test_build_and_hash(self):
        d = tempfile.mkdtemp()
        entry = os.path.join(d, "eval.py")
        open(entry, "w").write("import helper\nprint(helper.x)\n")
        open(os.path.join(d, "helper.py"), "w").write("x=1\n")
        m = build_manifest(entry)
        self.assertIn("eval.py", m.files)
        self.assertIn("helper.py", m.files)
        self.assertTrue(m.bundle_sha256)

    def test_missing_env_fails_closed(self):
        d = tempfile.mkdtemp()
        entry = os.path.join(d, "eval.py")
        open(entry, "w").write("pass\n")
        with self.assertRaises(ManifestError):
            build_manifest(entry, env_allowlist=["IAAF_DEFINITELY_MISSING_XYZ"])


class TestIntegrity(unittest.TestCase):
    def test_verify(self):
        r = ArtifactIntegrity().verify("abc", "abc")
        self.assertTrue(r.ok)
        self.assertEqual(r.scope, "artifact_integrity_only")
        r2 = ArtifactIntegrity().verify("abc", "def")
        self.assertFalse(r2.ok)


class TestSimplicity(unittest.TestCase):
    def test_discard_tiny_complex(self):
        p = SimplicityPolicy(max_added_lines=25, min_meaningful=0.5)
        v = p.evaluate(added_lines=30, added_branches=1, readability_ok=True, gain=0.1)
        self.assertEqual(v.decision, "discard")

    def test_keep_simple(self):
        p = SimplicityPolicy()
        v = p.evaluate(added_lines=5, added_branches=1, readability_ok=True, gain=1.0)
        self.assertEqual(v.decision, "keep")

    def test_human_review(self):
        p = SimplicityPolicy()
        v = p.evaluate(added_lines=5, added_branches=1, readability_ok=False, gain=1.0)
        self.assertEqual(v.decision, "human_review")


class TestReport(unittest.TestCase):
    def test_provisional_disclaimer(self):
        r = ProvisionalReport("r1", "abc", True)
        d = r.to_dict()
        self.assertEqual(d["d2_mode"], "D2-A")
        self.assertIn("No execution isolation", d["disclaimer"])
        self.assertIn("no trusted certification", d["disclaimer"])


if __name__ == "__main__":
    unittest.main()