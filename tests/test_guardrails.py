import math
import sys
import unittest

from iaaf.verification.guardrails import Guardrail, MAX_FLOAT

MIN_NORMAL = sys.float_info.min
SUBNORMAL = 5e-324


class TestGuardrails(unittest.TestCase):
    def test_nan_inf(self):
        g = Guardrail(domain=(0.0, 100.0))
        self.assertFalse(g.validate(float("nan"))[0])
        self.assertFalse(g.validate(float("inf"))[0])
        self.assertFalse(g.validate(float("-inf"))[0])

    def test_saturated_max_min(self):
        g = Guardrail(domain=(0.0, 1e308))
        self.assertFalse(g.validate(MAX_FLOAT)[0])
        self.assertFalse(g.validate(-MAX_FLOAT)[0])

    def test_min_normal_and_subnormal_allowed(self):
        g = Guardrail(domain=(0.0, 1e308))
        self.assertTrue(g.validate(MIN_NORMAL)[0])
        self.assertTrue(g.validate(SUBNORMAL)[0])

    def test_huge_exponent_overflow(self):
        g = Guardrail(domain=(0.0, 1e308))
        self.assertFalse(g.validate(1e309)[0])  # -> inf
        self.assertTrue(g.validate(1e300)[0])

    def test_type_confusion(self):
        g = Guardrail(domain=(0.0, 100.0))
        self.assertFalse(g.validate("10")[0])
        self.assertFalse(g.validate(True)[0])
        self.assertFalse(g.validate(None)[0])

    def test_boundary_values(self):
        g = Guardrail(domain=(0.0, 100.0))
        self.assertTrue(g.validate(0.0)[0])
        self.assertTrue(g.validate(100.0)[0])
        self.assertFalse(g.validate(-0.0001)[0])
        self.assertFalse(g.validate(100.0001)[0])

    def test_malformed(self):
        g = Guardrail(domain=(0.0, 100.0))
        self.assertFalse(g.validate(object())[0])

    def test_saturation_vs_domain(self):
        # max float rejected as saturated even if domain would allow
        g = Guardrail(domain=(0.0, 1e308))
        self.assertFalse(g.validate(MAX_FLOAT)[0])

    def test_goal_metric_mismatch_secondary(self):
        g = Guardrail(domain=(0.0, 100.0), secondary=("cost", 0.0, 10.0))
        self.assertFalse(g.validate(50.0, None)[0])       # missing secondary
        self.assertFalse(g.validate(50.0, 11.0)[0])       # secondary out of range
        self.assertTrue(g.validate(50.0, 5.0)[0])

    def test_underdefined_fails_closed(self):
        g = Guardrail(domain=None, require_domain=True)
        self.assertFalse(g.validate(1.0)[0])
        g2 = Guardrail(domain=None, require_domain=False)
        self.assertTrue(g2.validate(1.0)[0])


if __name__ == "__main__":
    unittest.main()