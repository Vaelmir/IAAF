import unittest

from iaaf.policy.charter import Charter
from iaaf.policy.budget import BudgetLedger
from iaaf.policy.authorization import AuthorizationPolicy
from iaaf.policy.interrupt import InterruptSupervisor


class TestCharter(unittest.TestCase):
    def test_sign(self):
        self.assertEqual(Charter("g", "t", "higher", 0.1).sign, 1)
        self.assertEqual(Charter("g", "t", "lower", 0.1).sign, -1)

    def test_invalid_direction(self):
        with self.assertRaises(ValueError):
            Charter("g", "t", "sideways", 0.1)

    def test_disclosures_present(self):
        c = Charter("g", "t", "higher", 0.1)
        self.assertTrue(any("provisional" in d for d in c.disclosures))


class TestBudget(unittest.TestCase):
    def test_exhaustion(self):
        b = BudgetLedger(rounds_cap=2)
        b.record_round(1.0, 1.0)
        self.assertFalse(b.exhausted())
        b.record_round(1.0, 1.0)
        self.assertTrue(b.exhausted())
        self.assertEqual(b.rounds_remaining, 0)

    def test_hard_vs_estimate(self):
        b = BudgetLedger(rounds_cap=5)
        b.record_round(1.0, 1.0, tokens=100, cost=0.5)
        self.assertEqual(b.tokens_estimate, 100)
        self.assertEqual(b.rounds_used, 1)  # hard
        self.assertFalse(b.hard_limit_reached())


class TestAuthorization(unittest.TestCase):
    def test_auto_and_owner(self):
        p = AuthorizationPolicy(owner_token="secret")
        self.assertTrue(p.authorize("edit_target"))
        self.assertFalse(p.authorize("delivery"))
        self.assertTrue(p.authorize("delivery", token="secret"))
        self.assertFalse(p.authorize("delivery", token="wrong"))


class TestInterrupt(unittest.TestCase):
    def test_cooperative(self):
        import tempfile, os
        d = tempfile.mkdtemp()
        s = InterruptSupervisor(os.path.join(d, "STOP"))
        self.assertFalse(s.is_stop_requested())
        s.request_stop()
        self.assertTrue(s.is_stop_requested())
        self.assertFalse(s.clear("x", "secret"))
        self.assertTrue(s.clear("secret", "secret"))
        self.assertFalse(s.is_stop_requested())


if __name__ == "__main__":
    unittest.main()