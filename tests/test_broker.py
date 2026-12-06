import os
import tempfile
import unittest
from pathlib import Path

from iaaf.trust import broker


class TestBroker(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        Path(self.d, "target.py").write_text("def metric():\n    return 2.0\n")
        Path(self.d, "eval.py").write_text("import target\nprint('metric:', target.metric())\n")
        self.seed = bytes(range(32))

    def test_evaluate_and_sign_verify(self):
        res = broker.evaluate({"request_id": "r1", "worktree": self.d,
                               "eval_entry": "eval.py"}, allowed_root=self.d)
        self.assertTrue(res.ok)
        self.assertEqual(res.metric, 2.0)
        bundle = broker.sign_result(res, self.seed)
        from iaaf.anchor import ed25519
        self.assertTrue(broker.verify_result(bundle, ed25519.publickey(self.seed)))

    def test_tampered_result_rejected(self):
        res = broker.evaluate({"request_id": "r1", "worktree": self.d,
                               "eval_entry": "eval.py"}, allowed_root=self.d)
        bundle = broker.sign_result(res, self.seed)
        bundle["result"]["metric"] = 999
        from iaaf.anchor import ed25519
        self.assertFalse(broker.verify_result(bundle, ed25519.publickey(self.seed)))

    def test_missing_field_fails_closed(self):
        with self.assertRaises(ValueError):
            broker.evaluate({"worktree": self.d, "eval_entry": "eval.py"}, allowed_root=self.d)

    def test_no_metric_fails(self):
        Path(self.d, "bad.py").write_text("print('no metric')\n")
        res = broker.evaluate({"request_id": "r2", "worktree": self.d,
                               "eval_entry": "bad.py"}, allowed_root=self.d)
        self.assertFalse(res.ok)

    def test_unauthorized_path_rejected(self):
        with self.assertRaises(ValueError):
            broker.evaluate({"request_id": "r3", "worktree": r"D:\IAAF",
                             "eval_entry": "eval.py"})


if __name__ == "__main__":
    unittest.main()