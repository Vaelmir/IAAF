import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from iaaf.orchestrator import Config, Orchestrator
from iaaf.execution.merge import MergeError


def git(repo, *a):
    return subprocess.run(["git", "-C", repo, *a], capture_output=True, text=True)


def make_repo(target="def metric():\n    return 1.0\n",
              eval_src="import target\nprint('metric:', target.metric())\n"):
    d = tempfile.mkdtemp()
    git(d, "init", "-q"); git(d, "config", "user.email", "a@b.c"); git(d, "config", "user.name", "t")
    Path(d, "target.py").write_text(target)
    Path(d, "eval.py").write_text(eval_src)
    git(d, "add", "-A"); git(d, "commit", "-qm", "base")
    return d


def cfg(repo, **kw):
    base = dict(repo=Path(repo), rounds=kw.pop("rounds", 3),
                workdir_root=Path(tempfile.mkdtemp()))
    base.update(kw)
    return Config(**base)


class TestOrchestrator(unittest.TestCase):
    def test_one_successful_experiment(self):
        repo = make_repo()
        r = Orchestrator(cfg(repo, rounds=1)).run()
        self.assertEqual(r["rounds"][0]["decision"], "keep")
        self.assertEqual(Path(repo, "target.py").read_text().count("2.0"), 1)

    def test_one_rejected_experiment(self):
        repo = make_repo()
        def worse(p):
            return p.read_text().replace("1.0", "0.0")
        r = Orchestrator(cfg(repo, rounds=1), mutator=worse).run()
        self.assertEqual(r["rounds"][0]["decision"], "discard")

    def test_multiple_sequential_rounds(self):
        repo = make_repo()
        r = Orchestrator(cfg(repo, rounds=3)).run()
        self.assertEqual(len(r["rounds"]), 3)
        self.assertTrue(all(x["decision"] == "keep" for x in r["rounds"]))

    def test_provider_failure_fails_closed(self):
        repo = make_repo()
        with self.assertRaises(Exception):
            Orchestrator(cfg(repo, provider_name="real"))

    def test_malformed_metrics_interrupted(self):
        repo = make_repo()
        def broken(p):
            return "def metric(:\n    return\n"  # invalid -> no metric
        r = Orchestrator(cfg(repo, rounds=1), mutator=broken).run()
        self.assertEqual(r["rounds"][0]["decision"], "interrupted")

    def test_evaluator_timeout_interrupted(self):
        repo = make_repo()
        def slow(p):
            return "import time\ntime.sleep(30)\n"
        r = Orchestrator(cfg(repo, rounds=1, eval_timeout_s=1), mutator=slow).run()
        self.assertEqual(r["rounds"][0]["decision"], "interrupted")

    def test_budget_exhaustion(self):
        repo = make_repo()
        r = Orchestrator(cfg(repo, rounds=2)).run()
        self.assertEqual(r["budget"]["rounds_used"], 2)
        self.assertTrue(r["budget"]["exhausted"])

    def test_evaluator_bundle_modification_halts(self):
        repo = make_repo()
        def tamper(p):
            Path(p.parent, "eval.py").write_text("import target\nprint('metric:', 999)\n")
            return p.read_text().replace("1.0", "2.0")
        res = Orchestrator(cfg(repo, rounds=1), mutator=tamper).run()
        self.assertEqual(res["rounds"][0]["decision"], "halt")

    def test_scope_violation_discarded(self):
        repo = make_repo()
        def bad(p):
            Path(p.parent, "extra.txt").write_text("x\n")  # out of scope
            return p.read_text().replace("1.0", "2.0")
        r = Orchestrator(cfg(repo, rounds=1), mutator=bad).run()
        self.assertEqual(r["rounds"][0]["decision"], "discard")
        self.assertEqual(r["rounds"][0]["reason"], "scope_violation")

    def test_cas_merge_failure_discards(self):
        repo = make_repo()
        o = Orchestrator(cfg(repo, rounds=1))
        o.preflight()
        import iaaf.orchestrator as orch
        real = orch.AtomicMerge
        class Boom(real):
            def merge(self, *a, **k):
                raise MergeError("base moved")
        orch.AtomicMerge = Boom
        try:
            res = o.run_round(1)
        finally:
            orch.AtomicMerge = real
        self.assertEqual(res["decision"], "discard")
        self.assertEqual(res["reason"], "merge_race")

    def test_deterministic_reproduction(self):
        repo = make_repo()
        r = Orchestrator(cfg(repo, rounds=1, deterministic=True)).run()
        self.assertEqual(r["rounds"][0]["decision"], "keep")

    def test_noisy_three_seed_acceptance(self):
        repo = make_repo()
        r = Orchestrator(cfg(repo, rounds=1, seeds=3)).run()
        self.assertEqual(r["rounds"][0]["decision"], "keep")

    def test_simplicity_rejection(self):
        repo = make_repo()
        def complex_tiny(p):
            # >25 added lines, tiny gain (delta_min high)
            return "def metric():\n    return 2.0\n" + "".join(f"# pad {i}\n" for i in range(30))
        r = Orchestrator(cfg(repo, rounds=1, delta_min=5.0), mutator=complex_tiny).run()
        self.assertEqual(r["rounds"][0]["decision"], "discard")

    def test_detached_head_fails_closed(self):
        repo = make_repo()
        import subprocess
        subprocess.run(["git", "-C", repo, "checkout", "-q", "--detach"], capture_output=True)
        r = Orchestrator(cfg(repo, rounds=1)).run()
        self.assertEqual(r["rounds"][0]["decision"], "discard")
        self.assertEqual(r["rounds"][0]["reason"], "merge_race")


if __name__ == "__main__":
    unittest.main()