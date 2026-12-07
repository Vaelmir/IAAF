"""Integration tests (Phase 3.7): ten end-to-end scenarios.

Each scenario composes real components (git repos, worktrees, events,
verification) rather than mocks.
"""

import os
import subprocess
import sys
import tempfile
import unittest

from iaaf.policy.charter import Charter
from iaaf.policy.budget import BudgetLedger
from iaaf.policy.interrupt import InterruptSupervisor
from iaaf.context.events import EventWriter, recover
from iaaf.execution.worktree import WorktreeManager, ExperimentId
from iaaf.execution.scope import ScopeValidator
from iaaf.execution.merge import AtomicMerge, MergeError
from iaaf.verification.manifest import build_manifest
from iaaf.verification.integrity import ArtifactIntegrity
from iaaf.verification.statistical import accept_noisy, accept_deterministic
from iaaf.verification.simplicity import SimplicityPolicy
from iaaf.verification.report import ProvisionalReport
from iaaf.runtime import run_with_timeout


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True)


def default_branch(repo):
    out = git(repo, "branch").stdout
    return "main" if "main" in out else "master"


def make_repo(with_eval=True):
    d = tempfile.mkdtemp()
    git(d, "init", "-q")
    git(d, "config", "user.email", "a@b.c")
    git(d, "config", "user.name", "t")
    open(os.path.join(d, "target.py"), "w").write("def metric():\n    return 1.0\n")
    if with_eval:
        open(os.path.join(d, "eval.py"), "w").write(
            "import target\nprint('metric:', target.metric())\n")
    git(d, "add", "-A")
    git(d, "commit", "-qm", "base")
    return d


class TestIntegration(unittest.TestCase):
    def test_1_successful_improvement(self):
        repo = make_repo()
        base = git(repo, "rev-parse", "HEAD").stdout.strip()
        exp = ExperimentId.create("t")
        wt = WorktreeManager(repo).create(exp, base, os.path.join(tempfile.mkdtemp(), "wt"))
        open(os.path.join(wt, "target.py"), "w").write("def metric():\n    return 2.0\n")
        git(wt, "commit", "-aqm", "improve")
        exp_ref = git(wt, "rev-parse", "HEAD").stdout.strip()
        res = accept_noisy([2.0, 2.1, 1.9], [1.0, 1.1, 0.9], "higher", 0.5, 1e-9)
        self.assertTrue(res["accept"])
        AtomicMerge(repo).merge(f"refs/heads/{default_branch(repo)}", exp_ref, base, "keep")
        WorktreeManager(repo).remove(wt)
        self.assertEqual(git(repo, "rev-parse", "HEAD").stdout.strip(), exp_ref)

    def test_2_failed_experiment_rollback(self):
        repo = make_repo()
        exp = ExperimentId.create("t")
        wt = WorktreeManager(repo).create(exp, "HEAD", os.path.join(tempfile.mkdtemp(), "wt"))
        open(os.path.join(wt, "target.py"), "w").write("def metric():\n    return 0.5\n")
        git(wt, "commit", "-aqm", "worse")
        # discard: remove worktree + delete branch, base untouched
        WorktreeManager(repo).remove(wt)
        WorktreeManager(repo).delete_branch(exp)
        self.assertEqual(len(git(repo, "rev-parse", "HEAD").stdout.strip()), 40)

    def test_3_evaluator_modification_detection(self):
        repo = make_repo()
        m1 = build_manifest(os.path.join(repo, "eval.py"))
        open(os.path.join(repo, "eval.py"), "w").write("print('metric:', 999)\n")
        m2 = build_manifest(os.path.join(repo, "eval.py"))
        ok = ArtifactIntegrity().verify(m2.bundle_sha256, m1.bundle_sha256).ok
        self.assertFalse(ok)

    def test_4_budget_exhaustion(self):
        b = BudgetLedger(rounds_cap=3)
        for _ in range(3):
            b.record_round(1.0, 1.0)
        self.assertTrue(b.exhausted())
        self.assertTrue(b.hard_limit_reached())

    def test_5_interrupt_handling(self):
        sup = InterruptSupervisor(os.path.join(tempfile.mkdtemp(), "STOP"))
        self.assertFalse(sup.is_stop_requested())
        sup.request_stop()
        self.assertTrue(sup.is_stop_requested())

    def test_6_process_crash_recovery(self):
        p = os.path.join(tempfile.mkdtemp(), "events.jsonl")
        w = EventWriter(p)
        w.emit("r1", "round_started")
        w.emit("r1", "evaluation_started")
        res = recover(p)
        self.assertEqual(len(res.synthesized), 1)
        self.assertEqual(res.synthesized[0].type, "round_interrupted")

    def test_7_merge_race(self):
        repo = make_repo()
        base = git(repo, "rev-parse", "HEAD").stdout.strip()
        git(repo, "checkout", "-qb", "exp")
        open(os.path.join(repo, "target.py"), "w").write("def metric():\n    return 3.0\n")
        git(repo, "commit", "-aqm", "improve")
        exp = git(repo, "rev-parse", "HEAD").stdout.strip()
        git(repo, "checkout", "-q", default_branch(repo))
        open(os.path.join(repo, "other.txt"), "w").write("x\n")
        git(repo, "add", "-A"); git(repo, "commit", "-qm", "external")
        with self.assertRaises(MergeError):
            AtomicMerge(repo).merge(f"refs/heads/{default_branch(repo)}", exp, base, "x")

    def test_8_noisy_metric(self):
        r = accept_noisy([2.0, 2.2, 1.8], [1.0, 1.1, 0.9], "higher", 0.5, 1e-9)
        self.assertTrue(r["accept"])
        r2 = accept_noisy([1.05, 0.95, 1.0], [1.0, 1.0, 1.0], "higher", 0.5, 1e-9)
        self.assertFalse(r2["accept"])

    def test_9_deterministic_metric(self):
        self.assertTrue(accept_deterministic([2.0, 2.0], 1.0, "higher", 0.5)["accept"])
        self.assertFalse(accept_deterministic([2.0, 1.0], 1.0, "higher", 0.5)["accept"])

    def test_10_scope_violation(self):
        repo = make_repo()
        base = git(repo, "rev-parse", "HEAD").stdout.strip()
        git(repo, "checkout", "-qb", "exp")
        open(os.path.join(repo, "eval.py"), "w").write("tamper\n")
        git(repo, "commit", "-aqm", "tamper")
        exp = git(repo, "rev-parse", "HEAD").stdout.strip()
        res = ScopeValidator(["target.*"]).check_diff(repo, base, exp)
        self.assertFalse(res.ok)

    def test_11_timeout_kills_process_tree(self):
        # child sleeps longer than timeout; must be killed and reported timed_out
        res = run_with_timeout([sys.executable, "-c", "import time; time.sleep(30)"],
                               timeout_s=1)
        self.assertTrue(res.timed_out)


if __name__ == "__main__":
    unittest.main()