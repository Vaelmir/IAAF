import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from iaaf.execution.merge import AtomicMerge, MergeError, sync_working_tree
from iaaf.execution.worktree import WorktreeManager, ExperimentId


def mkrepo():
    d = tempfile.mkdtemp()
    def g(*a): return subprocess.run(["git", "-C", d, *a], capture_output=True, text=True)
    g("init", "-q"); g("config", "user.email", "a@b.c"); g("config", "user.name", "t")
    Path(d, "a.py").write_text("x=1\n")
    g("add", "-A"); g("commit", "-qm", "base")
    return d, g


def branch(g):
    return g("symbolic-ref", "HEAD").stdout.strip()


def commit_in_worktree(d, g, base):
    exp = ExperimentId.create("t")
    wt = os.path.join(tempfile.mkdtemp(), "wt")
    WorktreeManager(d).create(exp, base, wt)
    Path(wt, "a.py").write_text("x=2\n")
    subprocess.run(["git", "-C", wt, "commit", "-aqm", "c"], capture_output=True)
    exp_ref = subprocess.run(["git", "-C", wt, "rev-parse", "HEAD"],
                             capture_output=True, text=True).stdout.strip()
    return exp, wt, exp_ref


class TestAtomicMerge(unittest.TestCase):
    def test_normal_success(self):
        d, g = mkrepo()
        base = g("rev-parse", "HEAD").stdout.strip()
        exp, wt, exp_ref = commit_in_worktree(d, g, base)
        AtomicMerge(d).merge(branch(g), exp_ref, base, "keep")
        self.assertEqual(g("rev-parse", "HEAD").stdout.strip(), exp_ref)

    def test_expected_old_mismatch(self):
        d, g = mkrepo()
        base = g("rev-parse", "HEAD").stdout.strip()
        exp, wt, exp_ref = commit_in_worktree(d, g, base)
        with self.assertRaises(MergeError):
            AtomicMerge(d).merge(branch(g), exp_ref, "0" * 40, "keep")

    def test_concurrent_external_update_fails_closed(self):
        d, g = mkrepo()
        base = g("rev-parse", "HEAD").stdout.strip()
        exp, wt, exp_ref = commit_in_worktree(d, g, base)
        # competing writer advances master
        Path(d, "b.py").write_text("y=1\n")
        g("add", "-A"); g("commit", "-qm", "external")
        with self.assertRaises(MergeError):
            AtomicMerge(d).merge(branch(g), exp_ref, base, "keep")
        # competing commit preserved
        self.assertTrue(g("log", "--oneline").stdout.strip().startswith("external")
                        or "external" in g("log", "--oneline").stdout)

    def test_lock_contention_fails_closed(self):
        d, g = mkrepo()
        base = g("rev-parse", "HEAD").stdout.strip()
        exp, wt, exp_ref = commit_in_worktree(d, g, base)
        ref = branch(g)
        lock = Path(d, ".git") / (ref + ".lock")
        lock.parent.mkdir(parents=True, exist_ok=True)
        lock.write_text("")
        try:
            with self.assertRaises(MergeError):
                AtomicMerge(d).merge(ref, exp_ref, base, "keep")
        finally:
            lock.unlink()

    def test_non_full_ref_rejected(self):
        d, g = mkrepo()
        base = g("rev-parse", "HEAD").stdout.strip()
        exp, wt, exp_ref = commit_in_worktree(d, g, base)
        with self.assertRaises(MergeError):
            AtomicMerge(d).merge("master", exp_ref, base, "keep")

    def test_working_tree_modification_preserved(self):
        d, g = mkrepo()
        base = g("rev-parse", "HEAD").stdout.strip()
        exp, wt, exp_ref = commit_in_worktree(d, g, base)
        # uncommitted local change
        Path(d, "a.py").write_text("x=999\n")
        AtomicMerge(d).merge(branch(g), exp_ref, base, "keep")
        synced = sync_working_tree(d, branch(g))
        self.assertFalse(synced)  # skipped, not clobbered
        self.assertEqual(Path(d, "a.py").read_text(), "x=999\n")

    def test_recovery_after_interrupted_merge(self):
        d, g = mkrepo()
        base = g("rev-parse", "HEAD").stdout.strip()
        exp, wt, exp_ref = commit_in_worktree(d, g, base)
        ref = branch(g)
        lock = Path(d, ".git") / (ref + ".lock")
        lock.write_text("")
        with self.assertRaises(MergeError):
            AtomicMerge(d).merge(ref, exp_ref, base, "keep")
        lock.unlink()  # interrupted merge cleared
        AtomicMerge(d).merge(ref, exp_ref, base, "keep")  # retry succeeds
        self.assertEqual(g("rev-parse", "HEAD").stdout.strip(), exp_ref)


if __name__ == "__main__":
    unittest.main()