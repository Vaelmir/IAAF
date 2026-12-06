import os
import subprocess
import tempfile
import unittest

from iaaf.execution.scope import ScopeValidator
from iaaf.execution.merge import AtomicMerge, MergeError
from iaaf.execution.worktree import WorktreeManager, ExperimentId
from iaaf.execution.capabilities import ProviderCapabilities, ModelAdapter, ModelResult
from iaaf.execution.discovery import discover_adapters


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True)


def init_repo():
    d = tempfile.mkdtemp()
    git(d, "init", "-q")
    git(d, "config", "user.email", "a@b.c")
    git(d, "config", "user.name", "t")
    open(os.path.join(d, "target.py"), "w").write("x=1\n")
    git(d, "add", "-A")
    git(d, "commit", "-qm", "base")
    return d


class TestScope(unittest.TestCase):
    def test_violation(self):
        repo = init_repo()
        open(os.path.join(repo, "eval.py"), "w").write("pass\n")
        git(repo, "add", "-A"); git(repo, "commit", "-qm", "add eval")
        base = git(repo, "rev-parse", "HEAD").stdout.strip()
        git(repo, "checkout", "-qb", "exp")
        open(os.path.join(repo, "eval.py"), "w").write("tamper\n")
        git(repo, "commit", "-aqm", "tamper")
        exp = git(repo, "rev-parse", "HEAD").stdout.strip()
        res = ScopeValidator(["target.*"]).check_diff(repo, base, exp)
        self.assertFalse(res.ok)
        self.assertIn("eval.py", res.violations)


class TestMerge(unittest.TestCase):
    def test_cas_success_and_race(self):
        repo = init_repo()
        base = git(repo, "rev-parse", "HEAD").stdout.strip()
        git(repo, "checkout", "-qb", "exp")
        open(os.path.join(repo, "target.py"), "w").write("x=2\n")
        git(repo, "commit", "-aqm", "improve")
        exp = git(repo, "rev-parse", "HEAD").stdout.strip()
        git(repo, "checkout", "-q", "main" if "main" in git(repo,"branch").stdout else "master")
        m = AtomicMerge(repo)
        # success
        m.merge("refs/heads/main" if "main" in git(repo,"branch").stdout else "refs/heads/master",
                exp, base, "merge exp")
        # race: base moved
        base2 = git(repo, "rev-parse", "HEAD").stdout.strip()
        git(repo, "checkout", "-qb", "exp2")
        open(os.path.join(repo, "target.py"), "w").write("x=3\n")
        git(repo, "commit", "-aqm", "improve2")
        exp2 = git(repo, "rev-parse", "HEAD").stdout.strip()
        git(repo, "checkout", "-q", "main" if "main" in git(repo,"branch").stdout else "master")
        # move base
        open(os.path.join(repo, "target.py"), "w").write("x=9\n")
        git(repo, "commit", "-aqm", "external")
        with self.assertRaises(MergeError):
            m.merge("refs/heads/main" if "main" in git(repo,"branch").stdout else "refs/heads/master",
                    exp2, base2, "merge exp2")


class TestWorktree(unittest.TestCase):
    def test_create_remove(self):
        repo = init_repo()
        exp = ExperimentId.create("t")
        wt = os.path.join(tempfile.mkdtemp(), "wt")
        wm = WorktreeManager(repo)
        p = wm.create(exp, "HEAD", wt)
        self.assertTrue(os.path.exists(os.path.join(p, "target.py")))
        wm.remove(p)


class _Dummy(ModelAdapter):
    name = "dummy"
    def capabilities(self):
        return ProviderCapabilities(prompt_cache=True)
    def run(self, prompt, budget, session=None):
        return ModelResult(output="ok", usage={"tokens": 1})


class TestDiscovery(unittest.TestCase):
    def test_discover(self):
        reg = discover_adapters([_Dummy()])
        self.assertIn("dummy", reg)
        self.assertTrue(reg["dummy"].capabilities().prompt_cache)


if __name__ == "__main__":
    unittest.main()