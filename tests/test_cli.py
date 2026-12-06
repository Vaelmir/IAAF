import tempfile
import unittest
from pathlib import Path

from iaaf import cli


def make_repo():
    import subprocess
    d = tempfile.mkdtemp()
    def g(*a): return subprocess.run(["git", "-C", d, *a], capture_output=True, text=True)
    g("init", "-q"); g("config", "user.email", "a@b.c"); g("config", "user.name", "t")
    Path(d, "target.py").write_text("def metric():\n    return 1.0\n")
    Path(d, "eval.py").write_text("import target\nprint('metric:', target.metric())\n")
    g("add", "-A"); g("commit", "-qm", "base")
    return d


class TestCli(unittest.TestCase):
    def test_dry_run(self):
        repo = make_repo()
        rc = cli.main(["run", "--repo", repo, "--rounds", "1", "--dry-run"])
        self.assertEqual(rc, 0)

    def test_run_and_status_and_verify(self):
        repo = make_repo()
        self.assertEqual(cli.main(["run", "--repo", repo, "--rounds", "1"]), 0)
        self.assertEqual(cli.main(["status", "--repo", repo]), 0)
        self.assertEqual(cli.main(["verify", "--repo", repo]), 0)
        self.assertEqual(cli.main(["inspect", "--repo", repo]), 0)

    def test_provider_unavailable_exit(self):
        repo = make_repo()
        self.assertEqual(cli.main(["run", "--repo", repo, "--provider", "real"]), 3)

    def test_preflight_missing_target(self):
        repo = make_repo()
        Path(repo, "target.py").unlink()
        self.assertEqual(cli.main(["run", "--repo", repo]), 2)


if __name__ == "__main__":
    unittest.main()