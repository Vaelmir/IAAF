import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from iaaf.providers.discovery import discover, build_adapters
from iaaf.providers.base import get_provider, ProviderUnavailable
from iaaf.orchestrator import Config, Orchestrator


def make_repo():
    d = tempfile.mkdtemp()
    def g(*a): return subprocess.run(["git", "-C", d, *a], capture_output=True, text=True)
    g("init", "-q"); g("config", "user.email", "a@b.c"); g("config", "user.name", "t")
    Path(d, "target.py").write_text("def metric():\n    return 1.0\n")
    Path(d, "eval.py").write_text("import target\nprint('metric:', target.metric())\n")
    g("add", "-A"); g("commit", "-qm", "base")
    return d


def fake_provider_script():
    """A real command provider: reads prompt file (last arg), increments first int."""
    d = tempfile.mkdtemp()
    p = Path(d, "fake_provider.py")
    p.write_text(
        "import sys,re\n"
        "t=open(sys.argv[1]).read()\n"
        "m=re.search(r'-?\\d+',t)\n"
        "n=int(m.group())+1 if m else 0\n"
        "print(t[:m.start()]+str(n)+t[m.end():] if m else t)\n"
    )
    return str(p)


class TestDiscovery(unittest.TestCase):
    def test_discover_available_and_missing(self):
        script = fake_provider_script()
        cfgs = [
            {"name": "mock", "argv": ["x"], "mock": True},
            {"name": "real", "argv": [sys.executable, script],
             "probe": [sys.executable, "-c", "print('ok')"]},
            {"name": "missing", "argv": ["definitely-not-a-real-cmd-xyz"],
             "probe": ["definitely-not-a-real-cmd-xyz"]},
        ]
        info = {i.name: i.available for i in discover(cfgs)}
        self.assertTrue(info["mock"])
        self.assertTrue(info["real"])
        self.assertFalse(info["missing"])

    def test_get_provider_fail_closed(self):
        with self.assertRaises(ProviderUnavailable):
            get_provider("missing", build_adapters([
                {"name": "missing", "argv": ["nope-xyz"], "probe": ["nope-xyz"]}]))

    def test_command_provider_end_to_end(self):
        script = fake_provider_script()
        repo = make_repo()
        cfg = Config(repo=Path(repo), rounds=1, provider_name="real",
                     provider_configs=[{"name": "real", "argv": [sys.executable, script]}],
                     instruct=False)
        r = Orchestrator(cfg).run()
        self.assertEqual(r["rounds"][0]["decision"], "keep")
        self.assertEqual(Path(repo, "target.py").read_text().count("2.0"), 1)

    def test_provider_config_cli(self):
        script = fake_provider_script()
        repo = make_repo()
        cfgfile = Path(tempfile.mkdtemp(), "p.json")
        cfgfile.write_text(json.dumps([{"name": "real", "argv": [sys.executable, script]}]))
        from iaaf import cli
        rc = cli.main(["run", "--repo", repo, "--rounds", "1",
                       "--provider", "real", "--provider-config", str(cfgfile)])
        self.assertEqual(rc, 0)


class TestClaudeAdapterMechanics(unittest.TestCase):
    """Validates adapter mechanics with a STUB (not real model execution)."""

    def _stub(self):
        d = tempfile.mkdtemp()
        p = Path(d, "claude_stub.py")
        p.write_text(
            "import sys\n"
            "data=sys.stdin.read()\n"
            "extra=' '.join(sys.argv[1:])\n"
            "print('STUB:'+data.strip()+'|'+extra)\n"
        )
        return str(p)

    def test_stub_run_and_cap_and_session(self):
        from iaaf.providers.claude import ClaudeAdapter, ClaudeSpec
        stub = self._stub()
        class Stub(ClaudeAdapter):
            def _probe(self): return True
            def _argv(self, session):
                a = [sys.executable, stub]
                if session and session.get("session_id"):
                    a += ["--resume", str(session["session_id"])]
                return a
        a = Stub(ClaudeSpec(timeout_s=30, max_output_bytes=10))
        res = a.run("hello", {}, session={"session_id": "sid1"})
        self.assertTrue(res.output.startswith("STUB:hello"))
        self.assertLessEqual(len(res.output), 10)  # capped
        self.assertFalse(a.is_mock)


class TestFccAdapter(unittest.TestCase):
    def test_fcc_adapter_is_real(self):
        from iaaf.providers.fcc import FccCodexAdapter
        a = FccCodexAdapter()
        self.assertFalse(a.is_mock)
        self.assertEqual(a.model, "nvidia_nim/moonshotai/kimi-k3.1-pro")
        # availability reflects the installed wrapper; do not call the model here
        self.assertIsInstance(a.available(), bool)


if __name__ == "__main__":
    unittest.main()