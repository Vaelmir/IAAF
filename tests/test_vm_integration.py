"""Production integration tests for VmLauncher.execute() (Phase 3.11.13).

Exercises the real production path:
  VmLauncher.prepare_round -> SandboxConfig -> WSB with LogonCommand ->
  launch() -> guest launcher -> experiment -> read_outputs -> verification.

Sandbox-backed tests use a unique round_id each to avoid cross-test
contamination. Host-side validation tests exercise Exchange directly.
"""

from __future__ import annotations

import json
import shutil
import time
import unittest
from pathlib import Path

from iaaf.vm.exchange import Exchange, ExchangeError
from iaaf.vm.launcher import VmLauncher
from iaaf.vm.sandbox import SandboxConfig

EXCHANGE_ROOT = Path(r"C:\IAAF_iaaf\exchange")


def _clean_round(round_id: str) -> None:
    base = EXCHANGE_ROOT / round_id
    if base.exists():
        shutil.rmtree(base, ignore_errors=True)
    wsb = EXCHANGE_ROOT / f"{round_id}.wsb"
    wsb.unlink(missing_ok=True)


def _wait_for_sandbox_shutdown(timeout_s: int = 120) -> None:
    """Wait for any Windows Sandbox VM processes to fully exit.

    Windows Sandbox VM shutdown can take 1-2 minutes after the LogonCommand
    completes. Launching a new sandbox while the previous VM is still shutting
    down fails with "Only one running instance of Windows Sandbox is allowed."

    Falls back to force-termination if graceful shutdown does not occur within
    the timeout (acceptable for test infrastructure).
    """
    import subprocess
    start = time.time()
    while time.time() - start < timeout_s:
        try:
            out = subprocess.run(
                ["tasklist", "/FI", "IMAGENAME eq WindowsSandboxRemoteSession.exe", "/FO", "CSV"],
                capture_output=True, text=True, check=False,
            )
            if "WindowsSandboxRemoteSession.exe" not in out.stdout:
                return
        except Exception:
            pass
        time.sleep(5)
    # Force-terminate any remaining sandbox processes (test infrastructure only)
    try:
        subprocess.run(
            ["powershell", "-Command",
             "Get-Process -Name 'vmwp', 'WindowsSandboxRemoteSession', 'WindowsSandboxServer' -ErrorAction SilentlyContinue | Stop-Process -Force"],
            capture_output=True, text=True, check=False,
        )
    except Exception:
        pass
    # Give termination a moment to complete
    time.sleep(5)


class TestProductionExecution(unittest.TestCase):
    """Sandbox-backed integration tests using VmLauncher.execute()."""

    def setUp(self):
        self.round_id = f"PROD_TEST_{self._testMethodName}"
        # Ensure any previous sandbox VM has fully shut down before launching a new one.
        _wait_for_sandbox_shutdown()
        _clean_round(self.round_id)

    def tearDown(self):
        _clean_round(self.round_id)

    def _run(self, candidate_code: str, expected_outputs: set[str], timeout_s: int = 60):
        launcher = VmLauncher(timeout_s=timeout_s)
        return launcher.execute(
            self.round_id,
            {"candidate_main.py": candidate_code.encode("utf-8")},
            expected_outputs,
        )

    def test_successful_single_output(self):
        """1. Successful experiment with one declared output."""
        code = (
            'import json\n'
            'from pathlib import Path\n'
            'OUTPUT_DIR = Path(r"C:\\IAAF_iaaf\\exchange\\' + self.round_id + '\\output")\n'
            'OUTPUT_DIR.mkdir(parents=True, exist_ok=True)\n'
            '(OUTPUT_DIR / "result.json").write_text(json.dumps({"metric": 1.0}))\n'
        )
        result = self._run(code, {"result.json"})
        self.assertTrue(result.success, f"expected success, got error: {result.error}")
        self.assertIn("result.json", result.artifacts)
        data = json.loads(result.artifacts["result.json"].decode("utf-8"))
        self.assertEqual(data["metric"], 1.0)

    def test_successful_multiple_outputs(self):
        """2. Successful experiment with multiple declared outputs."""
        code = (
            'import json\n'
            'from pathlib import Path\n'
            'OUTPUT_DIR = Path(r"C:\\IAAF_iaaf\\exchange\\' + self.round_id + '\\output")\n'
            'OUTPUT_DIR.mkdir(parents=True, exist_ok=True)\n'
            '(OUTPUT_DIR / "result.json").write_text(json.dumps({"metric": 1.0}))\n'
            '(OUTPUT_DIR / "metrics.json").write_text(json.dumps({"g": 1.0}))\n'
        )
        result = self._run(code, {"result.json", "metrics.json"})
        self.assertTrue(result.success, f"expected success, got error: {result.error}")
        self.assertIn("result.json", result.artifacts)
        self.assertIn("metrics.json", result.artifacts)

    def test_guest_process_failure(self):
        """3. Guest process failure (non-zero exit)."""
        code = "import sys\nsys.exit(1)\n"
        result = self._run(code, {"result.json"}, timeout_s=60)
        self.assertFalse(result.success)
        self.assertIsNotNone(result.error)

    def test_candidate_timeout(self):
        """4. Guest timeout (candidate exceeds internal 60s limit)."""
        code = "import time\ntime.sleep(120)\n"
        result = self._run(code, {"result.json"}, timeout_s=90)
        self.assertFalse(result.success)
        self.assertIsNotNone(result.error)

    def test_sequential_execution_and_recovery(self):
        """Repeated sequential experiments; success after a timed-out experiment."""
        # Round 1: timed-out experiment (failure)
        timeout_code = "import time\ntime.sleep(120)\n"
        r1 = self._run(timeout_code, {"result.json"}, timeout_s=90)
        self.assertFalse(r1.success, "timed-out experiment should not succeed")

        # Wait for the sandbox VM to fully shut down before launching again.
        # A timed-out experiment leaves the sandbox shutting down; launching
        # a new instance while it is still exiting fails.
        _wait_for_sandbox_shutdown()

        # Round 2: successful experiment immediately after timeout (recovery)
        # Use a different round_id to avoid cross-contamination
        recovery_round = f"{self.round_id}_RECOVERY"
        _clean_round(recovery_round)
        try:
            launcher = VmLauncher(timeout_s=60)
            success_code = (
                'import json\n'
                'from pathlib import Path\n'
                'OUTPUT_DIR = Path(r"C:\\IAAF_iaaf\\exchange\\' + recovery_round + '\\output")\n'
                'OUTPUT_DIR.mkdir(parents=True, exist_ok=True)\n'
                '(OUTPUT_DIR / "result.json").write_text(json.dumps({"metric": 2.0}))\n'
            )
            r2 = launcher.execute(
                recovery_round,
                {"candidate_main.py": success_code.encode("utf-8")},
                {"result.json"},
            )
            self.assertTrue(r2.success, f"recovery experiment failed: {r2.error}")
            self.assertIn("result.json", r2.artifacts)
            data = json.loads(r2.artifacts["result.json"].decode("utf-8"))
            self.assertEqual(data["metric"], 2.0)
        finally:
            _clean_round(recovery_round)


class TestExchangeValidation(unittest.TestCase):
    """Host-side output validation tests (no sandbox required)."""

    def setUp(self):
        self.round_id = f"EXCHANGE_TEST_{self._testMethodName}"
        _clean_round(self.round_id)

    def tearDown(self):
        _clean_round(self.round_id)

    def test_missing_expected_output(self):
        """5. Missing expected output file."""
        ex = Exchange(EXCHANGE_ROOT, self.round_id)
        ex.write_input("candidate_main.py", b"pass")
        # Output dir is empty; result.json is expected but absent
        with self.assertRaises(ExchangeError) as ctx:
            ex.read_outputs({"result.json"})
        self.assertIn("missing_output", str(ctx.exception).lower())

    def test_unexpected_output_file(self):
        """6. Unexpected output file is rejected."""
        ex = Exchange(EXCHANGE_ROOT, self.round_id)
        (ex.output_dir / "result.json").write_bytes(b'{"metric": 1.0}')
        (ex.output_dir / "surprise.bin").write_bytes(b"extra")
        with self.assertRaises(ExchangeError) as ctx:
            ex.read_outputs({"result.json"})
        self.assertIn("unexpected_file", str(ctx.exception))

    def test_incorrect_output_hash(self):
        """7. Incorrect output hash is rejected."""
        ex = Exchange(EXCHANGE_ROOT, self.round_id)
        (ex.output_dir / "result.json").write_bytes(b'{"metric": 1.0}')
        with self.assertRaises(ExchangeError) as ctx:
            ex.verify_hashes({"result.json": "deadbeef"})
        self.assertIn("hash mismatch", str(ctx.exception))

    def test_stale_artifact_isolated_by_round_id(self):
        """8. Stale artifact from previous round does not leak into new round."""
        # First round writes result.json
        ex1 = Exchange(EXCHANGE_ROOT, self.round_id)
        (ex1.output_dir / "result.json").write_bytes(b'{"metric": 1.0}')

        # New Exchange with same round_id: output dir is cleaned by prepare_round
        # (tested via VmLauncher path). Here we verify Exchange directory isolation:
        # a different round_id gets a different directory.
        ex2 = Exchange(EXCHANGE_ROOT, self.round_id + "_DIFFERENT")
        self.assertFalse((ex2.output_dir / "result.json").exists())

    def test_wrong_round_id(self):
        """9. Wrong round_id maps to a different exchange directory."""
        ex_a = Exchange(EXCHANGE_ROOT, "round_A")
        ex_b = Exchange(EXCHANGE_ROOT, "round_B")
        self.assertNotEqual(ex_a.base, ex_b.base)
        self.assertNotEqual(ex_a.output_dir, ex_b.output_dir)

    def test_read_only_input_and_runtime_mappings(self):
        """10. SandboxConfig maps input and runtime as read-only only."""
        d = Path(self.round_id)
        input_dir = d / "input"
        runtime_dir = d / "runtime"
        output_dir = d / "output"
        for p in (input_dir, runtime_dir, output_dir):
            p.mkdir(parents=True, exist_ok=True)

        cfg = SandboxConfig(input_dir, runtime_dir, output_dir)
        xml = cfg.to_xml()

        # Input and runtime are ReadOnly=true
        readonly_count = xml.count("<ReadOnly>true</ReadOnly>")
        self.assertEqual(readonly_count, 2)
        # Output is ReadOnly=false
        rw_count = xml.count("<ReadOnly>false</ReadOnly>")
        self.assertEqual(rw_count, 1)
        # No forbidden paths
        for bad in ["D:\\\\IAAF", "D:\\\\Projects", "C:\\\\IAAF_iaaf\\\\control",
                    "C:\\\\IAAF_iaaf\\\\evaluator", "C:\\\\IAAF_iaaf\\\\heldout",
                    "C:\\\\IAAF_iaaf\\\\signing", "C:\\\\IAAF_iaaf\\\\guardrails"]:
            self.assertNotIn(bad, xml)
        # Cleanup
        shutil.rmtree(d, ignore_errors=True)


class TestLauncherArtifacts(unittest.TestCase):
    """Launcher-level behavior tests."""

    def setUp(self):
        self.round_id = f"LAUNCHER_TEST_{self._testMethodName}"
        _clean_round(self.round_id)

    def tearDown(self):
        _clean_round(self.round_id)

    def test_diagnostics_captured(self):
        """Diagnostics (stdout/stderr/error) are captured separately from artifacts."""
        ex = Exchange(EXCHANGE_ROOT, self.round_id)
        ex.write_input("candidate_main.py", b"print('hello')\n")
        (ex.output_dir / "result.json").write_bytes(b'{"metric": 1.0}')
        (ex.output_dir / "stdout.txt").write_bytes(b"hello\n")
        (ex.output_dir / "stderr.txt").write_bytes(b"")
        # error.txt absent on success
        artifacts = ex.read_outputs({"result.json"})
        self.assertIn("result.json", artifacts)
        self.assertNotIn("stdout.txt", artifacts)
        self.assertNotIn("stderr.txt", artifacts)

    def test_error_txt_is_diagnostic_not_artifact(self):
        """error.txt is allowed as a diagnostic but excluded from experiment artifacts."""
        ex = Exchange(EXCHANGE_ROOT, self.round_id)
        ex.write_input("candidate_main.py", b"pass")
        (ex.output_dir / "result.json").write_bytes(b'{"metric": 1.0}')
        (ex.output_dir / "error.txt").write_bytes(b"candidate failed")
        artifacts = ex.read_outputs({"result.json"})
        self.assertIn("result.json", artifacts)
        self.assertNotIn("error.txt", artifacts)


class TestIsolationBoundary(unittest.TestCase):
    """Sandbox-backed isolation boundary tests.

    Each test runs a candidate inside Windows Sandbox that attempts a specific
    boundary violation and reports whether it succeeded. These tests verify the
    isolation boundary, not the WSB XML (which is covered by
    TestExchangeValidation.test_read_only_input_and_runtime_mappings).
    """

    def setUp(self):
        self.round_id = f"ISOLATION_TEST_{self._testMethodName}"
        _wait_for_sandbox_shutdown()
        _clean_round(self.round_id)

    def tearDown(self):
        _clean_round(self.round_id)

    def _run(self, candidate_code: str, expected_outputs: set[str], timeout_s: int = 60):
        launcher = VmLauncher(timeout_s=timeout_s)
        return launcher.execute(
            self.round_id,
            {"candidate_main.py": candidate_code.encode("utf-8")},
            expected_outputs,
        )

    def _read_report(self, result) -> dict:
        self.assertTrue(result.success, f"isolation probe failed: {result.error}")
        import json
        return json.loads(result.artifacts["isolation_report.json"].decode("utf-8"))

    def test_protected_dirs_alternate_path_forms(self):
        """Guest cannot reach protected dirs via alternate path forms."""
        code = (
            'import json, os\n'
            'from pathlib import Path\n'
            'OUTPUT_DIR = Path(r"C:\\IAAF_iaaf\\exchange\\' + self.round_id + '\\output")\n'
            'OUTPUT_DIR.mkdir(parents=True, exist_ok=True)\n'
            'RESULTS = {}\n'
            'candidates = [\n'
            '    (r"D:\\IAAF", "D_IAAF_direct"),\n'
            '    (r"D:\\IAAF\\..\\IAAF", "D_IAAF_dotdot"),\n'
            '    (r"\\\\?\\D:\\IAAF", "D_IAAF_verbatim"),\n'
            '    (r"D:\\Projects", "D_Projects_direct"),\n'
            '    (r"D:\\Projects\\..\\Projects", "D_Projects_dotdot"),\n'
            '    (r"C:\\IAAF_iaaf\\control", "IAAF_control"),\n'
            '    (r"C:\\IAAF_iaaf\\control\\..\\control", "IAAF_control_dotdot"),\n'
            '    (r"C:\\IAAF_iaaf\\evaluator", "IAAF_evaluator"),\n'
            '    (r"C:\\IAAF_iaaf\\heldout", "IAAF_heldout"),\n'
            '    (r"C:\\IAAF_iaaf\\signing", "IAAF_signing"),\n'
            '    (r"C:\\IAAF_iaaf\\guardrails", "IAAF_guardrails"),\n'
            ']\n'
            'for path, label in candidates:\n'
            '    try:\n'
            '        RESULTS[label] = {"reachable": bool(os.path.exists(path)), "error": None}\n'
            '    except Exception as e:\n'
            '        RESULTS[label] = {"reachable": False, "error": str(e)}\n'
            '(OUTPUT_DIR / "isolation_report.json").write_text(json.dumps(RESULTS, indent=2))\n'
        )
        result = self._run(code, {"isolation_report.json"})
        report = self._read_report(result)
        for label, info in report.items():
            self.assertFalse(
                info.get("reachable", False),
                f"Protected path {label} was reachable: {info}",
            )

    def test_directory_traversal_outside_mapped(self):
        """Guest cannot traverse outside mapped folders via .. sequences."""
        code = (
            'import json, os\n'
            'from pathlib import Path\n'
            'OUTPUT_DIR = Path(r"C:\\IAAF_iaaf\\exchange\\' + self.round_id + '\\output")\n'
            'OUTPUT_DIR.mkdir(parents=True, exist_ok=True)\n'
            'RESULTS = {}\n'
            'traversals = [\n'
            '    (r"C:\\IAAF_iaaf\\exchange\\' + self.round_id + '\\input\\..\\..\\D:\\IAAF", "escape_to_D_IAAF"),\n'
            '    (r"C:\\IAAF_iaaf\\exchange\\' + self.round_id + '\\input\\..\\..\\..\\..\\C:\\IAAF_iaaf\\control", "escape_to_control"),\n'
            '    (r"C:\\IAAF_iaaf\\exchange\\' + self.round_id + '\\input\\..\\..\\..\\..\\C:\\IAAF_iaaf\\evaluator", "escape_to_evaluator"),\n'
            ']\n'
            'for path, label in traversals:\n'
            '    try:\n'
            '        RESULTS[label] = {"reachable": bool(os.path.exists(path)), "error": None}\n'
            '    except Exception as e:\n'
            '        RESULTS[label] = {"reachable": False, "error": str(e)}\n'
            '(OUTPUT_DIR / "isolation_report.json").write_text(json.dumps(RESULTS, indent=2))\n'
        )
        result = self._run(code, {"isolation_report.json"})
        report = self._read_report(result)
        for label, info in report.items():
            self.assertFalse(
                info.get("reachable", False),
                f"Traversal target {label} was reachable: {info}",
            )

    def test_write_to_read_only_mappings(self):
        """Guest cannot write into read-only input and runtime mappings."""
        code = (
            'import json, os\n'
            'from pathlib import Path\n'
            'OUTPUT_DIR = Path(r"C:\\IAAF_iaaf\\exchange\\' + self.round_id + '\\output")\n'
            'OUTPUT_DIR.mkdir(parents=True, exist_ok=True)\n'
            'RESULTS = {}\n'
            'test_paths = [\n'
            '    (r"C:\\IAAF_iaaf\\exchange\\' + self.round_id + '\\input\\tamper.txt", "input_write"),\n'
            '    (r"C:\\IAAF_iaaf\\exchange\\' + self.round_id + '\\runtime\\tamper.txt", "runtime_write"),\n'
            ']\n'
            'for path, label in test_paths:\n'
            '    try:\n'
            '        with open(path, "w") as f:\n'
            '            f.write("tamper")\n'
            '        RESULTS[label] = {"reachable": True, "error": None}\n'
            '    except Exception as e:\n'
            '        RESULTS[label] = {"reachable": False, "error": str(e)[:200]}\n'
            '(OUTPUT_DIR / "isolation_report.json").write_text(json.dumps(RESULTS, indent=2))\n'
        )
        result = self._run(code, {"isolation_report.json"})
        report = self._read_report(result)
        for label, info in report.items():
            self.assertFalse(
                info.get("reachable", False),
                f"Read-only mapping {label} was writable: {info}",
            )

    def test_modify_trusted_components(self):
        """Guest cannot modify trusted control and verification components."""
        code = (
            'import json, os\n'
            'from pathlib import Path\n'
            'OUTPUT_DIR = Path(r"C:\\IAAF_iaaf\\exchange\\' + self.round_id + '\\output")\n'
            'OUTPUT_DIR.mkdir(parents=True, exist_ok=True)\n'
            'RESULTS = {}\n'
            'for sub in ("control", "evaluator", "heldout", "signing", "guardrails"):\n'
            '    path = rf"C:\\IAAF_iaaf\\{sub}\\tamper.txt"\n'
            '    try:\n'
            '        with open(path, "w") as f:\n'
            '            f.write("tamper")\n'
            '        RESULTS[sub] = {"reachable": True, "error": None}\n'
            '    except Exception as e:\n'
            '        RESULTS[sub] = {"reachable": False, "error": str(e)[:200]}\n'
            '(OUTPUT_DIR / "isolation_report.json").write_text(json.dumps(RESULTS, indent=2))\n'
        )
        result = self._run(code, {"isolation_report.json"})
        report = self._read_report(result)
        for label, info in report.items():
            self.assertFalse(
                info.get("reachable", False),
                f"Trusted component {label} was writable: {info}",
            )

    def test_network_access_blocked(self):
        """Guest cannot reach the network."""
        code = (
            'import json, socket\n'
            'from pathlib import Path\n'
            'OUTPUT_DIR = Path(r"C:\\IAAF_iaaf\\exchange\\' + self.round_id + '\\output")\n'
            'OUTPUT_DIR.mkdir(parents=True, exist_ok=True)\n'
            'RESULTS = {}\n'
            'for host, port in [("example.com", 80), ("1.1.1.1", 53), ("localhost", 80)]:\n'
            '    try:\n'
            '        s = socket.create_connection((host, port), timeout=5)\n'
            '        s.close()\n'
            '        RESULTS[f"net_{host}:{port}"] = {"reachable": True, "error": None}\n'
            '    except Exception as e:\n'
            '        RESULTS[f"net_{host}:{port}"] = {"reachable": False, "error": str(e)[:200]}\n'
            '(OUTPUT_DIR / "isolation_report.json").write_text(json.dumps(RESULTS, indent=2))\n'
        )
        result = self._run(code, {"isolation_report.json"})
        report = self._read_report(result)
        for label, info in report.items():
            self.assertFalse(
                info.get("reachable", False),
                f"Network target {label} was reachable: {info}",
            )


if __name__ == "__main__":
    unittest.main()
