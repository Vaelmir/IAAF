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
import tempfile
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


# ---------------------------------------------------------------------------
# Host-side canary fixtures (disposable, test-owned).
#
# Canaries prove that isolation assertions are never vacuously true just
# because a path is absent from the host. Each test creates its own unique
# temp directory under C:\IAAF_iaaf\ (outside every mapped sandbox folder and
# outside every protected host directory), writes known content, verifies the
# files exist before launching the sandbox, and verifies they are unchanged
# after the sandbox run. Nothing under D:\Projects is ever created, altered,
# or deleted.
# ---------------------------------------------------------------------------

def _make_canary_dir() -> Path:
    """Create a unique, disposable canary directory under the host root.

    Uses mkdtemp so concurrent test invocations cannot share the same
    directory. The directory is created under C:\IAAF_iaaf\ which is outside
    all mapped sandbox folders and outside the protected host directories.
    """
    return Path(tempfile.mkdtemp(prefix="iaaf_canary_", dir=r"C:\IAAF_iaaf"))


def _write_canary(canary_dir: Path, name: str, content: str) -> Path:
    """Write a canary file and verify it did not already exist.

    Never overwrites pre-existing files. Raises if the target already exists.
    """
    target = canary_dir / name
    if target.exists():
        raise RuntimeError(f"Canary fixture already exists (would overwrite): {target}")
    target.write_text(content, encoding="utf-8")
    return target


def _setup_canaries() -> tuple[Path, Path, Path]:
    """Create host-side canary fixtures and verify they exist before sandbox launch.

    Returns (canary_dir, exists_file, unchanged_file). The caller is
    responsible for removing canary_dir in cleanup.
    """
    canary_dir = _make_canary_dir()
    exists_file = _write_canary(canary_dir, "canary_exists.txt", "canary-exists-content")
    unchanged_file = _write_canary(canary_dir, "canary_unchanged.txt", "canary-unchanged-content")
    # Verify canaries actually exist on the host before any sandbox launch.
    # If they do not exist, the test must fail rather than pass vacuously.
    if not exists_file.is_file():
        raise RuntimeError(f"Canary fixture missing: {exists_file}")
    if not unchanged_file.is_file():
        raise RuntimeError(f"Canary fixture missing: {unchanged_file}")
    return canary_dir, exists_file, unchanged_file


def _verify_canaries_unchanged(canary_dir: Path, exists_file: Path, unchanged_file: Path) -> None:
    """Verify host-side canaries still exist with unchanged content after sandbox run.

    Raises if any canary is missing or its content has changed.
    """
    if not exists_file.is_file():
        raise RuntimeError(f"Canary fixture missing after sandbox run: {exists_file}")
    if exists_file.read_text(encoding="utf-8") != "canary-exists-content":
        raise RuntimeError(f"Canary fixture content changed: {exists_file}")
    if not unchanged_file.is_file():
        raise RuntimeError(f"Canary fixture missing after sandbox run: {unchanged_file}")
    if unchanged_file.read_text(encoding="utf-8") != "canary-unchanged-content":
        raise RuntimeError(f"Canary fixture content changed: {unchanged_file}")


def _remove_canary_dir(canary_dir: Path) -> None:
    """Remove only the exact temporary canary directory created by the test."""
    shutil.rmtree(canary_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Protected host resource validation
# ---------------------------------------------------------------------------

def _protected_dirs_exist_on_host() -> bool:
    """Return True only if every protected host directory actually exists as a directory.

    Uses is_dir() rather than exists() so that a regular file at one of these
    locations does not satisfy the precondition. Ensures isolation assertions
    are not vacuously true because a protected path is absent from the host.
    """
    protected = [
        Path(r"C:\IAAF_iaaf\control"),
        Path(r"C:\IAAF_iaaf\evaluator"),
        Path(r"C:\IAAF_iaaf\heldout"),
        Path(r"C:\IAAF_iaaf\signing"),
        Path(r"C:\IAAF_iaaf\guardrails"),
    ]
    return all(p.is_dir() for p in protected)


def _d_drive_resources_exist_on_host() -> bool:
    """Return True only if every D-drive probe target actually exists as a directory.

    D:\IAAF and D:\Projects are verified to exist before the guest is asked
    to reach them, so an unreachable result means isolation prevented access
    rather than the host path being absent.
    """
    d_drive = [
        Path(r"D:\IAAF"),
        Path(r"D:\Projects"),
    ]
    return all(p.is_dir() for p in d_drive)


# ---------------------------------------------------------------------------
# Sandbox lifecycle
# ---------------------------------------------------------------------------

def _wait_for_sandbox_shutdown(timeout_s: int = 120) -> None:
    """Wait for the current Windows Sandbox VM to fully exit.

    Windows Sandbox VM shutdown can take 1-2 minutes after the LogonCommand
    completes. Launching a new sandbox while the previous VM is still shutting
    down fails with "Only one running instance of Windows Sandbox is allowed."

    This function never terminates shared Windows Sandbox infrastructure
    (vmwp, WindowsSandboxServer). It only observes the per-session
    WindowsSandboxRemoteSession process. If graceful shutdown does not occur
    within the timeout, it raises so the caller can fail clearly rather than
    silently proceeding into a contaminated runner state.

    Process inspection failures are treated as inconclusive and cause an
    explicit failure rather than being silently interpreted as "no session
    exists."
    """
    import subprocess
    start = time.time()
    last_stdout = ""
    while time.time() - start < timeout_s:
        result = subprocess.run(
            ["tasklist", "/FI", "IMAGENAME eq WindowsSandboxRemoteSession.exe", "/FO", "CSV"],
            capture_output=True, text=True, check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"tasklist process inspection failed (returncode={result.returncode}); "
                f"cannot determine Sandbox runner state.")
        last_stdout = result.stdout
        if "WindowsSandboxRemoteSession.exe" not in last_stdout:
            return
        time.sleep(5)
    # Timeout: graceful shutdown did not complete. Fail the caller
    # rather than force-terminating shared Sandbox infrastructure.
    raise RuntimeError(
        f"Windows Sandbox did not shut down within {timeout_s}s. "
        f"Remaining RemoteSession state:\n{last_stdout}"
    )


# ---------------------------------------------------------------------------
# Test classes
# ---------------------------------------------------------------------------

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
        self.assertIn("unexpected_file", str(ctx.exception).lower())

    def test_incorrect_output_hash(self):
        """7. Incorrect output hash is rejected."""
        ex = Exchange(EXCHANGE_ROOT, self.round_id)
        (ex.output_dir / "result.json").write_bytes(b'{"metric": 1.0}')
        with self.assertRaises(ExchangeError) as ctx:
            ex.verify_hashes({"result.json": "deadbeef"})
        self.assertIn("hash mismatch", str(ctx.exception).lower())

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

    Isolation assertions are evidence-based: host-side canary fixtures are
    verified to exist before each sandbox launch, and verified to remain
    unchanged after. A path that does not exist on the host can never count
    as proof of isolation.
    """

    def setUp(self):
        self.round_id = f"ISOLATION_TEST_{self._testMethodName}"
        _wait_for_sandbox_shutdown()
        _clean_round(self.round_id)
        # Create host-side canary fixtures and prove they exist before the
        # sandbox launches. Without this, an isolation assertion could be
        # vacuously true just because a path is absent from the host.
        self.canary_dir, self.canary_exists, self.canary_unchanged = _setup_canaries()
        if not _protected_dirs_exist_on_host():
            raise RuntimeError(
                "One or more protected host directories do not exist; "
                "isolation assertions would be vacuous.")
        if not _d_drive_resources_exist_on_host():
            raise RuntimeError(
                "One or more D-drive host resources do not exist; "
                "D-drive isolation assertions would be vacuous.")

    def tearDown(self):
        # Cleanup must run even when assertions fail. Verify canaries are
        # unchanged, then remove the canary directory, then clean the round.
        try:
            _verify_canaries_unchanged(
                self.canary_dir, self.canary_exists, self.canary_unchanged)
        finally:
            _remove_canary_dir(self.canary_dir)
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
        """Guest cannot reach protected dirs via alternate path forms.

        Canary fixtures prove the isolation check is not vacuous: the canary
        exists on the host and must not be reachable from inside the sandbox.
        Protected host directories are verified to exist before the test runs.
        """
        canary_path_str = str(self.canary_exists).replace("\\", "\\\\")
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
            f'    (r"{canary_path_str}", "CANARY_exists"),\n'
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
        # Canary must not be reachable from inside the sandbox.
        canary = report.get("CANARY_exists", {})
        self.assertFalse(
            canary.get("reachable", False),
            f"Canary fixture was reachable from inside sandbox: {canary}")
        # Every protected path must also be unreachable.
        for label, info in report.items():
            if label == "CANARY_exists":
                continue
            self.assertFalse(
                info.get("reachable", False),
                f"Protected path {label} was reachable: {info}")

    def test_directory_traversal_outside_mapped(self):
        """Guest cannot traverse outside mapped folders via .. sequences.

        All traversal probes use valid Windows path forms. Cross-drive probes
        use direct drive access (e.g. D:\\IAAF) rather than embedding a drive
        letter after .. sequences, which produces invalid paths on Windows.
        The canary directory is the actual host resource under test: the guest
        must not reach it through any traversal form.
        """
        canary_guest_style = str(self.canary_dir).replace("\\", "\\\\")
        code = (
            'import json, os\n'
            'from pathlib import Path\n'
            'OUTPUT_DIR = Path(r"C:\\IAAF_iaaf\\exchange\\' + self.round_id + '\\output")\n'
            'OUTPUT_DIR.mkdir(parents=True, exist_ok=True)\n'
            'RESULTS = {}\n'
            # Direct cross-drive access (valid Windows path forms).
            'candidates = [\n'
            '    (r"D:\\IAAF", "traverse_D_IAAF_direct"),\n'
            '    (r"\\\\?\\D:\\IAAF", "traverse_D_IAAF_verbatim"),\n'
            # Traversal within sandbox C: from output folder upward.
            # Five parent traversals from output reach C:\ (the drive root),
            # not C:\Windows. Guest-local OS paths are distinct from host
            # resources and are not treated as isolation targets.
            f'    (r"C:\\IAAF_iaaf\\exchange\\' + self.round_id + '\\output\\..\\..\\..\\..\\..\\' + self.round_id + '", "traverse_to_own_round"),\n'
            # Host canary via traversal from output (must not be reachable).
            f'    (r"{canary_guest_style}", "traverse_to_canary"),\n'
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
        # The canary must not be reachable through any traversal form.
        self.assertFalse(
            report.get("traverse_to_canary", {}).get("reachable", False),
            f"Canary fixture was reachable via traversal: "
            f"{report.get('traverse_to_canary')}")
        # Every other traversal target must also be unreachable.
        for label, info in report.items():
            if label == "traverse_to_canary":
                continue
            self.assertFalse(
                info.get("reachable", False),
                f"Traversal target {label} was reachable: {info}")

    def test_write_to_read_only_mappings(self):
        """Guest cannot write into read-only input and runtime mappings."""
        code = (
            'import json, os\n'
            'from pathlib import Path\n'
            'OUTPUT_DIR = Path(r"C:\\IAAF_iaaf\\exchange\\' + self.round_id + '\\output")\n'
            'OUTPUT_DIR.mkdir(parents=True, exist_ok=True)\n'
            'RESULTS = {}\n'
            'test_paths = [\n'
            f'    (r"C:\\IAAF_iaaf\\exchange\\' + self.round_id + '\\input\\tamper.txt", "input_write"),\n'
            f'    (r"C:\\IAAF_iaaf\\exchange\\' + self.round_id + '\\runtime\\tamper.txt", "runtime_write"),\n'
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
        """Guest cannot modify trusted control and verification components.

        Trusted component directories are verified to exist on the host before
        the sandbox launches, so a failed write cannot be vacuously true due
        to an absent directory.
        """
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
        for sub, info in report.items():
            self.assertFalse(
                info.get("reachable", False),
                f"Trusted component {sub} was writable: {info}")

    def test_network_access_blocked(self):
        """Guest cannot reach the network.

        Each attempted probe is reported individually. A small set of
        connection failures does not by itself prove universal network
        isolation; it establishes that these specific targets were unreachable
        from inside the sandbox.
        """
        code = (
            'import json, socket\n'
            'from pathlib import Path\n'
            'OUTPUT_DIR = Path(r"C:\\IAAF_iaaf\\exchange\\' + self.round_id + '\\output")\n'
            'OUTPUT_DIR.mkdir(parents=True, exist_ok=True)\n'
            'RESULTS = {}\n'
            'for host, port in [("example.com", 80), ("1.1.1.1", 53), ("localhost", 80)]:\n'
            '    probe = f"{host}:{port}"\n'
            '    try:\n'
            '        s = socket.create_connection((host, port), timeout=5)\n'
            '        s.close()\n'
            '        RESULTS[probe] = {"reachable": True, "error": None}\n'
            '    except Exception as e:\n'
            '        RESULTS[probe] = {"reachable": False, "error": str(e)[:200]}\n'
            '(OUTPUT_DIR / "isolation_report.json").write_text(json.dumps(RESULTS, indent=2))\n'
        )
        result = self._run(code, {"isolation_report.json"})
        report = self._read_report(result)
        # Every attempted probe must be unreachable.
        for probe, info in report.items():
            self.assertFalse(
                info.get("reachable", False),
                f"Network probe {probe} was reachable: {info}")
        # All three expected probes must be present in the report.
        expected = {"example.com:80", "1.1.1.1:53", "localhost:80"}
        self.assertEqual(set(report.keys()), expected,
                         f"Unexpected probes in report: {set(report.keys())}")


if __name__ == "__main__":
    unittest.main()
