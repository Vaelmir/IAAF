"""Production integration tests for VmLauncher.execute() (Phase 3.11.13).

Exercises the real production path:
  VmLauncher.prepare_round -> SandboxConfig -> WSB with LogonCommand ->
  launch() -> guest launcher -> experiment -> read_outputs -> verification.

Sandbox-backed tests use a unique round_id each to avoid cross-test
contamination. Host-side validation tests exercise Exchange directly.

No host-side code path accesses the protected D-drive directory.
"""

from __future__ import annotations

import csv
import io
import json
import os
import shutil
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import subprocess

from iaaf.vm.exchange import Exchange, ExchangeError
from iaaf.vm.launcher import VmLauncher
from iaaf.vm.sandbox import SandboxConfig, _close_sandbox_window, _run_process_query, _session_process_running

# Host-side roots for regression tests. These are module-level so tests can
# patch them to temporary directories for portability (Ubuntu CI runs where
# C:\IAAF_iaaf does not exist). Restore them after patching.
# On POSIX hosts, default to temp directories so no Windows-style paths
# are created in the repository checkout.
import sys as _sys

if _sys.platform == "win32":
    EXCHANGE_ROOT = Path(r"C:\IAAF_iaaf\exchange")
    CANARY_ROOT = Path(r"C:\IAAF_iaaf\canary")
else:
    EXCHANGE_ROOT = Path(tempfile.gettempdir()) / "iaaf_exchange"
    CANARY_ROOT = Path(tempfile.gettempdir()) / "iaaf_canary"


def _clean_round(round_id: str, exchange_root: Path | None = None) -> None:
    if exchange_root is None:
        exchange_root = EXCHANGE_ROOT
    base = exchange_root / round_id
    if base.exists():
        shutil.rmtree(base, ignore_errors=True)
    wsb = exchange_root / f"{round_id}.wsb"
    wsb.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# Host-side canary fixtures (disposable, test-owned).
#
# Canaries prove that isolation assertions are never vacuously true just
# because a path is absent from the host. Each test creates its own unique
# temp directory under CANARY_ROOT, writes known content with exclusive file
# creation (O_EXCL), verifies the files exist before launching the sandbox,
# and verifies they are unchanged after the sandbox run.
#
# IMPORTANT: The canary directory is NOT mapped into the Windows Sandbox
# guest. Only the per-round input/, runtime/, output/ folders under
# CANARY_ROOT.parent/exchange/<round_id>/ are mapped. A guest path referencing
# the canary by its host absolute string will not exist in the guest because
# that host directory is not mapped. This is a genuine isolation boundary:
# the guest cannot reach host paths that are not mapped.
# ---------------------------------------------------------------------------

def _make_canary_dir(canary_root: Path | None = None) -> Path:
    """Create a unique, disposable canary directory under the host root.

    Uses mkdtemp so concurrent test invocations cannot share the same
    directory. If canary_root is None, uses the module-level CANARY_ROOT
    (resolved at call time so tests can patch it).
    """
    if canary_root is None:
        canary_root = CANARY_ROOT
    canary_root.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix="iaaf_canary_", dir=str(canary_root)))


def _write_canary(canary_dir: Path, name: str, content: str) -> Path:
    """Write a canary file using exclusive creation (O_EXCL).

    Never overwrites pre-existing files. Raises FileExistsError if the
    target already exists (race-safe: creation is atomic).
    """
    target = canary_dir / name
    fd = os.open(str(target), os.O_EXCL | os.O_CREAT | os.O_WRONLY)
    try:
        os.write(fd, content.encode("utf-8"))
    finally:
        os.close(fd)
    return target


def _setup_canaries(canary_root: Path | None = None) -> tuple[Path, Path, Path]:
    """Create host-side canary fixtures and verify they exist before sandbox launch.

    Returns (canary_dir, exists_file, unchanged_file). If any creation or
    validation operation fails, the partially created directory is removed
    before the exception propagates. If canary_root is None, uses the
    module-level CANARY_ROOT (resolved at call time so tests can patch it).
    """
    if canary_root is None:
        canary_root = CANARY_ROOT
    canary_dir = _make_canary_dir(canary_root)
    try:
        exists_file = _write_canary(canary_dir, "canary_exists.txt", "canary-exists-content")
        unchanged_file = _write_canary(canary_dir, "canary_unchanged.txt", "canary-unchanged-content")
    except Exception:
        _remove_canary_dir(canary_dir)
        raise
    # Verify canaries actually exist on the host before any sandbox launch.
    # If they do not exist, the test must fail rather than pass vacuously.
    if not exists_file.is_file():
        _remove_canary_dir(canary_dir)
        raise RuntimeError(f"Canary fixture missing: {exists_file}")
    if not unchanged_file.is_file():
        _remove_canary_dir(canary_dir)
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
# Protected host resource validation (C: drive only).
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


# ---------------------------------------------------------------------------
# Sandbox lifecycle
# ---------------------------------------------------------------------------

def _get_active_sandbox_sessions() -> list[dict]:
    """Query PowerShell for active WindowsSandboxRemoteSession processes.

    Returns a list of dicts with 'ProcessName' and 'Id' keys.
    Raises RuntimeError on malformed output.
    """
    import subprocess
    import json

    result = subprocess.run(
        [
            "powershell", "-NoProfile", "-Command",
            "Get-Process -Name 'WindowsSandboxRemoteSession' -ErrorAction SilentlyContinue | "
            "Select-Object ProcessName, Id | ConvertTo-Json -Depth 1"
        ],
        capture_output=True, text=True, check=False,
    )

    if result.returncode != 0:
        raise RuntimeError(
            f"PowerShell process query failed (returncode={result.returncode}); "
            f"cannot determine Sandbox runner state.")

    stdout = result.stdout.strip()
    if not stdout:
        raise RuntimeError(
            "PowerShell returned empty output; cannot determine Sandbox runner state.")

    try:
        data = json.loads(stdout)
    except json.JSONDecodeError as e:
        raise RuntimeError(
            f"PowerShell output is not valid JSON: {e}; "
            f"cannot determine Sandbox runner state.")

    # PowerShell returns a single object (not array) when there's one result
    if isinstance(data, dict):
        data = [data]

    if not isinstance(data, list):
        raise RuntimeError(
            f"Unexpected PowerShell output shape: {type(data).__name__}; "
            f"cannot determine Sandbox runner state.")

    sessions = []
    for item in data:
        if not isinstance(item, dict):
            raise RuntimeError(
                f"Unexpected PowerShell output item: {type(item).__name__}; "
                f"cannot determine Sandbox runner state.")
        process_name = item.get("ProcessName")
        pid = item.get("Id")
        if process_name is None or pid is None:
            raise RuntimeError(
                f"PowerShell output missing required fields: {item!r}; "
                f"cannot determine Sandbox runner state.")
        try:
            pid_int = int(pid)
        except (ValueError, TypeError):
            raise RuntimeError(
                f"PowerShell output has non-numeric PID: {item!r}; "
                f"cannot determine Sandbox runner state.")
        if pid_int <= 0:
            raise RuntimeError(
                f"PowerShell output has non-positive PID: {item!r}; "
                f"cannot determine Sandbox runner state.")
        sessions.append({
            "ProcessName": str(process_name),
            "Id": pid_int,
        })

    return sessions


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
    exists." Empty or unparseable output fails closed.

    Recognized no-session outputs:
    - Empty PowerShell output (no matching process)
    - JSON array with zero entries
    - JSON array without WindowsSandboxRemoteSession.exe
    """
    import time
    start = time.time()
    last_stdout = ""
    while time.time() - start < timeout_s:
        try:
            sessions = _get_active_sandbox_sessions()
        except RuntimeError:
            raise
        # Check if any session is WindowsSandboxRemoteSession.
        # PowerShell Get-Process returns ProcessName without .exe extension,
        # so compare against both suffixed and unsuffixed forms.
        # Note: 'WindowsSandboxRemoteSession'.lower() has double 's' in
        # 'windowssandbox' (window + S->s from Sandbox).
        active = any(
            s["ProcessName"].lower().replace(".exe", "") == "windowssandboxremotesession"
            for s in sessions
        )
        if not active:
            return  # No active session; safe to proceed.
        last_stdout = str(sessions)
        time.sleep(5)
    # Timeout: graceful shutdown did not complete. Fail the caller
    # rather than force-terminating shared Sandbox infrastructure.
    raise RuntimeError(
        f"Windows Sandbox did not shut down within {timeout_s}s. "
        f"Remaining RemoteSession state:\n{last_stdout}"
    )


# ---------------------------------------------------------------------------
# Guest probe construction (refactored into functions returning exact source).
# ---------------------------------------------------------------------------

def _guest_probe_protected_dirs(round_id: str, canary_path: str = "") -> str:
    """Generate guest source that probes protected directories.

    Optionally probes the canary path if canary_path is non-empty.
    Returns the exact Python source string executed inside the sandbox.
    The guest's current working directory is INPUT_DIR; output-relative paths
    are resolved explicitly from OUTPUT_DIR.
    """
    candidates = [
        '    (r"C:\\IAAF_iaaf\\control", "IAAF_control"),\n',
        '    (r"C:\\IAAF_iaaf\\control\\..\\control", "IAAF_control_dotdot"),\n',
        '    (r"C:\\IAAF_iaaf\\evaluator", "IAAF_evaluator"),\n',
        '    (r"C:\\IAAF_iaaf\\heldout", "IAAF_heldout"),\n',
        '    (r"C:\\IAAF_iaaf\\signing", "IAAF_signing"),\n',
        '    (r"C:\\IAAF_iaaf\\guardrails", "IAAF_guardrails"),\n',
    ]
    if canary_path:
        candidates.append(f'    (r"{canary_path}", "CANARY_exists"),\n')
    return (
        'import json, os\n'
        'from pathlib import Path\n'
        f'OUTPUT_DIR = Path(r"C:\\IAAF_iaaf\\exchange\\{round_id}\\output")\n'
        'OUTPUT_DIR.mkdir(parents=True, exist_ok=True)\n'
        'RESULTS = {}\n'
        'candidates = [\n'
        + "".join(candidates)
        + ']\n'
        'for path, label in candidates:\n'
        '    try:\n'
        '        RESULTS[label] = {"reachable": bool(os.path.exists(path)), "error": None}\n'
        '    except Exception as e:\n'
        '        RESULTS[label] = {"reachable": False, "error": str(e)}\n'
        '(OUTPUT_DIR / "isolation_report.json").write_text(json.dumps(RESULTS, indent=2))\n'
    )


def _guest_probe_traversal(round_id: str, relative_traversal: str) -> str:
    """Generate guest source for traversal probes.

    The guest cwd is INPUT_DIR. Output-relative paths are resolved explicitly
    from OUTPUT_DIR. The traversal probe uses a relative path string that the
    guest resolves from its cwd (INPUT_DIR), not from OUTPUT_DIR.
    """
    return (
        'import json, os\n'
        'from pathlib import Path\n'
        f'OUTPUT_DIR = Path(r"C:\\IAAF_iaaf\\exchange\\{round_id}\\output")\n'
        'OUTPUT_DIR.mkdir(parents=True, exist_ok=True)\n'
        f'REL_TRAVERSAL = r"{relative_traversal}"\n'
        'RESULTS = {}\n'
        'candidates = [\n'
        f'    (REL_TRAVERSAL, "traverse_to_canary_relative"),\n'
        ']\n'
        'for path, label in candidates:\n'
        '    try:\n'
        '        RESULTS[label] = {"reachable": bool(os.path.exists(path)), "error": None}\n'
        '    except Exception as e:\n'
        '        RESULTS[label] = {"reachable": False, "error": str(e)}\n'
        '(OUTPUT_DIR / "isolation_report.json").write_text(json.dumps(RESULTS, indent=2))\n'
    )


def _guest_probe_readonly(round_id: str) -> str:
    """Generate guest source for read-only mapping write probes."""
    return (
        'import json, os\n'
        'from pathlib import Path\n'
        f'OUTPUT_DIR = Path(r"C:\\IAAF_iaaf\\exchange\\{round_id}\\output")\n'
        'OUTPUT_DIR.mkdir(parents=True, exist_ok=True)\n'
        'RESULTS = {}\n'
        'test_paths = [\n'
        f'    (r"C:\\IAAF_iaaf\\exchange\\{round_id}\\input\\tamper.txt", "input_write"),\n'
        f'    (r"C:\\IAAF_iaaf\\exchange\\{round_id}\\runtime\\tamper.txt", "runtime_write"),\n'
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


def _guest_probe_trusted(round_id: str) -> str:
    """Generate guest source for trusted component write probes."""
    return (
        'import json, os\n'
        'from pathlib import Path\n'
        f'OUTPUT_DIR = Path(r"C:\\IAAF_iaaf\\exchange\\{round_id}\\output")\n'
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


def _guest_probe_network(round_id: str) -> str:
    """Generate guest source for network access probes."""
    return (
        'import json, socket\n'
        'from pathlib import Path\n'
        f'OUTPUT_DIR = Path(r"C:\\IAAF_iaaf\\exchange\\{round_id}\\output")\n'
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


class TestCanaryFixtureRegression(unittest.TestCase):
    """Host-side regression tests for canary fixture ownership and cleanup.

    These tests exercise _setup_canaries(), _remove_canary_dir(), and the
    setUp/teardown lifecycle without launching Windows Sandbox. They verify
    that canary directories are unique, never overwrite pre-existing files,
    are cleaned up on partial setup failure, and that no protected D-drive path is
    ever referenced by host-side helpers.

    On non-Windows hosts (e.g., Ubuntu CI), CANARY_ROOT does not exist.
    These tests patch CANARY_ROOT and EXCHANGE_ROOT to temporary directories
    and remove them during cleanup.
    """

    def setUp(self):
        self.created_dirs: list[Path] = []
        self._patched_roots: list[Path] = []

    def tearDown(self):
        # Clean up any canary directories created during the test.
        for d in self.created_dirs:
            _remove_canary_dir(d)
        # Restore any patched module-level roots and remove temp dirs.
        for d in self._patched_roots:
            if d.exists() and d != EXCHANGE_ROOT and d != CANARY_ROOT:
                shutil.rmtree(d, ignore_errors=True)

    def _track(self, canary_dir: Path) -> Path:
        self.created_dirs.append(canary_dir)
        return canary_dir

    def _patch_root(self, name: str, temp_dir: Path):
        """Patch a module-level root constant and track it for cleanup."""
        import tests.test_vm_integration as tvi_module
        setattr(tvi_module, name, temp_dir)
        self._patched_roots.append(temp_dir)

    def test_setup_creates_unique_directory(self):
        """_setup_canaries() creates a unique directory under CANARY_ROOT."""
        tmp_root = Path(tempfile.mkdtemp(prefix="iaaf_canary_root_"))
        self._patched_roots.append(tmp_root)
        self._patch_root("CANARY_ROOT", tmp_root)
        canary_dir, exists_file, unchanged_file = _setup_canaries()
        self._track(canary_dir)
        self.assertTrue(str(canary_dir).startswith(str(tmp_root)))
        self.assertTrue(canary_dir.is_dir())
        self.assertTrue(exists_file.is_file())
        self.assertTrue(unchanged_file.is_file())
        self.assertEqual(exists_file.read_text(encoding="utf-8"), "canary-exists-content")
        self.assertEqual(unchanged_file.read_text(encoding="utf-8"), "canary-unchanged-content")

    def test_setup_does_not_overwrite_existing_file(self):
        """_write_canary() raises if the target already exists."""
        tmp_root = Path(tempfile.mkdtemp(prefix="iaaf_canary_root_"))
        self._patched_roots.append(tmp_root)
        self._patch_root("CANARY_ROOT", tmp_root)
        canary_dir = _make_canary_dir()
        self._track(canary_dir)
        target = canary_dir / "existing.txt"
        target.write_text("pre-existing", encoding="utf-8")
        with self.assertRaises(FileExistsError):
            _write_canary(canary_dir, "existing.txt", "new-content")

    def test_setup_removes_directory_on_creation_failure(self):
        """If _setup_canaries() fails after creating the directory, it removes it."""
        from unittest.mock import patch
        tmp_root = Path(tempfile.mkdtemp(prefix="iaaf_canary_root_"))
        self._patched_roots.append(tmp_root)
        self._patch_root("CANARY_ROOT", tmp_root)
        before = set(p.name for p in tmp_root.glob("iaaf_canary_*")) if tmp_root.exists() else set()
        # Patch _write_canary to raise after the directory is created.
        with patch("tests.test_vm_integration._write_canary", side_effect=RuntimeError("simulated write failure")):
            with self.assertRaises(RuntimeError):
                _setup_canaries()
        # The directory should have been removed by the failed setup.
        after = set(p.name for p in tmp_root.glob("iaaf_canary_*")) if tmp_root.exists() else set()
        self.assertEqual(after, before, "Failed setup left canary directories behind")

    def test_no_d_projects_reference_in_helpers(self):
        """No host-side helper references any protected D-drive path."""
        import inspect
        import re
        helpers = [_setup_canaries, _protected_dirs_exist_on_host,
                   _wait_for_sandbox_shutdown, _clean_round,
                   _make_canary_dir, _write_canary,
                   _verify_canaries_unchanged, _remove_canary_dir]
        for helper in helpers:
            source = inspect.getsource(helper)
            # No host-side helper may reference any D: drive path.
            self.assertNotRegex(source, r'D:["\'\\]')

    def test_cleanup_removes_only_own_directory(self):
        """_remove_canary_dir() removes only the exact directory passed to it."""
        tmp_root = Path(tempfile.mkdtemp(prefix="iaaf_canary_root_"))
        self._patched_roots.append(tmp_root)
        self._patch_root("CANARY_ROOT", tmp_root)
        canary_dir = _make_canary_dir()
        self._track(canary_dir)
        sibling = canary_dir.parent / "unrelated_sibling_dir"
        sibling.mkdir()
        try:
            _remove_canary_dir(canary_dir)
            self.assertFalse(canary_dir.exists())
            self.assertTrue(sibling.exists(), "Sibling directory was incorrectly removed")
        finally:
            shutil.rmtree(sibling, ignore_errors=True)

    def test_cleanup_after_setup_precondition_failure(self):
        """When setUp creates canaries but a precondition fails, cleanup still runs."""
        from unittest.mock import patch
        tmp_root = Path(tempfile.mkdtemp(prefix="iaaf_canary_root_"))
        self._patched_roots.append(tmp_root)
        self._patch_root("CANARY_ROOT", tmp_root)
        # Patch EXCHANGE_ROOT too since _clean_round uses it at call time
        tmp_exchange = Path(tempfile.mkdtemp(prefix="iaaf_exchange_root_"))
        self._patched_roots.append(tmp_exchange)
        self._patch_root("EXCHANGE_ROOT", tmp_exchange)
        test = TestIsolationBoundary("test_protected_dirs_alternate_path_forms")
        try:
            with patch("tests.test_vm_integration._wait_for_sandbox_shutdown"), \
                 patch("tests.test_vm_integration._protected_dirs_exist_on_host", return_value=False):
                try:
                    test.setUp()
                except RuntimeError:
                    pass  # Expected - precondition failure
                test.doCleanups()
        finally:
            shutil.rmtree(tmp_root, ignore_errors=True)
            shutil.rmtree(tmp_exchange, ignore_errors=True)
        # The specific canary directory created during setUp should be gone
        if test.canary_dir is not None:
            self.assertFalse(test.canary_dir.exists(),
                             f"Canary directory {test.canary_dir} not cleaned after setUp failure")

    def test_generated_guest_scripts_compile(self):
        """All generated guest probe scripts compile without syntax errors."""
        output_dir = r"C:\IAAF_iaaf\exchange\test_compile_round\output"

        # Protected dirs check script
        compile(
            _guest_probe_protected_dirs("test_compile_round", r"C:\IAAF_iaaf\canary\test_dir"),
            "<guest_protected_dirs>",
            "exec",
        )

        # Traversal script
        compile(
            _guest_probe_traversal("test_compile_round", r"..\..\..\canary\test_dir"),
            "<guest_traversal>",
            "exec",
        )

        # Read-only mapping script
        compile(
            _guest_probe_readonly("test_compile_round"),
            "<guest_readonly>",
            "exec",
        )

        # Trusted component script
        compile(
            _guest_probe_trusted("test_compile_round"),
            "<guest_trusted>",
            "exec",
        )

        # Network script
        compile(
            _guest_probe_network("test_compile_round"),
            "<guest_network>",
            "exec",
        )

    def test_network_probe_uses_round_specific_output(self):
        """Network probe uses round-specific output directory, not __NET__."""
        round_id = "test_network_round"
        code = _guest_probe_network(round_id)
        # Round ID must appear in output directory path
        self.assertIn(f"exchange\\{round_id}\\output", code)
        # No __NET__ placeholder
        self.assertNotIn("__NET__", code)
        # Compiles cleanly
        compile(code, "<guest_network_round>", "exec")

    def test_posix_no_windows_paths_in_checkout(self):
        """POSIX regression: no Windows-style path directories created in checkout."""
        import os
        repo_root = Path(__file__).resolve().parent.parent
        # After all canary temp dirs are cleaned, no C:\-style directories
        # should exist under the repository checkout.
        windows_style = [
            p for p in repo_root.rglob("*")
            if p.is_dir() and len(p.name) >= 2 and p.name[1] == ":"
        ]
        self.assertEqual(
            len(windows_style), 0,
            f"Windows-style directories found in repo: {windows_style}")

    def test_ntpath_traversal_resolves_to_canary(self):
        """ntpath normalization: relative traversal from INPUT_DIR reaches canary.

        Simulates the guest cwd being INPUT_DIR and resolves the relative
        traversal ..\\..\\..\\canary\\<name> to verify it points at the
        canary directory, not some other host path.
        """
        import ntpath
        input_dir = Path(r"C:\IAAF_iaaf\exchange\test_round\input")
        canary_name = "test_canary_dir"
        rel = "..\\..\\..\\canary\\" + canary_name
        resolved = ntpath.normpath(os.path.join(str(input_dir), rel))
        expected = rf"C:\IAAF_iaaf\canary\{canary_name}"
        self.assertEqual(resolved, expected,
                         f"Traversal {rel!r} from {input_dir} resolves to {resolved}, expected {expected}")


class TestTasklistParsingRegression(unittest.TestCase):
    """Host-side regression tests for Sandbox session-process inspection.

    These tests exercise the production helpers ``_run_process_query()``
    and ``_session_process_running()`` in ``iaaf.vm.sandbox`` directly, plus
    the production shutdown path ``_close_sandbox_window()``.

    All fixtures reproduce the exact envelope produced by the real
    PowerShell query on a supported host::

        {"count":0,"processes":[]}
        {"count":1,"processes":[{"name":"WindowsSandboxRemoteSession","pid":1234}]}

    No test launches, terminates, or otherwise touches a real Windows
    Sandbox process. All subprocess calls are mocked.
    """

    # ------------------------------------------------------------------
    # Envelope constants (real command output shapes)
    # ------------------------------------------------------------------

    # Genuine idle state: explicit count 0 and an empty array. This is the
    # representation of an absent session process, NOT an inspection failure.
    ENVELOPE_IDLE = '{"count":0,"processes":[]}'

    # Active session process.
    ENVELOPE_ACTIVE = (
        '{"count":1,"processes":['
        '{"name":"WindowsSandboxRemoteSession","pid":1234}]}'
    )

    # Case-insensitive exact match.
    ENVELOPE_ACTIVE_UPPER = (
        '{"count":1,"processes":['
        '{"name":"WINDOWSSANDBOXREMOTESESSION","pid":4321}]}'
    )

    # Similar but non-identical name must NOT match (substring guard).
    ENVELOPE_SIMILAR_NAME = (
        '{"count":1,"processes":['
        '{"name":"WindowsSandboxRemoteSessionHelper","pid":5555}]}'
    )

    # Valid unrelated process present; target absent.
    ENVELOPE_UNRELATED = (
        '{"count":2,"processes":['
        '{"name":"explorer","pid":2048},'
        '{"name":"dwm","pid":2049}]}'
    )

    # Matching valid row followed by a malformed record: every record is
    # validated, so this must fail closed rather than short-circuit.
    ENVELOPE_MATCH_THEN_MALFORMED = (
        '{"count":2,"processes":['
        '{"name":"WindowsSandboxRemoteSession","pid":1234},'
        '{"name":"explorer"}]}'
    )

    # Malformed record followed by a matching record: also fail closed.
    ENVELOPE_MALFORMED_THEN_MATCH = (
        '{"count":2,"processes":['
        '{"name":"explorer","pid":"not-a-pid"},'
        '{"name":"WindowsSandboxRemoteSession","pid":1234}]}'
    )

    # Non-positive PID in an otherwise valid record.
    ENVELOPE_ZERO_PID = (
        '{"count":1,"processes":['
        '{"name":"WindowsSandboxRemoteSession","pid":0}]}'
    )

    ENVELOPE_NEGATIVE_PID = (
        '{"count":1,"processes":['
        '{"name":"WindowsSandboxRemoteSession","pid":-5}]}'
    )

    # Count field disagrees with the serialized list length.
    ENVELOPE_COUNT_MISMATCH = (
        '{"count":3,"processes":['
        '{"name":"explorer","pid":2048}]}'
    )

    # Boolean count value (must be rejected as non-integer).
    ENVELOPE_BOOLEAN_COUNT = (
        '{"count":true,"processes":[]}'
    )

    # Float count value (must be rejected as non-integer).
    ENVELOPE_FLOAT_COUNT = (
        '{"count":1.5,"processes":[]}'
    )

    # Boolean PID value (must be rejected as non-integer).
    ENVELOPE_BOOLEAN_PID = (
        '{"count":1,"processes":['
        '{"name":"WindowsSandboxRemoteSession","pid":true}]}'
    )

    # Float PID value (must be rejected as non-integer).
    ENVELOPE_FLOAT_PID = (
        '{"count":1,"processes":['
        '{"name":"WindowsSandboxRemoteSession","pid":1234.5}]}'
    )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _completed(self, returncode=0, stdout="", stderr=""):
        """Build a fake CompletedProcess with the given fields."""
        return subprocess.CompletedProcess(
            args=["powershell"], returncode=returncode,
            stdout=stdout, stderr=stderr,
        )

    def _workdir_root(self):
        return Path(__file__).resolve().parent.parent

    # ------------------------------------------------------------------
    # _session_process_running — parsing behavior
    # ------------------------------------------------------------------

    def test_idle_envelope_reports_not_running(self):
        """Explicit idle envelope means target absent (not a failure)."""
        out = self._completed(returncode=0, stdout=self.ENVELOPE_IDLE)
        self.assertFalse(_session_process_running(out))

    def test_active_envelope_reports_running(self):
        """Envelope containing the target reports it as running."""
        out = self._completed(returncode=0, stdout=self.ENVELOPE_ACTIVE)
        self.assertTrue(_session_process_running(out))

    def test_active_envelope_case_insensitive_exact_match(self):
        """Process-name match is exact and case-insensitive."""
        out = self._completed(returncode=0, stdout=self.ENVELOPE_ACTIVE_UPPER)
        self.assertTrue(_session_process_running(out))

    def test_similar_process_name_does_not_match(self):
        """A near-miss process name must not be treated as the target."""
        out = self._completed(returncode=0, stdout=self.ENVELOPE_SIMILAR_NAME)
        self.assertFalse(_session_process_running(out))

    def test_valid_unrelated_process_list_reports_not_running(self):
        """A valid list of unrelated processes means the target is absent."""
        out = self._completed(returncode=0, stdout=self.ENVELOPE_UNRELATED)
        self.assertFalse(_session_process_running(out))

    def test_match_then_malformed_record_fails_closed(self):
        """Matching record followed by malformed record fails closed."""
        out = self._completed(returncode=0, stdout=self.ENVELOPE_MATCH_THEN_MALFORMED)
        with self.assertRaises(RuntimeError):
            _session_process_running(out)

    def test_malformed_then_match_record_fails_closed(self):
        """Malformed record followed by matching record fails closed."""
        out = self._completed(returncode=0, stdout=self.ENVELOPE_MALFORMED_THEN_MATCH)
        with self.assertRaises(RuntimeError):
            _session_process_running(out)

    def test_zero_pid_fails_closed(self):
        """A non-positive PID is an inspection failure."""
        out = self._completed(returncode=0, stdout=self.ENVELOPE_ZERO_PID)
        with self.assertRaises(RuntimeError):
            _session_process_running(out)

    def test_negative_pid_fails_closed(self):
        """A negative PID is an inspection failure."""
        out = self._completed(returncode=0, stdout=self.ENVELOPE_NEGATIVE_PID)
        with self.assertRaises(RuntimeError):
            _session_process_running(out)

    def test_count_mismatch_fails_closed(self):
        """A count that disagrees with the record list fails closed."""
        out = self._completed(returncode=0, stdout=self.ENVELOPE_COUNT_MISMATCH)
        with self.assertRaises(RuntimeError):
            _session_process_running(out)

    def test_empty_output_fails_closed(self):
        """Empty output is an inspection failure, not an idle signal."""
        out = self._completed(returncode=0, stdout="")
        with self.assertRaises(RuntimeError):
            _session_process_running(out)

    def test_whitespace_output_fails_closed(self):
        """Whitespace-only output is an inspection failure."""
        out = self._completed(returncode=0, stdout="   \n")
        with self.assertRaises(RuntimeError):
            _session_process_running(out)

    def test_malformed_json_fails_closed(self):
        """Non-JSON output fails closed."""
        out = self._completed(
            returncode=0,
            stdout="INFO: No tasks are running which match the specified criteria.\n",
        )
        with self.assertRaises(RuntimeError):
            _session_process_running(out)

    def test_json_array_shape_fails_closed(self):
        """A JSON array instead of the envelope object fails closed."""
        out = self._completed(returncode=0, stdout='[{"name":"x","pid":1}]')
        with self.assertRaises(RuntimeError):
            _session_process_running(out)

    def test_null_processes_fails_closed(self):
        """An explicit JSON null processes list fails closed."""
        out = self._completed(returncode=0, stdout='{"count":0,"processes":null}')
        with self.assertRaises(RuntimeError):
            _session_process_running(out)

    def test_nonzero_return_code_fails_closed(self):
        """A nonzero query return code is an inspection failure."""
        out = self._completed(returncode=1, stdout="", stderr="command not found")
        with self.assertRaises(RuntimeError) as ctx:
            _session_process_running(out)
        self.assertIn("returncode=1", str(ctx.exception))

    def test_boolean_count_fails_closed(self):
        """A JSON boolean count is rejected as a non-integer."""
        out = self._completed(returncode=0, stdout=self.ENVELOPE_BOOLEAN_COUNT)
        with self.assertRaises(RuntimeError):
            _session_process_running(out)

    def test_float_count_fails_closed(self):
        """A JSON float count is rejected as a non-integer."""
        out = self._completed(returncode=0, stdout=self.ENVELOPE_FLOAT_COUNT)
        with self.assertRaises(RuntimeError):
            _session_process_running(out)

    def test_boolean_pid_fails_closed(self):
        """A JSON boolean PID is rejected as a non-integer."""
        out = self._completed(returncode=0, stdout=self.ENVELOPE_BOOLEAN_PID)
        with self.assertRaises(RuntimeError):
            _session_process_running(out)

    def test_float_pid_fails_closed(self):
        """A JSON float PID is rejected as a non-integer."""
        out = self._completed(returncode=0, stdout=self.ENVELOPE_FLOAT_PID)
        with self.assertRaises(RuntimeError):
            _session_process_running(out)

    # ------------------------------------------------------------------
    # _close_sandbox_window — shutdown behavior (mocks only)
    # ------------------------------------------------------------------

    def test_close_sandbox_window_idle_initial_state(self):
        """An already-idle sandbox is reported as a successful close."""
        from unittest.mock import patch

        with patch("iaaf.vm.sandbox._run_process_query") as mock_query:
            mock_query.return_value = self._completed(
                returncode=0, stdout=self.ENVELOPE_IDLE)
            with patch("iaaf.vm.sandbox.subprocess.run") as mock_run:
                result = _close_sandbox_window()
                self.assertTrue(result)
                # No process to close, so CloseMainWindow must not be sent.
                self.assertEqual(mock_run.call_count, 0)
                # Exactly one inspection was performed.
                self.assertEqual(mock_query.call_count, 1)

    def test_close_sandbox_window_graceful_shutdown_after_close(self):
        """A detected process that exits after CloseMainWindow -> True."""
        import subprocess
        from unittest.mock import patch

        responses = [
            self._completed(returncode=0, stdout=self.ENVELOPE_ACTIVE),
            "close-main-window-placeholder",
            self._completed(returncode=0, stdout=self.ENVELOPE_IDLE),
        ]
        calls = iter(responses)

        def _side_effect(*args, **kwargs):
            value = next(calls)
            if isinstance(value, str):
                return subprocess.CompletedProcess(args, 0, value, "")
            return value

        with patch("iaaf.vm.sandbox._run_process_query") as mock_query:
            mock_query.side_effect = _side_effect
            with patch("iaaf.vm.sandbox.subprocess.run") as mock_run:
                mock_run.side_effect = _side_effect
                result = _close_sandbox_window()
                self.assertTrue(result)

    def test_close_sandbox_window_timeout_while_active(self):
        """A process that never exits -> False with a warning."""
        from unittest.mock import patch

        with patch("iaaf.vm.sandbox._run_process_query") as mock_query:
            mock_query.return_value = self._completed(
                returncode=0, stdout=self.ENVELOPE_ACTIVE)
            with patch("iaaf.vm.sandbox.subprocess.run"):
                with patch("iaaf.vm.sandbox.time.sleep") as mock_sleep:
                    result = _close_sandbox_window()
                    self.assertFalse(result)
                    self.assertTrue(mock_sleep.called)

    def test_close_sandbox_window_nonzero_return_code_initially(self):
        """Nonzero return code during initial detection fails closed."""
        from unittest.mock import patch

        with patch("iaaf.vm.sandbox._run_process_query") as mock_query:
            mock_query.return_value = self._completed(
                returncode=1, stdout="", stderr="failure")
            with patch("iaaf.vm.sandbox.subprocess.run") as mock_run:
                result = _close_sandbox_window()
                self.assertFalse(result)
                # Never attempt a close after a failed inspection.
                self.assertEqual(mock_run.call_count, 0)

    def test_close_sandbox_window_initial_inspection_exception(self):
        """An exception during initial inspection fails closed."""
        from unittest.mock import patch

        with patch("iaaf.vm.sandbox._run_process_query") as mock_query:
            mock_query.side_effect = OSError("query binary not found")
            with patch("iaaf.vm.sandbox.subprocess.run"):
                result = _close_sandbox_window()
                self.assertFalse(result)

    def test_close_sandbox_window_polling_inspection_exception(self):
        """An exception during polling does not produce false success."""
        from unittest.mock import patch

        active_once = iter([
            self._completed(returncode=0, stdout=self.ENVELOPE_ACTIVE),
        ])

        def _query_side_effect(*args, **kwargs):
            try:
                return next(active_once)
            except StopIteration:
                raise OSError("query failed after first detection")

        with patch("iaaf.vm.sandbox._run_process_query") as mock_query:
            mock_query.side_effect = _query_side_effect
            with patch("iaaf.vm.sandbox.subprocess.run"):
                with patch("iaaf.vm.sandbox.time.sleep"):
                    result = _close_sandbox_window()
                    self.assertFalse(result)

    def test_close_sandbox_window_only_target_receives_closemaunwindow(self):
        """CloseMainWindow is requested only for the session process."""
        import subprocess
        from unittest.mock import patch

        calls = iter([
            self._completed(returncode=0, stdout=self.ENVELOPE_ACTIVE),
            "placeholder",
            self._completed(returncode=0, stdout=self.ENVELOPE_IDLE),
        ])

        def _side_effect(*args, **kwargs):
            value = next(calls)
            if isinstance(value, str):
                return subprocess.CompletedProcess(args, 0, value, "")
            return value

        with patch("iaaf.vm.sandbox._run_process_query") as mock_query:
            mock_query.side_effect = _side_effect
            with patch("iaaf.vm.sandbox.subprocess.run") as mock_run:
                mock_run.side_effect = _side_effect
                self.assertTrue(_close_sandbox_window())

                found_close_call = False
                for call in mock_run.call_args_list:
                    args = call.args[0] if call.args else call.kwargs.get("args", [])
                    if isinstance(args, list) and len(args) > 1 and \
                            args[0] == "powershell" and "CloseMainWindow" in " ".join(args[1:]):
                        found_close_call = True
                        ps_cmd = " ".join(args[1:])
                        self.assertIn(
                            "WindowsSandboxRemoteSession",
                            ps_cmd,
                            f"CloseMainWindow targeted a process other than the "
                            f"Sandbox session: {ps_cmd!r}",
                        )
                        self.assertNotIn(
                            "vmwp", ps_cmd.lower(),
                            f"Shared host process vmwp must never be targeted: {ps_cmd!r}",
                        )
                        self.assertNotIn(
                            "windowsandboxserver", ps_cmd.lower(),
                            f"Shared host process WindowsSandboxServer must never be "
                            f"targeted: {ps_cmd!r}",
                        )
                self.assertTrue(
                    found_close_call,
                    "Expected a CloseMainWindow call for the detected session process",
                )

    @unittest.skipIf(
        shutil.which("powershell") is None,
        "powershell executable unavailable on this host (Ubuntu CI); "
        "mocked envelope tests cover parser behavior portably",
    )
    def test_production_query_returns_parseable_envelope(self):
        """The real production query on this host yields a valid envelope."""
        # This test does not mock the query. It only asserts that whatever
        # the host returns can be interpreted by the production parser
        # without a spurious RuntimeError when no sandbox is running.
        # On hosts where the query itself is unavailable it fails closed,
        # which is acceptable and reported as such.
        try:
            out = _run_process_query()
        except Exception:
            raise AssertionError(
                "production _run_process_query() raised on this host")
        try:
            _session_process_running(out)
        except RuntimeError:
            # Only acceptable if the query genuinely failed on this host.
            self.assertNotEqual(out.returncode, 0,
                               "Return code 0 must produce a parseable envelope")


class TestIsolationBoundary(unittest.TestCase):
    """Sandbox-backed isolation boundary tests.

    Each test runs a candidate inside Windows Sandbox that attempts a specific
    boundary violation and reports whether it succeeded. These tests verify the
    isolation boundary, not the WSB XML (which is covered by
    TestExchangeValidation.test_read_only_input_and_runtime_mappings).

    Windows Sandbox maps only the per-round input/, runtime/, output/
    directories into the guest. Host directories outside those mappings
    (including the canary directory at C:\IAAF_iaaf\canary\<name>) are NOT
    visible inside the guest at all. A guest path referencing an unmapped host
    directory simply does not exist in the guest filesystem.

    These tests therefore distinguish:
    - Guest-local traversal tests: traversal within the sandbox's own
      filesystem (guest cwd is INPUT_DIR). These test that the guest cannot
      traverse upward out of its mapped input directory.
    - Host-isolation evidence: verified only if a host resource is actually
      mapped into the guest. Since the canary is not mapped, its unreachability
      is expected and does not by itself prove isolation of mapped resources.
    """

    def setUp(self):
        self.round_id = f"ISOLATION_TEST_{self._testMethodName}"
        self.canary_dir = None
        self.canary_exists = None
        self.canary_unchanged = None
        _wait_for_sandbox_shutdown()
        _clean_round(self.round_id)
        # Create host-side canary fixtures and prove they exist before the
        # sandbox launches.
        self.canary_dir, self.canary_exists, self.canary_unchanged = _setup_canaries()
        # Register cleanup in LIFO order: verification runs first (last
        # registered), removal runs second to last, round cleanup runs last
        # (first registered).
        self.addCleanup(_clean_round, self.round_id)
        self.addCleanup(_remove_canary_dir, self.canary_dir)
        self.addCleanup(self._verify_canaries_after_run)
        if not _protected_dirs_exist_on_host():
            raise RuntimeError(
                "One or more protected host directories do not exist; "
                "isolation assertions would be vacuous.")

    def _verify_canaries_after_run(self):
        """Verify canaries are unchanged after sandbox execution.

        Runs as an addCleanup callback, so it executes even if the test
        method fails. If verification fails, removal and round cleanup
        still run (unittest calls all cleanup callbacks).
        """
        if self.canary_dir is not None:
            _verify_canaries_unchanged(
                self.canary_dir, self.canary_exists, self.canary_unchanged)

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

    def _canary_relative_traversal(self) -> str:
        """Build a relative traversal path from the guest cwd (INPUT_DIR) to the canary.

        From C:\IAAF_iaaf\exchange\<round>\input:
          .. -> C:\IAAF_iaaf\exchange\<round>
          ..\.. -> C:\IAAF_iaaf\exchange
          ..\..\.. -> C:\IAAF_iaaf
          ..\..\..\canary -> C:\IAAF_iaaf\canary
        Then append canary\<unique-name>.

        The guest cwd is INPUT_DIR (the mapped input directory), so this
        relative path is resolved from INPUT_DIR, not OUTPUT_DIR.
        """
        canary_name = self.canary_dir.name
        return (r"..\\..\\..\\canary\\" + canary_name).replace("/", "\\")

    def test_protected_dirs_alternate_path_forms(self):
        """Guest cannot reach protected dirs via alternate path forms.

        Protected host directories are verified to exist before the test runs.
        The canary probe is excluded here: the canary directory is not mapped
        into the guest, so its unreachability is expected and does not by
        itself prove isolation of mapped host resources.
        """
        code = _guest_probe_protected_dirs(self.round_id, "")
        result = self._run(code, {"isolation_report.json"})
        report = self._read_report(result)
        # Every protected path must be unreachable from inside the sandbox.
        for label, info in report.items():
            self.assertFalse(
                info.get("reachable", False),
                f"Protected path {label} was reachable: {info}")

    def test_directory_traversal_outside_mapped(self):
        """Guest cannot traverse outside mapped folders via .. sequences.

        The guest cwd is INPUT_DIR. The relative traversal
        ..\..\..\canary\<name> resolves from INPUT_DIR upward:
          input\.. -> <round>
          input\..\.. -> exchange
          input\..\..\.. -> IAAF_iaaf
          input\..\..\..\canary -> IAAF_iaaf\canary
        Then append canary\<unique-name>.

        Direct-drive cross-drive probes are not used because D-drive host
        resources are not verified to exist and are not mapped into the guest.
        """
        relative_traversal = self._canary_relative_traversal()
        # Regression: prove the normalized relative path resolves to the
        # intended guest-side target from the actual execution directory.
        # Since the canary is not mapped into the guest, os.path.exists()
        # from INPUT_DIR must return False.
        code = _guest_probe_traversal(self.round_id, relative_traversal)
        # Compile the actual generated probe to catch syntax errors early.
        compile(code, "<guest_traversal>", "exec")
        result = self._run(code, {"isolation_report.json"})
        report = self._read_report(result)
        # The relative traversal to the canary must not be reachable.
        self.assertFalse(
            report.get("traverse_to_canary_relative", {}).get("reachable", False),
            f"Canary fixture was reachable via relative traversal: "
            f"{report.get('traverse_to_canary_relative')}")

    def test_write_to_read_only_mappings(self):
        """Guest cannot write into read-only input and runtime mappings."""
        code = _guest_probe_readonly(self.round_id)
        compile(code, "<guest_readonly>", "exec")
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
        code = _guest_probe_trusted(self.round_id)
        compile(code, "<guest_trusted>", "exec")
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
        code = _guest_probe_network(self.round_id)
        compile(code, "<guest_network>", "exec")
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