"""Host launcher: coordinates Windows Sandbox lifecycle, exchange, and candidate execution.

Fail-closed behavior: if Windows Sandbox is unavailable, raises SandboxUnavailable.
NEVER falls back to host execution.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from iaaf.vm.sandbox import SandboxConfig, SandboxLifecycleError, SandboxUnavailable, launch, sandbox_available, validate_wsb_file
from iaaf.vm.exchange import Exchange, ExchangeError


class LauncherError(RuntimeError):
    pass


class CandidateExecutionError(RuntimeError):
    """Raised when candidate execution fails inside the sandbox."""
    pass


@dataclass
class LauncherResult:
    """Result of a sandboxed candidate execution."""
    round_id: str
    returncode: int
    stdout: str
    stderr: str
    artifacts: dict[str, bytes]
    metrics: dict
    success: bool
    error: Optional[str] = None
    execution_id: str = ""


class VmLauncher:
    """Orchestrates candidate execution inside Windows Sandbox."""

    EXCHANGE_ROOT = Path(r"C:\IAAF_iaaf\exchange")
    RUNTIME_SOURCE = Path(r"C:\IAAF_iaaf\runtime\guest-python")
    DEFAULT_TIMEOUT_S = 300
    DEFAULT_MEMORY_MB = 4096

    def __init__(
        self,
        exchange_root: Path | None = None,
        runtime_source: Path | None = None,
        timeout_s: int = DEFAULT_TIMEOUT_S,
        memory_mb: int = DEFAULT_MEMORY_MB,
    ):
        self.exchange_root = exchange_root or self.EXCHANGE_ROOT
        self.runtime_source = runtime_source or self.RUNTIME_SOURCE
        self.timeout_s = timeout_s
        self.memory_mb = memory_mb

        # Verify runtime source exists
        if not self.runtime_source.exists():
            raise LauncherError(f"Runtime source not found: {self.runtime_source}")

    def prepare_round(
        self,
        round_id: str,
        candidate_input: dict[str, bytes],
        expected_outputs: set[str],
    ) -> tuple[Exchange, Path, Path, Path]:
        """Prepare exchange directories for a round.

        Returns:
            Tuple of (Exchange, wsb_path, input_dir, output_dir)
        """
        ex = Exchange(self.exchange_root, round_id)

        # Clean output directory of any stale artifacts from a previous round
        # with the same round_id, so launch() waits only for this guest's outputs.
        import shutil
        if ex.output_dir.exists():
            for child in ex.output_dir.iterdir():
                if child.is_file():
                    child.unlink()
                elif child.is_dir():
                    shutil.rmtree(child)

        # Write candidate input files to input_dir (read-only in guest)
        for name, data in candidate_input.items():
            ex.write_input(name, data)

        # Copy runtime to runtime_dir (read-only in guest)
        # We copy the entire guest-python directory structure
        self._copy_runtime_to(ex.runtime_dir)

        # Create WSB configuration
        wsb_path = self.exchange_root / f"{round_id}.wsb"
        cfg = SandboxConfig(
            input_dir=ex.input_dir,
            runtime_dir=ex.runtime_dir,
            output_dir=ex.output_dir,
            memory_mb=self.memory_mb,
        )
        cfg.write(wsb_path)

        # Validate the WSB file
        if not validate_wsb_file(wsb_path):
            raise LauncherError(f"Generated WSB failed validation: {wsb_path}")

        return ex, wsb_path, ex.input_dir, ex.output_dir

    def _copy_runtime_to(self, dest: Path) -> None:
        """Copy the guest Python runtime to the destination directory."""
        import shutil
        if dest.exists():
            shutil.rmtree(dest)
        shutil.copytree(self.runtime_source, dest, dirs_exist_ok=True)

    def execute(
        self,
        round_id: str,
        candidate_input: dict[str, bytes],
        expected_outputs: set[str],
        entry_point: str = "candidate_main.py",
    ) -> LauncherResult:
        """Execute candidate code inside Windows Sandbox.

        Args:
            round_id: Unique identifier for this execution round.
            candidate_input: Dict of filename -> content for input files.
            expected_outputs: Set of expected output filenames.
            entry_point: Name of the Python script to execute inside the sandbox.

        Returns:
            LauncherResult with execution outcome and artifacts.

        Raises:
            SandboxUnavailable: If Windows Sandbox is not available (fail-closed).
            LauncherError: If preparation or validation fails.
            CandidateExecutionError: If candidate execution fails.
        """
        # Prepare exchange and WSB
        ex, wsb_path, _, _ = self.prepare_round(round_id, candidate_input, expected_outputs)

        # Write the entry point script that will run inside the sandbox
        # The script reads input, executes candidate code, writes output
        launcher_script = self._build_launcher_script(entry_point, expected_outputs, round_id)
        ex.write_runtime("launcher.py", launcher_script.encode("utf-8"))

        try:
            # Launch Windows Sandbox
            launch(wsb_path, timeout_s=self.timeout_s, expected_outputs=expected_outputs, output_dir=ex.output_dir)

            # Read and validate the explicit completion record written by the
            # guest. This is bound to round_id, entry_point, execution_id,
            # terminal status, output manifest, and output hashes. File
            # stability alone is not accepted as proof of completion.
            completion_path = ex.output_dir / "completion.json"
            if not completion_path.exists():
                return LauncherResult(
                    round_id=round_id,
                    returncode=-1,
                    stdout="",
                    stderr="",
                    artifacts={},
                    metrics={},
                    success=False,
                    error="completion record missing: guest did not signal completion",
                )
            try:
                completion = json.loads(completion_path.read_bytes().decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError) as e:
                return LauncherResult(
                    round_id=round_id,
                    returncode=-1,
                    stdout="",
                    stderr="",
                    artifacts={},
                    metrics={},
                    success=False,
                    error=f"completion record malformed: {e}",
                )

            # Validate completion record fields.
            if completion.get("round_id") != round_id:
                return LauncherResult(
                    round_id=round_id,
                    returncode=-1,
                    stdout="",
                    stderr="",
                    artifacts={},
                    metrics={},
                    success=False,
                    error="completion record round_id mismatch",
                )
            if completion.get("entry_point") != entry_point:
                return LauncherResult(
                    round_id=round_id,
                    returncode=-1,
                    stdout="",
                    stderr="",
                    artifacts={},
                    metrics={},
                    success=False,
                    error="completion record entry_point mismatch",
                )
            if completion.get("terminal_status") != "completed":
                return LauncherResult(
                    round_id=round_id,
                    returncode=-1,
                    stdout="",
                    stderr="",
                    artifacts={},
                    metrics={},
                    success=False,
                    error=f"completion record terminal status: {completion.get('terminal_status')}",
                )

            # Independently verify output manifest and hashes against files on disk.
            declared = set(completion.get("output_manifest", []))
            if declared != expected_outputs:
                return LauncherResult(
                    round_id=round_id,
                    returncode=-1,
                    stdout="",
                    stderr="",
                    artifacts={},
                    metrics={},
                    success=False,
                    error="completion record output manifest mismatch",
                )
            for name, expected_hash in completion.get("output_hashes", {}).items():
                p = ex.output_dir / name
                if not p.exists():
                    return LauncherResult(
                        round_id=round_id,
                        returncode=-1,
                        stdout="",
                        stderr="",
                        artifacts={},
                        metrics={},
                        success=False,
                        error=f"completion record references missing output: {name}",
                    )
                actual_hash = Exchange.digest(p.read_bytes())
                if actual_hash != expected_hash:
                    return LauncherResult(
                        round_id=round_id,
                        returncode=-1,
                        stdout="",
                        stderr="",
                        artifacts={},
                        metrics={},
                        success=False,
                        error=f"completion record hash mismatch for {name}",
                    )

            execution_id = completion.get("execution_id", "")

            # Read artifacts (excluding diagnostics).
            diagnostic_files = {"stdout.txt", "stderr.txt", "error.txt", "completion.json"}
            experiment_outputs = expected_outputs - diagnostic_files
            artifacts = ex.read_outputs(experiment_outputs)

            # Capture diagnostic sidecars into the result for host-side inspection.
            stdout_path = ex.output_dir / "stdout.txt"
            stderr_path = ex.output_dir / "stderr.txt"
            error_path = ex.output_dir / "error.txt"
            stdout = stdout_path.read_bytes().decode("utf-8", errors="replace") if stdout_path.exists() else ""
            stderr = stderr_path.read_bytes().decode("utf-8", errors="replace") if stderr_path.exists() else ""
            error = error_path.read_bytes().decode("utf-8", errors="replace") if error_path.exists() else ""

            # Parse metrics from output if present
            metrics = self._parse_metrics(artifacts)

            return LauncherResult(
                round_id=round_id,
                returncode=0,
                stdout=stdout,
                stderr=stderr,
                artifacts=artifacts,
                metrics=metrics,
                success=True,
                error=error or None,
                execution_id=execution_id,
            )

        except SandboxUnavailable:
            raise  # Fail-closed: propagate immediately
        except SandboxLifecycleError as e:
            return LauncherResult(
                round_id=round_id,
                returncode=-1,
                stdout="",
                stderr=str(e),
                artifacts={},
                metrics={},
                success=False,
                error=f"sandbox_lifecycle: {e}",
            )
        except subprocess.TimeoutExpired as e:
            return LauncherResult(
                round_id=round_id,
                returncode=-1,
                stdout="",
                stderr=f"Sandbox timeout after {self.timeout_s}s",
                artifacts={},
                metrics={},
                success=False,
                error=f"timeout: {e}",
            )
        except ExchangeError as e:
            return LauncherResult(
                round_id=round_id,
                returncode=-1,
                stdout="",
                stderr=str(e),
                artifacts={},
                metrics={},
                success=False,
                error=f"exchange_validation: {e}",
            )
        except Exception as e:
            return LauncherResult(
                round_id=round_id,
                returncode=-1,
                stdout="",
                stderr=str(e),
                artifacts={},
                metrics={},
                success=False,
                error=f"execution_failed: {e}",
            )
        finally:
            # Cleanup WSB file
            try:
                wsb_path.unlink(missing_ok=True)
            except OSError:
                pass

    def _build_launcher_script(self, entry_point: str, expected_outputs: set[str], round_id: str) -> str:
        """Build the launcher script that runs inside the sandbox."""
        # Convert expected_outputs to a list for the template, excluding
        # diagnostic/protocol sidecars which are always allowed and handled separately.
        sidecar_files = {"stdout.txt", "stderr.txt", "error.txt", "completion.json"}
        expected_list = sorted([o for o in expected_outputs if o not in sidecar_files])
        return f'''"""Sandbox launcher - runs inside Windows Sandbox guest."""
import sys
import os
import json
import subprocess
import traceback
import hashlib
import uuid
from pathlib import Path
from datetime import datetime, timezone

# Guest paths (mapped from host)
INPUT_DIR = Path(r"C:\\IAAF_iaaf\\exchange\\{round_id}\\input")
RUNTIME_DIR = Path(r"C:\\IAAF_iaaf\\exchange\\{round_id}\\runtime")
OUTPUT_DIR = Path(r"C:\\IAAF_iaaf\\exchange\\{round_id}\\output")

# Add runtime to path
sys.path.insert(0, str(RUNTIME_DIR))
sys.path.insert(0, str(RUNTIME_DIR / "Lib" / "site-packages"))

# Ensure output directory exists
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def write_completion(terminal_status: str, execution_id: str, output_hashes: dict):
    completion = {{
        "round_id": "{round_id}",
        "entry_point": "{entry_point}",
        "execution_id": execution_id,
        "terminal_status": terminal_status,
        "output_manifest": {expected_list!r},
        "output_hashes": output_hashes,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }}
    (OUTPUT_DIR / "completion.json").write_text(json.dumps(completion, indent=2), encoding="utf-8")

def main():
    # Change to input directory to find candidate files
    os.chdir(INPUT_DIR)

    execution_id = uuid.uuid4().hex

    # Import candidate module
    candidate_path = INPUT_DIR / "{entry_point}"
    if not candidate_path.exists():
        write_error(f"Candidate entry point not found: {{candidate_path}}")
        write_completion("failed", execution_id, {{}})
        return 1

    # Execute candidate
    try:
        # Run the candidate script
        env = os.environ.copy()
        env["IAAF_ROUND_ID"] = "{round_id}"
        result = subprocess.run([
            sys.executable, str(candidate_path)
        ], capture_output=True, text=True, timeout=60, cwd=INPUT_DIR, env=env)

        # Write stdout/stderr to output
        (OUTPUT_DIR / "stdout.txt").write_text(result.stdout)
        (OUTPUT_DIR / "stderr.txt").write_text(result.stderr)

        if result.returncode != 0:
            write_error(f"Candidate exited with code {{result.returncode}}")
            write_completion("failed", execution_id, {{}})
            return result.returncode

        # Verify expected outputs exist (error.txt only on failure)
        required_outputs = {expected_list!r}
        output_hashes = {{}}
        for expected in required_outputs:
            out_file = OUTPUT_DIR / expected
            if not out_file.exists():
                write_error(f"Expected output missing: {{expected}}")
                write_completion("failed", execution_id, {{}})
                return 1
            output_hashes[expected] = sha256_file(out_file)

        # Write completion record only after all outputs are flushed and closed.
        write_completion("completed", execution_id, output_hashes)
        return 0

    except subprocess.TimeoutExpired:
        write_error("Candidate execution timed out")
        write_completion("failed", execution_id, {{}})
        return 1
    except Exception as e:
        write_error(f"Launcher exception: {{e}}\\\\n{{traceback.format_exc()}}")
        write_completion("failed", execution_id, {{}})
        return 1

def write_error(msg: str):
    (OUTPUT_DIR / "error.txt").write_text(msg)
    print(msg, file=sys.stderr)

if __name__ == "__main__":
    sys.exit(main())
'''

    def _parse_metrics(self, artifacts: dict[str, bytes]) -> dict:
        """Extract metrics from artifacts."""
        metrics = {}
        for name, data in artifacts.items():
            if name.endswith(".json"):
                try:
                    parsed = json.loads(data.decode("utf-8"))
                    if isinstance(parsed, dict):
                        metrics.update(parsed)
                except (json.JSONDecodeError, UnicodeDecodeError):
                    pass
        return metrics


def run_in_sandbox(
    candidate_code: str,
    round_id: str | None = None,
    expected_outputs: set[str] | None = None,
    timeout_s: int = 300,
    memory_mb: int = 4096,
) -> LauncherResult:
    """Convenience function to run candidate code in sandbox.

    Args:
        candidate_code: Python code to execute as candidate.
        round_id: Unique round identifier (generated if not provided).
        expected_outputs: Set of expected output filenames.
        timeout_s: Sandbox timeout in seconds.
        memory_mb: Memory limit for sandbox in MB.

    Returns:
        LauncherResult with execution outcome.
    """
    if round_id is None:
        round_id = uuid.uuid4().hex[:12]
    if expected_outputs is None:
        expected_outputs = {"result.json"}

    launcher = VmLauncher(timeout_s=timeout_s, memory_mb=memory_mb)

    candidate_input = {
        "candidate_main.py": candidate_code.encode("utf-8"),
    }

    return launcher.execute(round_id, candidate_input, expected_outputs)