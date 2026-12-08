"""Windows Sandbox .wsb config + launcher (host side).

Networking, clipboard, vGPU and device redirection are explicitly disabled.
Only explicitly declared disposable exchange directories are mapped. The D
drive is NEVER mapped.

Per-experiment exchange structure:
  C:\IAAF_iaaf\exchange\<round_id>\
    input\   (read-only)
    runtime\ (read-only)
    output\  (read/write)
"""

from __future__ import annotations

import os
import subprocess
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from xml.sax.saxutils import escape

SANDBOX_EXE = r"C:\Windows\System32\WindowsSandbox.exe"
DEFAULT_MEMORY_MB = 4096  # 4 GiB


class SandboxUnavailable(RuntimeError):
    pass


class WsbValidationError(RuntimeError):
    pass


class SandboxLifecycleError(RuntimeError):
    """Raised when Windows Sandbox lifecycle cannot be cleanly managed.

    This includes shutdown failures, timeout on expected outputs, and
    single-instance conflicts. Fail-closed: never reports success when
    the sandbox did not shut down cleanly.
    """
    pass


@dataclass
class SandboxConfig:
    """Configuration for a Windows Sandbox session.

    Maps three directories with appropriate permissions:
    - input_dir: Read-only candidate input snapshot
    - runtime_dir: Read-only Python runtime + IAAF package
    - output_dir: Read/write for candidate artifacts
    """
    input_dir: Path
    runtime_dir: Path
    output_dir: Path
    memory_mb: int = DEFAULT_MEMORY_MB

    def to_xml(self) -> str:
        # Extract round_id from the path (parent of input_dir)
        round_id = self.input_dir.parent.name
        mapped = [
            f"      <MappedFolder><HostFolder>{escape(str(self.input_dir))}</HostFolder>"
            f"<SandboxFolder>C:\\IAAF_iaaf\\exchange\\{round_id}\\input</SandboxFolder>"
            f"<ReadOnly>true</ReadOnly></MappedFolder>",
            f"      <MappedFolder><HostFolder>{escape(str(self.runtime_dir))}</HostFolder>"
            f"<SandboxFolder>C:\\IAAF_iaaf\\exchange\\{round_id}\\runtime</SandboxFolder>"
            f"<ReadOnly>true</ReadOnly></MappedFolder>",
            f"      <MappedFolder><HostFolder>{escape(str(self.output_dir))}</HostFolder>"
            f"<SandboxFolder>C:\\IAAF_iaaf\\exchange\\{round_id}\\output</SandboxFolder>"
            f"<ReadOnly>false</ReadOnly></MappedFolder>",
        ]
        return (
            "<Configuration>\n"
            "  <Networking>disable</Networking>\n"
            "  <ClipboardRedirection>disable</ClipboardRedirection>\n"
            "  <vGPU>disable</vGPU>\n"
            "  <AudioInput>disable</AudioInput>\n"
            "  <VideoInput>disable</VideoInput>\n"
            "  <PrinterRedirection>disable</PrinterRedirection>\n"
            "  <ProtectedClient>enable</ProtectedClient>\n"
            f"  <MemoryInMB>{self.memory_mb}</MemoryInMB>\n"
            "  <LogonCommand>\n"
            f"    <Command>{escape(str(self.runtime_dir / 'python.exe'))} -B {escape(str(self.runtime_dir / 'launcher.py'))}</Command>\n"
            "  </LogonCommand>\n"
            "  <MappedFolders>\n" + "\n".join(mapped) + "\n  </MappedFolders>\n"
            "</Configuration>\n"
        )

    def write(self, path: Path) -> Path:
        xml = self.to_xml()
        # Validate XML well-formedness before writing
        self._validate_xml(xml)
        Path(path).write_text(xml, encoding="utf-8")
        return Path(path)

    @staticmethod
    def _validate_xml(xml: str) -> None:
        """Validate that the generated XML is well-formed and has required elements."""
        try:
            root = ET.fromstring(xml)
        except ET.ParseError as e:
            raise WsbValidationError(f"Invalid XML: {e}")

        # Check required security settings
        required_disabled = {
            "Networking", "ClipboardRedirection", "vGPU",
            "AudioInput", "VideoInput", "PrinterRedirection"
        }
        required_enabled = {"ProtectedClient"}

        for elem in root:
            if elem.tag in required_disabled:
                if elem.text != "disable":
                    raise WsbValidationError(f"{elem.tag} must be 'disable', got '{elem.text}'")
                required_disabled.discard(elem.tag)
            elif elem.tag in required_enabled:
                if elem.text != "enable":
                    raise WsbValidationError(f"{elem.tag} must be 'enable', got '{elem.text}'")
                required_enabled.discard(elem.tag)

        if required_disabled:
            raise WsbValidationError(f"Missing required disabled elements: {required_disabled}")
        if required_enabled:
            raise WsbValidationError(f"Missing required enabled elements: {required_enabled}")

        # Verify mapped folders
        mapped_folders = root.find("MappedFolders")
        if mapped_folders is None:
            raise WsbValidationError("Missing MappedFolders element")
        folders = list(mapped_folders)
        if len(folders) != 3:
            raise WsbValidationError(f"Expected 3 mapped folders, got {len(folders)}")

        readonly_count = sum(1 for f in folders if f.findtext("ReadOnly") == "true")
        readwrite_count = sum(1 for f in folders if f.findtext("ReadOnly") == "false")
        if readonly_count != 2:
            raise WsbValidationError(f"Expected 2 read-only folders, got {readonly_count}")
        if readwrite_count != 1:
            raise WsbValidationError(f"Expected 1 read-write folder, got {readwrite_count}")

        # Ensure no forbidden paths are mapped.
        # Reject any host folder on the D drive (generic prohibition covering
        # any D-drive location) and any trusted C-drive directory name
        # (control, evaluator, heldout, signing, guardrails).
        # Uses Windows path normalization to account for drive-letter case
        # and device-path forms.
        for f in folders:
            host_folder = f.findtext("HostFolder", "")
            if _is_protected_host_folder(host_folder):
                raise WsbValidationError(f"Forbidden path mapped: {host_folder}")


# Trusted host directory base names (case-insensitive) that must never be
# mapped into the sandbox. These are generic directory categories, not the
# protected project directory name itself.
_TRUSTED_DIR_NAMES = frozenset({"control", "evaluator", "heldout", "signing", "guardrails"})


def _normalize_windows_path(host_folder: str) -> tuple:
    """Normalize a Windows host folder path for robust comparison.

    Handles drive-letter case insensitivity, backslash/forward-slash
    equivalence, redundant . and .. components, and extended device
    prefixes (\\\\?\ and \\.\.). Returns every normalized path component.
    Uses ntpath so behavior is identical on POSIX and Windows hosts.
    Raises ValueError on malformed or ambiguous host-folder paths.
    """
    import ntpath

    p = host_folder.strip()
    if not p:
        raise ValueError("empty host folder path")

    # Handle extended device prefixes before drive parsing
    if p.startswith("\\\\?\\"):
        p = p[4:]
    elif p.startswith("\\\\.\\"):
        p = p[4:]

    # Normalize slash direction
    p = p.replace("/", "\\")

    # Split drive and rest
    drive, rest = ntpath.splitdrive(p)

    # Normalize drive letter case
    if len(drive) >= 2 and drive[1] == ":":
        drive = drive[0].lower() + ":"

    # Split rest into components, normalizing . and ..
    rest_parts = []
    for part in rest.split("\\"):
        if not part or part == ".":
            continue
        if part == "..":
            if rest_parts:
                rest_parts.pop()
            else:
                # .. above root is ambiguous - fail closed
                raise ValueError(f"ambiguous path: {host_folder!r}")
        else:
            rest_parts.append(part.lower())

    return (drive,) + tuple(rest_parts)


def _is_protected_host_folder(host_folder: str) -> bool:
    """Check if a host folder path references a protected directory or the D drive.

    Returns True if the path is on the D drive (any case) or if any path
    component matches a trusted directory name (control, evaluator,
    heldout, signing, guardrails), case-insensitively.
    """
    parts = _normalize_windows_path(host_folder)
    if len(parts) >= 1:
        # Reject any D drive mapping
        if parts[0] == "d:":
            return True
    # Check if any path component matches a trusted directory name
    for part in parts:
        if part in _TRUSTED_DIR_NAMES:
            return True
    return False


def sandbox_available() -> bool:
    return os.path.exists(SANDBOX_EXE)


def launch(wsb_path: Path, timeout_s: int = 300, expected_outputs: set[str] | None = None, output_dir: Path | None = None) -> int:
    """Launch Windows Sandbox with the given .wsb configuration.

    Args:
        wsb_path: Path to the .wsb configuration file.
        timeout_s: Maximum time to wait for sandbox to complete.
        expected_outputs: Optional set of expected output filenames to wait for.
        output_dir: Path to the output directory to monitor for files.

    Returns:
        0 on successful execution and clean sandbox shutdown.

    Raises:
        SandboxUnavailable: If Windows Sandbox is not installed/enabled.
        SandboxLifecycleError: If expected outputs do not appear before
            timeout, or if the sandbox VM does not shut down cleanly.
        subprocess.TimeoutExpired: If the launcher process exceeds timeout.
    """
    if not sandbox_available():
        raise SandboxUnavailable("Windows Sandbox not installed/enabled")

    # WindowsSandbox.exe is just a launcher that starts the VM and exits quickly.
    # The actual VM (vmwp.exe) continues running the LogonCommand.
    # We launch it without waiting for the launcher to exit.
    proc = subprocess.Popen(
        [SANDBOX_EXE, str(wsb_path)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True
    )
    # Give the VM time to start
    time.sleep(2)

    # Wait for the launcher to exit (it exits quickly)
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        pass  # launcher might still be running, that's OK

    # For sandboxes WITH LogonCommand: the VM runs the command and exits when done.
    # We wait for the expected outputs to appear AND be stable (same size across
    # two consecutive polls) so we know they are flushed and closed before reading.
    # Once stable, we close the sandbox window so the VM shuts down and no
    # stale instance blocks subsequent launches.
    # Windows Sandbox permits only one running instance at a time, so closing
    # the WindowsSandboxRemoteSession window effectively targets the experiment's
    # own sandbox. Shared processes (WindowsSandboxServer) are never terminated.
    start_time = time.time()
    last_sizes: dict[str, int] = {}
    stable_count: dict[str, int] = {}
    while time.time() - start_time < timeout_s:
        # Check if expected outputs exist and are stable
        if expected_outputs and output_dir and output_dir.exists():
            found = {f.name: f.stat().st_size for f in output_dir.iterdir() if f.is_file()}
            all_present = expected_outputs.issubset(found.keys())
            if all_present:
                all_stable = True
                for name in expected_outputs:
                    size = found[name]
                    if last_sizes.get(name) != size:
                        last_sizes[name] = size
                        stable_count[name] = 0
                    else:
                        stable_count[name] = stable_count.get(name, 0) + 1
                    if stable_count[name] < 2:
                        all_stable = False
                if all_stable:
                    shutdown_ok = _close_sandbox_window()
                    if not shutdown_ok:
                        raise SandboxLifecycleError(
                            "Sandbox outputs stabilized but VM did not shut down cleanly; "
                            "subsequent launches may be blocked by single-instance restriction")
                    return 0
        time.sleep(1)
    # Timeout: expected outputs did not appear before the deadline.
    # Attempt graceful shutdown anyway, then raise so the caller knows
    # the sandbox did not complete successfully.
    _close_sandbox_window()
    raise SandboxLifecycleError(
        f"Sandbox did not produce expected outputs within {timeout_s}s timeout")


def _tasklist_header_valid(header: str) -> bool:
    """Return True if the tasklist CSV header matches the expected columns exactly."""
    import csv
    import io
    reader = csv.reader(io.StringIO(header))
    rows = list(reader)
    if len(rows) != 1:
        return False
    cols = [c.strip().strip('"').lower() for c in rows[0]]
    expected = ["image name", "pid", "session name", "session#", "mem usage"]
    return cols == expected


def _tasklist_has_active_session(stdout: str) -> bool:
    """Parse tasklist CSV output and return True if an active session exists.

    Raises RuntimeError on inspection failure (empty output, malformed CSV,
    unexpected header, invalid column count, non-numeric or non-positive PID).
    Header-only CSV (no data rows) returns False, representing zero matching
    processes.

    Every data row is validated before a match result is returned; a matching
    row never short-circuits validation of the remaining rows.
    """
    import csv
    import io

    if not stdout or not stdout.strip():
        raise RuntimeError(
            "tasklist returned empty output; cannot determine process state"
        )

    reader = csv.reader(io.StringIO(stdout))
    rows = list(reader)

    if len(rows) < 1:
        raise RuntimeError(
            "tasklist returned no parseable rows; cannot determine process state"
        )

    header = rows[0]
    if not _tasklist_header_valid(",".join(header)):
        raise RuntimeError(
            f"tasklist CSV header is unexpected: {header!r}; "
            f"cannot determine process state"
        )

    # Header-only output: zero matching processes.
    if len(rows) == 1:
        return False

    # Validate ALL data rows before determining match status.
    found_match = False
    for row in rows[1:]:
        if len(row) != 5:
            raise RuntimeError(
                f"tasklist row has wrong column count ({len(row)} != 5): "
                f"{row!r}; cannot determine process state"
            )
        image_name = row[0].strip().strip('"')
        pid_str = row[1].strip().strip('"')
        try:
            pid = int(pid_str)
        except ValueError:
            raise RuntimeError(
                f"tasklist row has non-numeric PID: {row!r}; "
                f"cannot determine process state"
            )
        if pid <= 0:
            raise RuntimeError(
                f"tasklist row has non-positive PID: {row!r}; "
                f"cannot determine process state"
            )
        # Exact, case-insensitive image name match (not substring containment).
        if image_name.lower() == "windowssandboxremotesession.exe":
            found_match = True

    return found_match


def _run_tasklist_filter() -> subprocess.CompletedProcess:
    """Run tasklist filtered to WindowsSandboxRemoteSession and return the result.

    The subprocess return code is always available to the caller for
    interpretation before any output is parsed. Never raises on process
    inspection failure itself — that is handled by the caller.
    """
    import subprocess
    return subprocess.run(
        ["tasklist", "/FI", "IMAGENAME eq WindowsSandboxRemoteSession.exe", "/FO", "CSV"],
        capture_output=True, text=True, check=False,
    )


def _close_sandbox_window() -> bool:
    """Gracefully close the Windows Sandbox window so the VM shuts down.

    Sends WM_CLOSE via PowerShell CloseMainWindow to the
    WindowsSandboxRemoteSession process and waits for it to exit.

    Windows Sandbox permits only one running instance at a time, so targeting
    WindowsSandboxRemoteSession effectively closes the experiment's own sandbox.
    Shared processes such as WindowsSandboxServer are never targeted or
    terminated. Hyper-V and WSL2 processes (vmwp.exe without an associated
    sandbox window) are not matched by name and are left untouched.

    Process inspection failures are never interpreted as successful shutdown.
    If process state cannot be determined, the function returns False so the
    caller can fail clearly.

    Returns:
        True if the sandbox process exited within the bounded wait, False
        otherwise (diagnostics are printed to stderr).
    """
    import subprocess

    def _is_running(out: subprocess.CompletedProcess) -> bool:
        """Interpret a tasklist result; raise RuntimeError on inspection failure."""
        if out.returncode != 0:
            raise RuntimeError(
                f"tasklist process inspection failed (returncode={out.returncode}); "
                f"cannot determine Sandbox runner state."
            )
        if not out.stdout or not out.stdout.strip():
            raise RuntimeError(
                "tasklist returned empty output; cannot determine Sandbox runner state."
            )
        return _tasklist_has_active_session(out.stdout)

    # Initial detection
    try:
        out = _run_tasklist_filter()
        if not _is_running(out):
            return True  # nothing running; nothing to close
    except Exception:
        return False  # cannot determine state; fail closed

    # Request graceful shutdown via CloseMainWindow.
    try:
        subprocess.run(
            ["powershell", "-Command",
             "Get-Process -Name 'WindowsSandboxRemoteSession' -ErrorAction SilentlyContinue | ForEach-Object { $_.CloseMainWindow() }"],
            capture_output=True, text=True, check=False,
        )
    except Exception:
        pass

    # Wait for the sandbox process to exit (bounded)
    start = time.time()
    while time.time() - start < 30:
        try:
            out = _run_tasklist_filter()
            if not _is_running(out):
                return True
        except RuntimeError:
            return False
        time.sleep(2)

    import sys
    print(
        "WARNING: Windows Sandbox did not shut down within the bounded wait; "
        "subsequent launches may fail with 'Only one running instance allowed'.",
        file=sys.stderr,
    )
    return False


def validate_wsb_file(wsb_path: Path) -> bool:
    """Validate a .wsb file without launching."""
    try:
        xml = Path(wsb_path).read_text(encoding="utf-8")
        SandboxConfig._validate_xml(xml)
        return True
    except (WsbValidationError, ET.ParseError, OSError):
        return False