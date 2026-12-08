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


def _run_process_query() -> subprocess.CompletedProcess:
    """Query the sandbox session process and return the raw subprocess result.

    Uses a structured PowerShell pipeline that always serializes a JSON
    object containing an explicit ``count`` and an explicit ``processes``
    array. This is required because the two naive alternatives are
    ambiguous on a no-match result:

    - A filtered ``tasklist /FI ... /FO CSV`` emits
      ``INFO: No tasks are running which match the specified criteria.``
      on no-match instead of parseable CSV. That message is
      indistinguishable from an inspection failure and previously caused
      an idle or successfully closed sandbox to be misreported as a
      shutdown failure.
    - ``ConvertTo-Json`` without an explicit array wrapper emits *empty*
      output for an empty pipeline (and a bare object rather than an
      array for a single match), so the idle state is again ambiguous.
      ``ConvertTo-Json -AsArray`` is not available in Windows
      PowerShell 5.1, the version present on supported hosts.

    Envelope form (always valid, never empty)::

        {"count": 0, "processes": []}
        {"count": 1, "processes": [{"name": "...", "pid": 1234}]}

    The subprocess return code is preserved for the caller to interpret
    before any output is parsed. This never raises on its own; subprocess
    failures are handled by the caller.
    """
    import subprocess
    return subprocess.run(
        [
            "powershell", "-NoProfile", "-NonInteractive", "-Command",
            "$ErrorActionPreference = 'Stop'; "
            "$procs = @(Get-Process -Name 'WindowsSandboxRemoteSession' "
            "-ErrorAction SilentlyContinue); "
            "[pscustomobject]@{ "
            "  count = $procs.Count; "
            "  processes = @($procs | ForEach-Object { "
            "      [pscustomobject]@{ name = $_.ProcessName; pid = $_.Id } }) "
            "} | ConvertTo-Json -Depth 4 -Compress",
        ],
        capture_output=True, text=True, check=False,
    )


def _session_process_running(out: subprocess.CompletedProcess) -> bool:
    """Interpret a process-query envelope result.

    Returns True only when the serialized list contains
    ``WindowsSandboxRemoteSession`` with a valid, positive process ID.
    A genuinely empty list (``count`` 0) means no session process exists.

    Raises RuntimeError on inspection failure: nonzero exit code, empty
    output, malformed JSON, unexpected JSON shape, non-object entries,
    missing or invalid required fields, non-numeric or non-positive PIDs,
    a ``processes`` value that is not a list, or a count that disagrees
    with the serialized list length.

    This raises rather than returning False, because a False return value
    would be indistinguishable from a genuine idle state and could
    silently turn an inspection error into a reported successful shutdown.
    """
    if out.returncode != 0:
        raise RuntimeError(
            f"process query failed (returncode={out.returncode}); "
            f"cannot determine Sandbox runner state"
        )

    stdout = out.stdout
    if not stdout or not stdout.strip():
        raise RuntimeError(
            "process query returned empty output; cannot determine Sandbox runner state"
        )

    import json
    try:
        data = json.loads(stdout)
    except json.JSONDecodeError as e:
        raise RuntimeError(
            f"process query output is not valid JSON: {e}; "
            f"cannot determine Sandbox runner state"
        ) from e

    if not isinstance(data, dict):
        raise RuntimeError(
            f"unexpected process query JSON shape: {type(data).__name__}; "
            f"cannot determine Sandbox runner state"
        )

    # Required envelope fields.
    if "count" not in data or "processes" not in data:
        raise RuntimeError(
            f"process query JSON missing required envelope fields: {data!r}; "
            f"cannot determine Sandbox runner state"
        )

    reported_count = data["count"]
    processes = data["processes"]

    if processes is None:
        # An explicit JSON null is not a valid process list.
        raise RuntimeError(
            "process query 'processes' is null; cannot determine Sandbox runner state"
        )

    if not isinstance(processes, list):
        raise RuntimeError(
            f"process query 'processes' is not a list: "
            f"{type(processes).__name__}; cannot determine Sandbox runner state"
        )

    # Reject booleans and floats: count must be an actual integer.
    if isinstance(reported_count, bool) or not isinstance(reported_count, int):
        raise RuntimeError(
            f"process query 'count' is not an integer: {reported_count!r}; "
            f"cannot determine Sandbox runner state"
        )

    count_int = reported_count

    if count_int < 0:
        raise RuntimeError(
            f"process query 'count' is negative: {count_int!r}; "
            f"cannot determine Sandbox runner state"
        )

    if count_int != len(processes):
        raise RuntimeError(
            f"process query count mismatch (count={count_int!r}, "
            f"len(processes)={len(processes)}); cannot determine Sandbox runner state"
        )

    # Validate every record before returning a match result. A matching
    # record never short-circuits validation of the remaining records.
    found_target = False
    for item in processes:
        if not isinstance(item, dict):
            raise RuntimeError(
                f"unexpected process query record: {item!r}; "
                f"cannot determine Sandbox runner state"
            )
        process_name = item.get("name")
        pid = item.get("pid")
        if process_name is None or pid is None:
            raise RuntimeError(
                f"process query record missing required fields: {item!r}; "
                f"cannot determine Sandbox runner state"
            )
        if not isinstance(process_name, str) or not process_name.strip():
            raise RuntimeError(
                f"process query record has invalid name: {item!r}; "
                f"cannot determine Sandbox runner state"
            )
        # Reject booleans and floats: PID must be an actual positive integer.
        if isinstance(pid, bool) or not isinstance(pid, int):
            raise RuntimeError(
                f"process query record has non-integer PID: {item!r}; "
                f"cannot determine Sandbox runner state"
            )
        pid_int = pid
        if pid_int <= 0:
            raise RuntimeError(
                f"process query record has non-positive PID: {item!r}; "
                f"cannot determine Sandbox runner state"
            )
        # Exact, case-insensitive process-name match. Never substring
        # containment: 'WindowsSandboxRemoteSessionHelper' must not match.
        if process_name.strip().lower() == "windowssandboxremotesession":
            found_target = True

    return found_target


def _close_sandbox_window() -> bool:
    """Gracefully close the Windows Sandbox window so the VM shuts down.

    Sends WM_CLOSE via PowerShell CloseMainWindow to the
    ``WindowsSandboxRemoteSession`` process and waits for it to exit.

    Windows Sandbox permits only one running instance at a time, so
    targeting ``WindowsSandboxRemoteSession`` effectively closes the
    experiment's own sandbox. Shared processes such as
    ``WindowsSandboxServer`` and the ``vmwp.exe`` host VM worker are never
    matched by name, never targeted, and never force-terminated: this
    function only ever requests a graceful window close on the single
    session process.

    Detection semantics:
    - An initial idle state (target genuinely absent) returns True: there
      is nothing running, so there is nothing to close.
    - After requesting the close, a poll that no longer observes the
      target returns True: the session process exited.

    Failure semantics (fail closed):
    - A genuinely inconclusive process inspection — nonzero exit code,
      empty output, malformed JSON, unexpected shape, invalid PIDs, or a
      subprocess exception — never returns success during initial
      detection.

    Returns:
        True if the sandbox process is absent or exited within the
        bounded wait. False if the process state could not be determined,
        if the process remained active through the bounded wait, or if a
        polling exception means the outcome is unknown (diagnostics are
        printed to stderr).

    Notes:
    - Initial detection and polling use ``_session_process_running()``,
      which raises on malformed input. An exception during initial
      detection returns False (fail closed), but during polling an
      unknown outcome also returns False, since claiming success after
      an inspection failure would be exactly the bug this guards
      against.
    """

    # Initial detection: an absent process is a genuine idle state and
    # returns success. An inconclusive result fails closed.
    try:
        out = _run_process_query()
        running = _session_process_running(out)
    except Exception:
        return False
    if not running:
        return True  # nothing running; nothing to close

    # Request graceful shutdown. Only the single-session
    # WindowsSandboxRemoteSession process is targeted; never vmwp.exe,
    # WindowsSandboxServer, or any other shared infrastructure.
    try:
        subprocess.run(
            ["powershell", "-Command",
             "Get-Process -Name 'WindowsSandboxRemoteSession' -ErrorAction SilentlyContinue | "
             "ForEach-Object { $_.CloseMainWindow() }"],
            capture_output=True, text=True, check=False,
        )
    except Exception:
        # A failure to request the close does not mean the session is
        # gone; fall through to polling, which is fail-closed.
        pass

    # Poll for the session process to exit (bounded).
    start = time.time()
    while time.time() - start < 30:
        try:
            out = _run_process_query()
            running = _session_process_running(out)
        except Exception:
            # Inspection became inconclusive after the close was
            # requested. The actual process state is unknown, so the
            # outcome must not be reported as a successful shutdown.
            return False
        if not running:
            return True  # session process exited; shutdown confirmed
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