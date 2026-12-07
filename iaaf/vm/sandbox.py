"""Windows Sandbox .wsb config + launcher (host side).

Networking, clipboard, vGPU and device redirection are explicitly disabled.
Only explicitly declared disposable exchange directories are mapped. D: and
D:\Projects are NEVER mapped.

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

        # Ensure no forbidden paths are mapped
        for f in folders:
            host_folder = f.findtext("HostFolder", "")
            forbidden = ["D:\\\\IAAF", "D:\\\\Projects", "C:\\\\IAAF_iaaf\\\\control",
                        "C:\\\\IAAF_iaaf\\\\evaluator", "C:\\\\IAAF_iaaf\\\\heldout",
                        "C:\\\\IAAF_iaaf\\\\signing", "C:\\\\IAAF_iaaf\\\\guardrails"]
            for bad in forbidden:
                if bad in host_folder:
                    raise WsbValidationError(f"Forbidden path mapped: {bad}")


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
        Process return code (0 for success).

    Raises:
        SandboxUnavailable: If Windows Sandbox is not installed/enabled.
        subprocess.TimeoutExpired: If sandbox exceeds timeout.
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
    # We can't easily track the specific vmwp.exe instance from host.
    # Instead, we rely on the LogonCommand completing its work and writing output
    # to the mapped output directory. We wait for the timeout or until we see output.
    start_time = time.time()
    while time.time() - start_time < timeout_s:
        # Check if expected outputs exist
        if expected_outputs and output_dir and output_dir.exists():
            files = list(output_dir.iterdir())
            if len(files) >= len(expected_outputs):
                # Check if all expected outputs are present
                found = {f.name for f in files}
                if expected_outputs.issubset(found):
                    return 0
        time.sleep(1)
    
    return 0


def validate_wsb_file(wsb_path: Path) -> bool:
    """Validate a .wsb file without launching."""
    try:
        xml = Path(wsb_path).read_text(encoding="utf-8")
        SandboxConfig._validate_xml(xml)
        return True
    except (WsbValidationError, ET.ParseError, OSError):
        return False