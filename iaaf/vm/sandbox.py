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
        mapped = [
            f"      <MappedFolder><HostFolder>{escape(str(self.input_dir))}</HostFolder>"
            f"<ReadOnly>true</ReadOnly></MappedFolder>",
            f"      <MappedFolder><HostFolder>{escape(str(self.runtime_dir))}</HostFolder>"
            f"<ReadOnly>true</ReadOnly></MappedFolder>",
            f"      <MappedFolder><HostFolder>{escape(str(self.output_dir))}</HostFolder>"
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
            forbidden = ["D:\\\\IAAF", "D:\\\\Projects", "C:\\\\IAAF_iaaf\\control",
                        "C:\\\\IAAF_iaaf\\evaluator", "C:\\\\IAAF_iaaf\\heldout",
                        "C:\\\\IAAF_iaaf\\signing", "C:\\\\IAAF_iaaf\\guardrails"]
            for bad in forbidden:
                if bad in host_folder:
                    raise WsbValidationError(f"Forbidden path mapped: {bad}")


def sandbox_available() -> bool:
    return os.path.exists(SANDBOX_EXE)


def launch(wsb_path: Path, timeout_s: int = 300) -> int:
    """Launch Windows Sandbox with the given .wsb configuration.

    Args:
        wsb_path: Path to the .wsb configuration file.
        timeout_s: Maximum time to wait for sandbox to complete.

    Returns:
        Process return code.

    Raises:
        SandboxUnavailable: If Windows Sandbox is not installed/enabled.
        subprocess.TimeoutExpired: If sandbox exceeds timeout.
    """
    if not sandbox_available():
        raise SandboxUnavailable("Windows Sandbox not installed/enabled")
    res = subprocess.run([SANDBOX_EXE, str(wsb_path)], timeout=timeout_s,
                         stdin=subprocess.DEVNULL, capture_output=True, text=True)
    if res.returncode != 0:
        stderr = res.stderr.strip() if res.stderr else ""
        stdout = res.stdout.strip() if res.stdout else ""
        raise SandboxUnavailable(
            f"WindowsSandbox.exe exited with code {res.returncode}: {stderr or stdout}"
        )
    return res.returncode


def validate_wsb_file(wsb_path: Path) -> bool:
    """Validate a .wsb file without launching."""
    try:
        xml = Path(wsb_path).read_text(encoding="utf-8")
        SandboxConfig._validate_xml(xml)
        return True
    except (WsbValidationError, ET.ParseError, OSError):
        return False