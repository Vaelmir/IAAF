"""Windows Sandbox .wsb config + launcher (host side).

Networking, clipboard, vGPU and device redirection are explicitly disabled.
Only an explicitly declared disposable exchange directory is mapped. D: and
D:\\Projects are NEVER mapped.
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from xml.sax.saxutils import escape

SANDBOX_EXE = r"C:\Windows\System32\WindowsSandbox.exe"


class SandboxUnavailable(RuntimeError):
    pass


@dataclass
class SandboxConfig:
    exchange_dir: Path
    readonly_dir: Path | None = None

    def to_xml(self) -> str:
        mapped = [f"      <MappedFolder><HostFolder>{escape(str(self.exchange_dir))}</HostFolder>"
                  f"<ReadOnly>false</ReadOnly></MappedFolder>"]
        if self.readonly_dir:
            mapped.append(f"      <MappedFolder><HostFolder>{escape(str(self.readonly_dir))}</HostFolder>"
                          f"<ReadOnly>true</ReadOnly></MappedFolder>")
        return (
            "<Configuration>\n"
            "  <Networking>disable</Networking>\n"
            "  <ClipboardRedirection>disable</ClipboardRedirection>\n"
            "  <vGPU>disable</vGPU>\n"
            "  <AudioInput>disable</AudioInput>\n"
            "  <VideoInput>disable</VideoInput>\n"
            "  <PrinterRedirection>disable</PrinterRedirection>\n"
            "  <ProtectedClient>enable</ProtectedClient>\n"
            "  <MappedFolders>\n" + "\n".join(mapped) + "\n  </MappedFolders>\n"
            "</Configuration>\n"
        )

    def write(self, path: Path) -> Path:
        Path(path).write_text(self.to_xml(), encoding="utf-8")
        return Path(path)


def sandbox_available() -> bool:
    return os.path.exists(SANDBOX_EXE)


def launch(wsb_path: Path, timeout_s: int = 120) -> int:
    if not sandbox_available():
        raise SandboxUnavailable("Windows Sandbox not installed/enabled")
    res = subprocess.run([SANDBOX_EXE, str(wsb_path)], timeout=timeout_s,
                         stdin=subprocess.DEVNULL)
    return res.returncode