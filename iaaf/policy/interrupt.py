"""Interrupt Supervisor (D2-A: cooperative, best-effort).

A same-user unrestricted process may terminate this supervisor or alter the
stop-file. Guaranteed owner interrupt requires D2-B/C.
"""

from __future__ import annotations

import os
from pathlib import Path


class InterruptSupervisor:
    def __init__(self, stop_file: str | os.PathLike) -> None:
        self.stop_file = Path(stop_file)

    def request_stop(self) -> None:
        self.stop_file.parent.mkdir(parents=True, exist_ok=True)
        self.stop_file.write_text("stop", encoding="utf-8")

    def is_stop_requested(self) -> bool:
        return self.stop_file.exists()

    def clear(self, owner_token: str | None, expected_token: str | None) -> bool:
        """Clearing a stop requires the owner token (D2-A cannot enforce this)."""
        if expected_token is None or owner_token != expected_token:
            return False
        if self.stop_file.exists():
            self.stop_file.unlink()
        return True