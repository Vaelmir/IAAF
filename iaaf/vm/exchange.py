"""Per-run exchange protocol + untrusted artifact validation (host side).

The candidate VM may write ONLY the disposable exchange dir. Every returned
file is untrusted: validate name, type (no reparse/symlink/junction), size,
unexpected files, and hash. Never copy into trusted deployment directly.
"""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

SAFE_NAME = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


class ExchangeError(RuntimeError):
    pass


@dataclass
class Exchange:
    root: Path
    round_id: str
    max_file_bytes: int = 1_000_000
    max_files: int = 64

    def __post_init__(self):
        self.root = Path(self.root)
        self.dir = self.root / self.round_id
        self.dir.mkdir(parents=True, exist_ok=True)

    def write_input(self, name: str, data: bytes) -> Path:
        if not SAFE_NAME.match(name):
            raise ExchangeError(f"bad input name: {name}")
        p = self.dir / name
        p.write_bytes(data)
        return p

    def _is_reparse(self, p: Path) -> bool:
        try:
            st = os.lstat(p)
        except OSError:
            return False
        if os.path.islink(p) or getattr(os.path, "isjunction", lambda _p: False)(p):
            return True
        return bool(getattr(st, "st_reparse_tag", 0))

    def read_outputs(self, expected: set[str]) -> dict[str, bytes]:
        if not self.dir.exists():
            raise ExchangeError("exchange missing")
        entries = list(self.dir.iterdir())
        if len(entries) > self.max_files:
            raise ExchangeError("too many files")
        out: dict[str, bytes] = {}
        for p in entries:
            if not p.is_file():
                raise ExchangeError(f"non-file: {p.name}")
            if self._is_reparse(p):
                raise ExchangeError(f"reparse_point: {p.name}")
            if not SAFE_NAME.match(p.name):
                raise ExchangeError(f"bad name: {p.name}")
            if p.name not in expected:
                raise ExchangeError(f"unexpected_file: {p.name}")
            if p.stat().st_size > self.max_file_bytes:
                raise ExchangeError(f"too_large: {p.name}")
            out[p.name] = p.read_bytes()
        return out

    @staticmethod
    def digest(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()