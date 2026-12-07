"""Per-run exchange protocol + untrusted artifact validation (host side).

The candidate VM may write ONLY the disposable exchange dir. Every returned
file is untrusted: validate name, type (no reparse/symlink/junction), size,
unexpected files, and hash. Never copy into trusted deployment directly.

Three-directory structure:
  <exchange_root>/<round_id>/
    input/    - Read-only candidate input snapshot (mapped read-only)
    runtime/  - Read-only Python runtime + IAAF package (mapped read-only)
    output/   - Read/write for candidate artifacts (mapped read-write)
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
from dataclasses import dataclass
from pathlib import Path

SAFE_NAME = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


class ExchangeError(RuntimeError):
    pass


@dataclass
class Exchange:
    """Manages a per-experiment exchange directory with three subdirectories."""
    root: Path
    round_id: str
    max_file_bytes: int = 1_000_000
    max_files: int = 64

    def __post_init__(self):
        self.root = Path(self.root)
        self.base = self.root / self.round_id
        self.input_dir = self.base / "input"
        self.runtime_dir = self.base / "runtime"
        self.output_dir = self.base / "output"
        # Create all three directories
        self.input_dir.mkdir(parents=True, exist_ok=True)
        self.runtime_dir.mkdir(parents=True, exist_ok=True)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def write_input(self, name: str, data: bytes) -> Path:
        """Write a file to the input directory (read-only in guest)."""
        if not SAFE_NAME.match(name):
            raise ExchangeError(f"bad input name: {name}")
        p = self.input_dir / name
        p.write_bytes(data)
        return p

    def write_runtime(self, name: str, data: bytes) -> Path:
        """Write a file to the runtime directory (read-only in guest)."""
        if not SAFE_NAME.match(name):
            raise ExchangeError(f"bad runtime name: {name}")
        p = self.runtime_dir / name
        p.write_bytes(data)
        return p

    def _is_reparse(self, p: Path) -> bool:
        """Check if path is a symlink, junction, or reparse point."""
        try:
            st = os.lstat(p)
        except OSError:
            return False
        if os.path.islink(p) or getattr(os.path, "isjunction", lambda _p: False)(p):
            return True
        return bool(getattr(st, "st_reparse_tag", 0))

    def read_outputs(
        self,
        expected: set[str],
        diagnostics: set[str] | None = None,
    ) -> dict[str, bytes]:
        """Read and validate output files, separating experiment artifacts from diagnostics.

        Declared experiment artifacts (in `expected`) are strictly validated and returned.
        Diagnostic/protocol sidecars (in `diagnostics`, e.g. stdout.txt, stderr.txt,
        error.txt, completion.json) are validated for safety but excluded from the
        returned artifacts dict. Any file in neither set is rejected as unexpected.

        Args:
            expected: Set of expected experiment artifact filenames.
            diagnostics: Optional set of allowed diagnostic filenames. Defaults to
                {"stdout.txt", "stderr.txt", "error.txt", "completion.json"}.

        Returns:
            Dict mapping experiment artifact filename to file contents.

        Raises:
            ExchangeError: If validation fails.
        """
        if diagnostics is None:
            diagnostics = {"stdout.txt", "stderr.txt", "error.txt", "completion.json"}
        allowed = expected | diagnostics
        if not self.output_dir.exists():
            raise ExchangeError("exchange missing")
        entries = list(self.output_dir.iterdir())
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
            if p.name not in allowed:
                raise ExchangeError(f"unexpected_file: {p.name}")
            if p.stat().st_size > self.max_file_bytes:
                raise ExchangeError(f"too_large: {p.name}")
            if p.name in expected:
                out[p.name] = p.read_bytes()
        missing = expected - set(out.keys())
        if missing:
            raise ExchangeError(f"missing_output: {sorted(missing)}")
        return out

    def verify_hashes(self, expected_hashes: dict[str, str]) -> None:
        """Verify SHA-256 hashes of output files against expected values."""
        for name, expected_hash in expected_hashes.items():
            p = self.output_dir / name
            if not p.exists():
                raise ExchangeError(f"missing file for hash verification: {name}")
            actual = self.digest(p.read_bytes())
            if actual != expected_hash:
                raise ExchangeError(f"hash mismatch for {name}: expected {expected_hash}, got {actual}")

    def cleanup(self) -> None:
        """Remove the entire exchange directory for this round."""
        if self.base.exists():
            shutil.rmtree(self.base, ignore_errors=False)

    @staticmethod
    def digest(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()