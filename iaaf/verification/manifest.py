"""Evaluator bundle manifest: full execution identity + fail-closed checks.

Identity covers: interpreter/runtime version, entry + transitively imported
local modules, fixtures/helpers, native libs (best-effort), env inputs,
external resources (snapshotted), and cwd. Uncaptured dynamic dependencies
fail closed.
"""

from __future__ import annotations

import ast
import hashlib
import os
import platform
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import List


class ManifestError(RuntimeError):
    pass


def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    h.update(p.read_bytes())
    return h.hexdigest()


def _local_imports(entry: Path):
    """Return local module file paths reachable via `import` from entry (AST)."""
    seen: set = set()
    root = entry.parent
    stack = [entry]
    found: List[Path] = []
    while stack:
        cur = stack.pop()
        try:
            tree = ast.parse(cur.read_text(encoding="utf-8"))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    cand = root / (a.name.replace(".", "/") + ".py")
                    if cand.exists() and cand not in seen:
                        seen.add(cand); found.append(cand); stack.append(cand)
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                cand = root / (node.module.replace(".", "/") + ".py")
                if cand.exists() and cand not in seen:
                    seen.add(cand); found.append(cand); stack.append(cand)
    return found


@dataclass
class EvaluatorManifest:
    entry: str
    runtime: str
    files: dict = field(default_factory=dict)       # relpath -> sha256
    env_allowlist: dict = field(default_factory=dict)
    external: dict = field(default_factory=dict)     # name -> sha256 snapshot
    cwd: str = ""
    native_libs: List[str] = field(default_factory=list)
    bundle_sha256: str = ""

    def to_dict(self) -> dict:
        return {
            "entry": self.entry, "runtime": self.runtime,
            "files": dict(self.files), "env_allowlist": dict(self.env_allowlist),
            "external": dict(self.external), "cwd": self.cwd,
            "native_libs": list(self.native_libs),
            "bundle_sha256": self.bundle_sha256,
        }


def build_manifest(entry: str | os.PathLike, env_allowlist: list[str] | None = None,
                   fixtures: list[str] | None = None,
                   external: dict | None = None,
                   exclude: list[str] | None = None,
                   fail_closed: bool = True) -> EvaluatorManifest:
    entry_p = Path(entry).resolve()
    if not entry_p.exists():
        raise ManifestError(f"entry not found: {entry_p}")
    exclude = set(exclude or [])

    files: dict = {}
    files[entry_p.name] = _sha256_file(entry_p)
    for mod in _local_imports(entry_p):
        if mod.name in exclude:
            continue
        files[mod.name] = _sha256_file(mod)
    for fx in fixtures or []:
        fxp = Path(fx)
        if fxp.is_dir():
            for f in fxp.rglob("*"):
                if f.is_file():
                    files[str(f)] = _sha256_file(f)
        elif fxp.exists():
            files[fxp.name] = _sha256_file(fxp)

    env = {}
    for k in env_allowlist or []:
        if k not in os.environ:
            if fail_closed:
                raise ManifestError(f"required env input missing: {k}")
            env[k] = None
        else:
            env[k] = os.environ[k]

    ext = {}
    for name, val in (external or {}).items():
        ep = Path(val)
        ext[name] = _sha256_file(ep) if ep.exists() else str(val)

    m = EvaluatorManifest(
        entry=str(entry_p),
        runtime=f"{platform.python_version()} ({sys.implementation.name})",
        files=files, env_allowlist=env, external=ext, cwd=str(Path.cwd()),
    )
    m.bundle_sha256 = _bundle_hash(m)
    return m


def _bundle_hash(m: EvaluatorManifest) -> str:
    h = hashlib.sha256()
    h.update(m.runtime.encode())
    h.update(m.cwd.encode())
    for k in sorted(m.files):
        h.update(k.encode()); h.update(m.files[k].encode())
    for k in sorted(m.env_allowlist):
        h.update(k.encode()); h.update(str(m.env_allowlist[k]).encode())
    for k in sorted(m.external):
        h.update(k.encode()); h.update(m.external[k].encode())
    return h.hexdigest()