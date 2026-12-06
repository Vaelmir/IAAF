"""VM-based candidate isolation (Windows Sandbox host side)."""

from .exchange import Exchange, ExchangeError
from .sandbox import (
    SandboxConfig,
    SandboxUnavailable,
    WsbValidationError,
    sandbox_available,
    launch,
    validate_wsb_file,
)
from .launcher import VmLauncher, LauncherResult, LauncherError, run_in_sandbox

__all__ = [
    "Exchange",
    "ExchangeError",
    "SandboxConfig",
    "SandboxUnavailable",
    "WsbValidationError",
    "sandbox_available",
    "launch",
    "validate_wsb_file",
    "VmLauncher",
    "LauncherResult",
    "LauncherError",
    "run_in_sandbox",
]