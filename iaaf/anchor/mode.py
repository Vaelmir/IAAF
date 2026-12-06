"""Anchor operating modes. Prevents silent downgrade to local-only protection."""

from __future__ import annotations

from enum import IntEnum


class AnchorMode(IntEnum):
    DISABLED = 0            # local only, explicitly unanchored
    MOCK = 1               # testing only; never claims external protection
    EXTERNAL_REQUIRED = 2  # failure stops further anchored execution