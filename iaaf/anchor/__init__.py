"""External audit anchor: provider-independent, hash-linked checkpoints.

Distinguishes three things that must never be conflated:
  - Local JSONL integrity (hash chain over the local events file).
  - Mock-anchor testing (LocalMockAnchor, is_mock=True).
  - Actual independently controlled external anchoring (ExternalAnchor).
"""

from iaaf.anchor.base import (
    Anchor, AnchorCheckpoint, AnchorError, AnchorUnavailable,
)
from iaaf.anchor.local_mock import LocalMockAnchor
from iaaf.anchor.external import ExternalAnchor
from iaaf.anchor.remote import HttpRemoteAnchor, RemoteConfig
from iaaf.anchor.mode import AnchorMode
from iaaf.anchor.receipt import (
    Receipt, sign_receipt, verify_receipt, load_public_key, load_private_seed,
)
from iaaf.anchor.verifier import verify_events, verify_checkpoint
from iaaf.context.events import recover

__all__ = [
    "Anchor", "AnchorCheckpoint", "AnchorError", "AnchorUnavailable",
    "LocalMockAnchor", "ExternalAnchor", "HttpRemoteAnchor", "RemoteConfig",
    "AnchorMode", "Receipt", "sign_receipt", "verify_receipt",
    "load_public_key", "load_private_seed",
    "verify_events", "verify_checkpoint", "anchor_events", "verify_anchored",
]


def anchor_events(anchor: Anchor, events_path) -> AnchorCheckpoint:
    """Submit the current events file to the anchor as a checkpoint."""
    events = recover(events_path).events
    return anchor.submit(events)


def verify_anchored(anchor: Anchor, checkpoint: AnchorCheckpoint, events_path) -> bool:
    """Fail-closed verification of the events file against an anchored checkpoint."""
    events = recover(events_path).events
    return verify_events(checkpoint, events) and anchor.verify(checkpoint)