"""Signed checkpoint receipts using Ed25519 (asymmetric).

Key custody:
  - The REMOTE anchor holds the private seed (IAAF_ANCHOR_PRIVATE_SEED) and signs.
  - IAAF holds ONLY the public verification key (IAAF_ANCHOR_PUBLIC_KEY).
  - The experiment/model subprocess never receives private material.
  - Verification keys can be distributed without granting signing authority.
  - Invalid or revoked signatures fail closed.

Receipts are persisted separately and never modify historical events.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime, timezone

from iaaf.anchor import ed25519


@dataclass
class Receipt:
    anchor_id: str
    seq: int
    checkpoint_hash: str
    prev_hash: str
    ts: str
    signature: str
    is_mock: bool
    key_id: str = ""

    def to_dict(self) -> dict:
        return {
            "anchor_id": self.anchor_id, "seq": self.seq,
            "checkpoint_hash": self.checkpoint_hash, "prev_hash": self.prev_hash,
            "ts": self.ts, "signature": self.signature,
            "is_mock": self.is_mock, "key_id": self.key_id,
        }

    def payload(self) -> bytes:
        return (f"{self.anchor_id}|{self.seq}|{self.checkpoint_hash}|"
                f"{self.prev_hash}|{self.ts}|{self.key_id}").encode()


def sign_receipt(private_seed: bytes, anchor_id: str, seq: int, checkpoint_hash: str,
                 prev_hash: str, ts: str | None = None, is_mock: bool = False,
                 key_id: str = "") -> Receipt:
    """Server-side signing (private seed stays on the remote anchor)."""
    ts = ts or datetime.now(timezone.utc).isoformat()
    rec = Receipt(anchor_id, seq, checkpoint_hash, prev_hash, ts, "", is_mock, key_id)
    rec.signature = ed25519.sign(private_seed, rec.payload()).hex()
    return rec


def verify_receipt(receipt: Receipt, public_key: bytes,
                   revoked_key_ids: set | None = None) -> bool:
    """Client-side verification (public key only). Fails closed on revoked keys."""
    if revoked_key_ids and receipt.key_id in revoked_key_ids:
        return False
    try:
        return ed25519.verify(public_key, bytes.fromhex(receipt.signature),
                              receipt.payload())
    except (ValueError, TypeError):
        return False


def load_public_key(env_var: str = "IAAF_ANCHOR_PUBLIC_KEY") -> bytes | None:
    val = os.environ.get(env_var)
    return bytes.fromhex(val) if val else None


def load_private_seed(env_var: str = "IAAF_ANCHOR_PRIVATE_SEED") -> bytes | None:
    """Server-only. Never set this in the experiment/client environment."""
    val = os.environ.get(env_var)
    return bytes.fromhex(val) if val else None