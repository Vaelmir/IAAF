"""Signed checkpoint receipts (HMAC-SHA256).

A receipt is an independently verifiable acknowledgement of a checkpoint. The
signing key must be held separately from the experiment process. Receipts are
persisted separately and never modify historical events.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass
from datetime import datetime, timezone


@dataclass
class Receipt:
    anchor_id: str
    seq: int
    checkpoint_hash: str
    prev_hash: str
    ts: str
    signature: str
    is_mock: bool

    def to_dict(self) -> dict:
        return {
            "anchor_id": self.anchor_id, "seq": self.seq,
            "checkpoint_hash": self.checkpoint_hash, "prev_hash": self.prev_hash,
            "ts": self.ts, "signature": self.signature, "is_mock": self.is_mock,
        }


def _signing_payload(anchor_id: str, seq: int, checkpoint_hash: str,
                     prev_hash: str, ts: str) -> bytes:
    return f"{anchor_id}|{seq}|{checkpoint_hash}|{prev_hash}|{ts}".encode()


def sign(anchor_id: str, seq: int, checkpoint_hash: str, prev_hash: str,
         key: bytes, ts: str | None = None, is_mock: bool = True) -> Receipt:
    ts = ts or datetime.now(timezone.utc).isoformat()
    sig = hmac.new(key, _signing_payload(anchor_id, seq, checkpoint_hash,
                                         prev_hash, ts), hashlib.sha256).hexdigest()
    return Receipt(anchor_id, seq, checkpoint_hash, prev_hash, ts, sig, is_mock)


def verify(receipt: Receipt, key: bytes) -> bool:
    expected = hmac.new(key, _signing_payload(
        receipt.anchor_id, receipt.seq, receipt.checkpoint_hash,
        receipt.prev_hash, receipt.ts), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, receipt.signature)


def load_key(env_var: str = "IAAF_ANCHOR_KEY") -> bytes | None:
    val = os.environ.get(env_var)
    return val.encode() if val else None