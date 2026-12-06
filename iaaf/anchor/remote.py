"""Provider-independent remote anchor backend.

A genuine external anchor requires an independently controlled, append-only
service with separately held credentials. This backend talks to such a service
over HTTP and FAILS CLOSED when unconfigured/unreachable/conflicting. It never
claims WORM protection without evidence.

Wire protocol (JSON):
  POST {endpoint}/checkpoints
    {"anchor_id","seq","prev_hash","events_hash","event_count",
     "first_event_id","last_event_id","ts","idempotency_key"}
    -> 200 {"receipt": {...}} | 409 conflict | 4xx error
  GET  {endpoint}/checkpoints/{seq} -> checkpoint
  GET  {endpoint}/latest -> checkpoint
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Sequence

from iaaf.anchor.base import Anchor, AnchorCheckpoint, AnchorError, AnchorUnavailable
from iaaf.anchor.receipt import Receipt
from iaaf.anchor.verifier import events_hash


@dataclass
class RemoteConfig:
    endpoint: str
    anchor_id: str = "external"
    timeout_s: int = 30
    public_key_hex: str = ""   # client holds only the public verification key


class HttpRemoteAnchor(Anchor):
    is_mock = False

    def __init__(self, cfg: RemoteConfig | None = None) -> None:
        self.cfg = cfg
        self.endpoint = cfg.endpoint if cfg else None

    def identity(self) -> str:
        if not self.endpoint:
            raise AnchorUnavailable("no external anchor endpoint configured")
        return self.cfg.anchor_id

    def _request(self, method: str, path: str, payload: dict | None = None):
        if not self.endpoint:
            raise AnchorUnavailable("no external anchor endpoint configured")
        url = self.endpoint.rstrip("/") + path
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(url, data=data, method=method,
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.cfg.timeout_s) as resp:
                return resp.status, json.loads(resp.read().decode() or "{}")
        except urllib.error.HTTPError as e:
            body = e.read().decode(errors="replace")
            return e.code, {"error": body}
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise AnchorUnavailable(f"external anchor unreachable: {e}")

    def submit(self, events: Sequence, expected_seq: int, prev_hash: str,
               idempotency_key: str) -> tuple[AnchorCheckpoint, Receipt]:
        ev_hash = events_hash(events)
        payload = {
            "anchor_id": self.cfg.anchor_id, "seq": expected_seq,
            "prev_hash": prev_hash, "events_hash": ev_hash,
            "event_count": len(events),
            "first_event_id": events[0].event_id if events else "",
            "last_event_id": events[-1].event_id if events else "",
            "ts": "", "idempotency_key": idempotency_key,
        }
        status, body = self._request("POST", "/checkpoints", payload)
        if status == 409:
            raise AnchorError(f"conflicting checkpoint: {body}")
        if status != 200 or "receipt" not in body:
            raise AnchorError(f"anchor rejected submission ({status}): {body}")
        rc = body["receipt"]
        cp = AnchorCheckpoint(
            anchor_id=rc["anchor_id"], seq=rc["seq"], ts=rc["ts"],
            event_count=rc["event_count"], first_event_id=rc["first_event_id"],
            last_event_id=rc["last_event_id"], events_hash=rc["events_hash"],
            prev_hash=rc["prev_hash"], hash=rc["checkpoint_hash"], is_mock=False,
        )
        receipt = Receipt(
            anchor_id=rc["anchor_id"], seq=rc["seq"],
            checkpoint_hash=rc["checkpoint_hash"], prev_hash=rc["prev_hash"],
            ts=rc["ts"], signature=rc["signature"],
            is_mock=rc.get("is_mock", False), key_id=rc.get("key_id", ""),
        )
        # Client verifies the server's signature with the public key only.
        from iaaf.anchor.receipt import verify_receipt
        pk = bytes.fromhex(self.cfg.public_key_hex) if self.cfg.public_key_hex else None
        if pk is None:
            raise AnchorUnavailable("no public verification key configured")
        if not verify_receipt(receipt, pk):
            raise AnchorError("invalid anchor receipt signature")
        return cp, receipt

    def latest(self) -> AnchorCheckpoint:
        status, body = self._request("GET", "/latest")
        if status != 200:
            raise AnchorUnavailable(f"no latest checkpoint ({status})")
        return AnchorCheckpoint(**body)

    def get(self, seq: int) -> AnchorCheckpoint:
        status, body = self._request("GET", f"/checkpoints/{seq}")
        if status != 200:
            raise AnchorUnavailable(f"missing checkpoint {seq} ({status})")
        return AnchorCheckpoint(**body)

    def verify(self, checkpoint: AnchorCheckpoint) -> bool:
        # Re-fetch and compare the immutable remote copy.
        remote = self.get(checkpoint.seq)
        return remote.hash == checkpoint.hash