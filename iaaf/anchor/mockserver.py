"""MOCK remote anchor HTTP server for integration testing ONLY.

This is NOT a genuine external service and NOT WORM storage. It runs in a
separate process/thread that holds the private signing seed and signs receipts,
so the client (IAAF) holds only the public key. Used to validate the
HttpRemoteAnchor wire protocol, conditional append, idempotency, rotation and
revocation without any real external infrastructure.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from iaaf.anchor import ed25519
from iaaf.anchor.base import compute_hash
from iaaf.anchor.receipt import sign_receipt


class _State:
    def __init__(self, seed: bytes, anchor_id: str = "mock-remote"):
        self.seed = seed
        self.anchor_id = anchor_id
        self.key_id = "k1"
        self.revoked: set = set()
        self.checkpoints: dict[int, dict] = {}
        self.order: list[int] = []
        self.idem: dict[str, dict] = {}

    def rotate(self, new_seed: bytes, revoke_old: bool = True) -> None:
        if revoke_old:
            self.revoked.add(self.key_id)
        self.seed = new_seed
        self.key_id = "k2" if self.key_id == "k1" else "k1"


def _handler(state: _State):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):  # silence
            pass

        def _send(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            if self.path != "/checkpoints":
                return self._send(404, {"error": "not found"})
            n = int(self.headers.get("Content-Length", 0))
            payload = json.loads(self.rfile.read(n) or b"{}")
            idem = payload.get("idempotency_key", "")
            if idem and idem in state.idem:
                return self._send(200, {"receipt": state.idem[idem]})
            seq = payload["seq"]
            prev = payload["prev_hash"]
            last = state.order[-1] if state.order else None
            expected_prev = state.checkpoints[last]["hash"] if last is not None else "GENESIS"
            if seq != (last + 1 if last is not None else 1) or prev != expected_prev:
                return self._send(409, {"error": "sequence/prev conflict"})
            ts = payload.get("ts") or "2026-01-01T00:00:00+00:00"
            ev_hash = payload["events_hash"]
            cp_hash = compute_hash(state.anchor_id, seq, ts, ev_hash, prev)
            cp = {
                "anchor_id": state.anchor_id, "seq": seq, "ts": ts,
                "event_count": payload["event_count"],
                "first_event_id": payload["first_event_id"],
                "last_event_id": payload["last_event_id"],
                "events_hash": ev_hash, "prev_hash": prev, "hash": cp_hash,
                "is_mock": True,
            }
            receipt = sign_receipt(state.seed, state.anchor_id, seq, cp_hash, prev,
                                   ts=ts, is_mock=True, key_id=state.key_id)
            rc = receipt.to_dict()
            rc.update({k: cp[k] for k in
                       ("event_count", "first_event_id", "last_event_id", "events_hash")})
            state.checkpoints[seq] = cp
            state.order.append(seq)
            if idem:
                state.idem[idem] = rc
            return self._send(200, {"receipt": rc})

        def do_GET(self):
            if self.path == "/latest":
                if not state.order:
                    return self._send(404, {"error": "empty"})
                return self._send(200, state.checkpoints[state.order[-1]])
            if self.path.startswith("/checkpoints/"):
                try:
                    seq = int(self.path.rsplit("/", 1)[1])
                except ValueError:
                    return self._send(404, {"error": "bad seq"})
                if seq not in state.checkpoints:
                    return self._send(404, {"error": "missing"})
                return self._send(200, state.checkpoints[seq])
            return self._send(404, {"error": "not found"})

    return H


class MockRemoteServer:
    is_mock = True

    def __init__(self, seed: bytes | None = None, anchor_id: str = "mock-remote"):
        self.state = _State(seed or bytes(range(32)), anchor_id)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _handler(self.state))
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        host, port = self.httpd.server_address
        return f"http://{host}:{port}"

    @property
    def public_key(self) -> bytes:
        return ed25519.publickey(self.state.seed)

    def start(self):
        self.thread.start()
        return self

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def rotate(self, new_seed: bytes):
        self.state.rotate(new_seed)