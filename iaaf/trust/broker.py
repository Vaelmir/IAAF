"""Trusted evaluator broker (skeleton).

Runs the evaluator on behalf of the control plane and returns a cryptographically
authenticated result. The broker is intended to run under a dedicated restricted
identity (D2-B); candidate code never executes inside it. It accepts STRUCTURED
requests only -- never arbitrary commands.

This module is the trust seam; it is not itself a privilege boundary. Enforcing
confidentiality/isolation requires the OS identities provisioned by
scripts/provision_iaaf.ps1 (not applied automatically).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path

from iaaf.anchor import ed25519
from iaaf.anchor.receipt import sign_receipt

METRIC_RE = re.compile(r"metric:\s*(-?\d+(?:\.\d+)?)")


@dataclass
class EvalRequest:
    request_id: str
    worktree: str
    eval_entry: str
    timeout_s: int = 60


@dataclass
class EvalResult:
    request_id: str
    metric: float
    ok: bool
    error: str = ""


def _validate(req: dict, allowed_root: str) -> EvalRequest:
    for k in ("request_id", "worktree", "eval_entry"):
        if k not in req:
            raise ValueError(f"missing field: {k}")
    wt = req["worktree"]
    if os.path.islink(wt):
        raise ValueError("reparse_point_rejected")
    real = os.path.realpath(wt)
    allowed = os.path.realpath(allowed_root)
    if real != allowed and not real.startswith(allowed + os.sep):
        raise ValueError("unauthorized_path")
    return EvalRequest(req["request_id"], wt, req["eval_entry"],
                       int(req.get("timeout_s", 60)))


def evaluate(req: dict, allowed_root: str = r"C:\IAAF_iaaf\work") -> EvalResult:
    r = _validate(req, allowed_root)
    from iaaf.runtime import run_with_timeout
    import sys
    res = run_with_timeout([sys.executable, r.eval_entry], r.timeout_s, cwd=r.worktree)
    if res.timed_out:
        return EvalResult(r.request_id, 0.0, False, "timeout")
    m = METRIC_RE.search(res.stdout)
    if not m:
        return EvalResult(r.request_id, 0.0, False, "no metric")
    return EvalResult(r.request_id, float(m.group(1)), True)


def sign_result(result: EvalResult, private_seed: bytes, key_id: str = "eval-k1") -> dict:
    """Broker-side signing (private seed stays with the evaluator identity)."""
    payload = json.dumps({"request_id": result.request_id, "metric": result.metric,
                          "ok": result.ok, "error": result.error}, sort_keys=True)
    cp_hash = hashlib.sha256(payload.encode()).hexdigest()
    rec = sign_receipt(private_seed, "eval-broker", 0, cp_hash, "GENESIS",
                       is_mock=False, key_id=key_id)
    return {"result": result.__dict__, "receipt": rec.to_dict(),
            "public_key": ed25519.publickey(private_seed).hex()}


def verify_result(bundle: dict, public_key: bytes) -> bool:
    from iaaf.anchor.receipt import Receipt, verify_receipt
    rc = bundle["receipt"]
    res = bundle["result"]
    payload = json.dumps({"request_id": res["request_id"], "metric": res["metric"],
                          "ok": res["ok"], "error": res["error"]}, sort_keys=True)
    if hashlib.sha256(payload.encode()).hexdigest() != rc["checkpoint_hash"]:
        return False
    receipt = Receipt(rc["anchor_id"], rc["seq"], rc["checkpoint_hash"],
                      rc["prev_hash"], rc["ts"], rc["signature"],
                      rc.get("is_mock", False), rc.get("key_id", ""))
    return verify_receipt(receipt, public_key)