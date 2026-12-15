"""Signing and verification for WitnessAttestations.

The witness signs its observation record with an Ed25519 key. Trust roots
are verifier-pinned: keys presented by the witness bundle are never
authoritative for trust decisions.
"""

from __future__ import annotations

import base64
import hashlib
from typing import Any

from iaaf.anchor import ed25519
from iaaf.witness.models import WitnessAttestation, WitnessIdentity, Observation


def _public_key_bytes(identity: WitnessIdentity) -> bytes:
    """Decode the witness public key from base64 or hex."""
    pk = identity.public_key.strip()
    try:
        return base64.b64decode(pk, validate=True)
    except Exception:
        return bytes.fromhex(pk)


def witness_id_for(identity: WitnessIdentity) -> str:
    """Compute the canonical witness_id: SHA-256(public_key + trust_domain)."""
    pk = _public_key_bytes(identity)
    domain = identity.trust_domain.encode("utf-8")
    return hashlib.sha256(pk + domain).hexdigest()


def sign_attestation(
    attestation: WitnessAttestation,
    private_seed: bytes,
    key_id: str,
) -> WitnessAttestation:
    """Sign a WitnessAttestation in place (Ed25519).

    Sets key_id before computing the signing payload so the signature covers
    the complete attestation including key_id. Returns the same object.
    """
    attestation.key_id = key_id
    sig = ed25519.sign(private_seed, attestation.payload()).hex()
    attestation.signature = sig
    return attestation


def verify_attestation(
    attestation: WitnessAttestation,
    public_key: bytes,
) -> bool:
    """Verify a WitnessAttestation signature against a public key.

    Fails closed: returns False on any malformed input.
    """
    if not attestation.signature or not attestation.key_id:
        return False
    if not public_key or len(public_key) != 32:
        return False
    try:
        sig = bytes.fromhex(attestation.signature)
    except (ValueError, TypeError):
        return False
    return ed25519.verify(public_key, sig, attestation.payload())


def build_identity(
    witness_type: str,
    trust_domain: str,
    public_key_b64: str,
    trust_roots: list[str] | None = None,
    capabilities: list[str] | None = None,
    limitations: list[str] | None = None,
    registered_at: str | None = None,
) -> WitnessIdentity:
    """Build a WitnessIdentity and compute its witness_id."""
    import datetime

    ts = registered_at or datetime.datetime.now(datetime.timezone.utc).isoformat()
    identity = WitnessIdentity(
        witness_type=witness_type,
        trust_domain=trust_domain,
        public_key=public_key_b64,
        trust_roots=list(trust_roots or []),
        capabilities=list(capabilities or []),
        limitations=list(limitations or []),
        registered_at=ts,
    )
    identity.witness_id = witness_id_for(identity)
    return identity


def make_observation(
    observation_type: str,
    actor: str,
    source: str,
    timestamp_utc: str,
    observation_id: str | None = None,
    path: str | None = None,
    operation: str | None = None,
    result: str | None = None,
    details: dict[str, Any] | None = None,
    hash_chain_link: str | None = None,
) -> Observation:
    """Factory for creating an Observation."""
    import uuid

    return Observation(
        observation_id=observation_id or uuid.uuid4().hex,
        observation_type=observation_type,
        actor=actor,
        timestamp_utc=timestamp_utc,
        source=source,
        path=path,
        operation=operation,
        result=result,
        details=details or {},
        hash_chain_link=hash_chain_link,
    )


def hash_chain_link(previous: Observation | None) -> str | None:
    """Compute the SHA-256 hash chain link for chaining observations."""
    if previous is None:
        return None
    import hashlib

    return hashlib.sha256(previous.payload()).hexdigest()
