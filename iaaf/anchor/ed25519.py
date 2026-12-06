"""Ed25519 backed by the vetted `cryptography` library (production).

The remote anchor holds the private seed and signs; IAAF holds only the public
key and verifies. The experiment/model subprocess never receives private
material. The handwritten implementation lives in `ed25519_ref.py` for test
interoperability only and is never used for production signing.
"""

from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

BACKEND = "cryptography"
MIN_VERSION = "41.0.0"


def publickey(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    sk = Ed25519PrivateKey.from_private_bytes(seed)
    return sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def sign(seed: bytes, msg: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    return Ed25519PrivateKey.from_private_bytes(seed).sign(msg)


def verify(public: bytes, sig: bytes, msg: bytes) -> bool:
    if len(public) != 32 or len(sig) != 64:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False