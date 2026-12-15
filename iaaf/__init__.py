"""IAAF — Independent AI Agent Framework.

Autonomous experimentation with independently defensible improvement claims.
D2-A local experimental mode: artifact integrity + provisional verification only.
"""

__version__ = "0.1.10-alpha"
D2_MODE = "D2-A"

try:
    import cryptography as _c
    CRYPTO_BACKEND = "cryptography"
    CRYPTO_VERSION = _c.__version__
except Exception:  # pragma: no cover
    CRYPTO_BACKEND = "unavailable"
    CRYPTO_VERSION = ""