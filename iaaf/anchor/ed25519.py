"""Minimal pure-stdlib Ed25519 (RFC 8032) for receipt signatures.

The remote anchor holds the private seed and signs; IAAF holds only the public
key and verifies. The experiment/model subprocess never receives private
material. This avoids any third-party dependency.

Reference: RFC 8032 section 5.1.
"""

from __future__ import annotations

import hashlib

_q = 2 ** 255 - 19
_l = 2 ** 252 + 27742317777372353535851937790883648493


def _inv(x: int) -> int:
    return pow(x, _q - 2, _q)


_d = (-121665 * _inv(121666)) % _q
_I = pow(2, (_q - 1) // 4, _q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(_d * y * y + 1)
    x = pow(xx, (_q + 3) // 8, _q)
    if (x * x - xx) % _q != 0:
        x = (x * _I) % _q
    if x % 2 != 0:
        x = _q - x
    return x


_By = (4 * _inv(5)) % _q
_Bx = _xrecover(_By)
_B = [_Bx % _q, _By % _q, 1, (_Bx * _By) % _q]


def _edwards(P, Q):
    x1, y1, z1, t1 = P
    x2, y2, z2, t2 = Q
    a = (y1 - x1) * (y2 - x2) % _q
    b = (y1 + x1) * (y2 + x2) % _q
    c = t1 * 2 * _d * t2 % _q
    dd = z1 * 2 * z2 % _q
    e = b - a
    f = dd - c
    g = dd + c
    h = b + a
    return [(e * f) % _q, (g * h) % _q, (f * g) % _q, (e * h) % _q]


def _scalarmult(P, e: int):
    Q = [0, 1, 1, 0]
    while e > 0:
        if e & 1:
            Q = _edwards(Q, P)
        P = _edwards(P, P)
        e >>= 1
    return Q


def _encodepoint(P) -> bytes:
    x, y, z, t = P
    zi = _inv(z)
    x = x * zi % _q
    y = y * zi % _q
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32))


def _decodepoint(s: bytes):
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    x = _xrecover(y)
    if (x & 1) != (s[31] >> 7):
        x = _q - x
    P = [x, y, 1, (x * y) % _q]
    if not _isoncurve(P):
        raise ValueError("invalid point")
    return P


def _isoncurve(P) -> bool:
    x, y, z, t = P
    return (-x * x + y * y - z * z - _d * t * t) % _q == 0


def _clamp(h: bytes) -> int:
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= (1 << 254)
    return a


def publickey(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = _clamp(h)
    return _encodepoint(_scalarmult(_B, a))


def sign(seed: bytes, msg: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a = _clamp(h)
    prefix = h[32:]
    A = _encodepoint(_scalarmult(_B, a))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % _l
    R = _encodepoint(_scalarmult(_B, r))
    k = int.from_bytes(hashlib.sha512(R + A + msg).digest(), "little") % _l
    S = (r + k * a) % _l
    return R + S.to_bytes(32, "little")


def verify(public: bytes, sig: bytes, msg: bytes) -> bool:
    if len(public) != 32 or len(sig) != 64:
        return False
    R = sig[:32]
    S = int.from_bytes(sig[32:], "little")
    if S >= _l:
        return False
    try:
        A = _decodepoint(public)
        Rs = _decodepoint(R)
    except ValueError:
        return False
    k = int.from_bytes(hashlib.sha512(R + public + msg).digest(), "little") % _l
    left = _scalarmult(_B, S)
    right = _edwards(Rs, _scalarmult(A, k))
    return _encodepoint(left) == _encodepoint(right)