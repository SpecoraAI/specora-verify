"""Reject Ed25519 public keys that cannot bind a signature to a signer.

A public key that is a point of small order (one of the eight points whose
order divides 8), that is not on the curve, or that uses a non-canonical
encoding is refused before any signature is checked. With a small-order key
some fixed signatures verify for every message, so a "signature verified"
result would say nothing about who signed.

Stdlib only: the check decodes the point with plain integer arithmetic and
multiplies it by 8.
"""

from __future__ import annotations

_P = 2**255 - 19
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _decode(raw: bytes) -> tuple[int, int] | None:
    """Decode a 32-byte Ed25519 point; None if non-canonical or off the curve."""
    if len(raw) != 32:
        return None
    value = int.from_bytes(raw, "little")
    sign = value >> 255
    y = value & ((1 << 255) - 1)
    if y >= _P:
        return None
    yy = y * y % _P
    xx = (yy - 1) * pow(_D * yy + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x * x - xx) % _P != 0:
        return None
    if x == 0 and sign:
        return None
    if x & 1 != sign:
        x = _P - x
    return x, y


def _add(a: tuple[int, int], b: tuple[int, int]) -> tuple[int, int]:
    x1, y1 = a
    x2, y2 = b
    t = _D * x1 * x2 * y1 * y2 % _P
    x3 = (x1 * y2 + x2 * y1) * pow(1 + t, _P - 2, _P) % _P
    y3 = (y1 * y2 + x1 * x2) * pow(1 - t, _P - 2, _P) % _P
    return x3, y3


def weak_ed25519_key_reason(raw: bytes) -> str | None:
    """Return why a raw 32-byte Ed25519 public key is unusable, or None if it is usable."""
    point = _decode(raw)
    if point is None:
        return "Ed25519 public key is not a canonical encoding of a point on the curve"
    for _ in range(3):
        point = _add(point, point)
    if point == (0, 1):
        return (
            "Ed25519 public key is a point of small order; signatures made for it "
            "do not identify a signer"
        )
    return None
