# File: testdata/ref/p256.py
"""Minimal P-256 arithmetic for checking test vectors.

Affine coordinates, Python integers. NOT constant time and slow: it exists
only to check public test vectors. Never use it with a real secret.
"""
from __future__ import annotations

Point = tuple[int, int] | None  # None is the identity element

P: int = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
N: int = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
A: int = P - 3
B: int = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
G: tuple[int, int] = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)


def add(p: Point, q: Point) -> Point:
    if p is None:
        return q
    if q is None:
        return p
    if p[0] == q[0] and (p[1] + q[1]) % P == 0:
        return None
    if p == q:
        lam = (3 * p[0] * p[0] + A) * pow(2 * p[1], -1, P) % P
    else:
        lam = (q[1] - p[1]) * pow(q[0] - p[0], -1, P) % P
    x = (lam * lam - p[0] - q[0]) % P
    return (x, (lam * (p[0] - x) - p[1]) % P)


def mul(k: int, p: Point) -> Point:
    r: Point = None
    while k:
        if k & 1:
            r = add(r, p)
        p = add(p, p)
        k >>= 1
    return r


def neg(p: Point) -> Point:
    return None if p is None else (p[0], (-p[1]) % P)


def decompress(b: bytes) -> tuple[int, int]:
    """Compressed point only (prefix 0x02 or 0x03), as the CFRG draft requires.

    Raises ValueError on any other prefix, wrong length, non-canonical
    coordinate, or a coordinate that is not on the curve.
    """
    if len(b) != 33 or b[0] not in (2, 3):
        raise ValueError("not a compressed point")
    x = int.from_bytes(b[1:], "big")
    if x >= P:
        raise ValueError("non-canonical coordinate")
    y2 = (x**3 + A * x + B) % P
    y = pow(y2, (P + 1) // 4, P)
    if y * y % P != y2:
        raise ValueError("not on the curve")
    if (y & 1) != (b[0] & 1):
        y = P - y
    return (x, y)


def compress(pt: Point) -> bytes:
    if pt is None:
        raise ValueError("the identity has no compressed encoding here")
    return bytes([2 + (pt[1] & 1)]) + pt[0].to_bytes(32, "big")
