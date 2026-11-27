# File: testdata/ref/h2c.py
"""Reference hash-to-curve for P-256, written from RFC 9380.

Suite P256_XMD:SHA-256_SSWU_RO_: expand_message_xmd with SHA-256, L = 48,
m = 1, k = 128, Simplified SWU with Z = -10, cofactor 1.

Test tooling, written separately from the Go code on purpose. NOT constant
time. That is acceptable for hash-to-curve here because every input (a scope
or a fixed tag) is public; it must never be used with a secret input.
"""
from __future__ import annotations

import hashlib

from p256 import A, B, P, add

Z: int = (-10) % P
L: int = 48            # ceil((ceil(log2(p)) + k) / 8) with k = 128
B_IN_BYTES: int = 32   # SHA-256 output size
S_IN_BYTES: int = 64   # SHA-256 input block size
MIN_DST: int = 16      # RFC 9380 section 3.1 recommends 16; we require it
MAX_DST: int = 255     # longer tags would need the oversize-DST hashing: refused


def _check_dst(dst: bytes) -> None:
    if not MIN_DST <= len(dst) <= MAX_DST:
        raise ValueError("DST length must be between 16 and 255 bytes")


def expand_message_xmd(msg: bytes, dst: bytes, len_in_bytes: int) -> bytes:
    """RFC 9380 section 5.3.1 with H = SHA-256."""
    _check_dst(dst)
    ell = -(-len_in_bytes // B_IN_BYTES)
    if ell > 255 or len_in_bytes > 65535 or len_in_bytes < 1:
        raise ValueError("bad output length")
    dst_prime = dst + bytes([len(dst)])
    z_pad = bytes(S_IN_BYTES)
    l_i_b_str = len_in_bytes.to_bytes(2, "big")
    msg_prime = z_pad + msg + l_i_b_str + b"\x00" + dst_prime
    b0 = hashlib.sha256(msg_prime).digest()
    bi = hashlib.sha256(b0 + b"\x01" + dst_prime).digest()
    out = bi
    for i in range(2, ell + 1):
        xored = bytes(x ^ y for x, y in zip(b0, bi))
        bi = hashlib.sha256(xored + bytes([i]) + dst_prime).digest()
        out += bi
    return out[:len_in_bytes]


def hash_to_field(msg: bytes, dst: bytes, count: int) -> list[int]:
    """RFC 9380 section 5.2 with m = 1."""
    uniform = expand_message_xmd(msg, dst, count * L)
    return [int.from_bytes(uniform[i * L:(i + 1) * L], "big") % P
            for i in range(count)]


def inv0(x: int) -> int:
    return pow(x, P - 2, P)


def is_square(x: int) -> bool:
    return pow(x, (P - 1) // 2, P) in (0, 1)


def sqrt(x: int) -> int:
    """P = 3 mod 4, so the square root is x^((p+1)/4) (RFC 9380 appendix I.1)."""
    r = pow(x, (P + 1) // 4, P)
    if r * r % P != x % P:
        raise ValueError("not a square")
    return r


def sgn0(x: int) -> int:
    return x % 2


def map_to_curve_sswu(u: int) -> tuple[int, int]:
    """RFC 9380 section 6.6.2 (Simplified SWU), textbook form."""
    tv1 = inv0((Z * Z * pow(u, 4, P) + Z * u * u) % P)
    x1 = (-B * pow(A, P - 2, P) * (1 + tv1)) % P
    if tv1 == 0:
        x1 = B * pow(Z * A % P, P - 2, P) % P
    gx1 = (x1**3 + A * x1 + B) % P
    x2 = Z * u * u * x1 % P
    gx2 = (x2**3 + A * x2 + B) % P
    if is_square(gx1):
        x, y = x1, sqrt(gx1)
    else:
        x, y = x2, sqrt(gx2)
    if sgn0(u) != sgn0(y):
        y = (-y) % P
    return (x, y)


def on_curve(pt: tuple[int, int]) -> bool:
    x, y = pt
    return (y * y - (x**3 + A * x + B)) % P == 0


def hash_to_curve(msg: bytes, dst: bytes) -> tuple[int, int]:
    """RFC 9380 section 3: hash_to_curve = clear_cofactor(Q0 + Q1), h_eff = 1."""
    u0, u1 = hash_to_field(msg, dst, 2)
    q0 = map_to_curve_sswu(u0)
    q1 = map_to_curve_sswu(u1)
    r = add(q0, q1)
    if r is None:
        raise ValueError("the result is the identity")
    return r
