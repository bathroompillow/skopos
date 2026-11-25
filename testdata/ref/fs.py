# File: testdata/ref/fs.py
"""Reference Fiat-Shamir layer, written from draft-irtf-cfrg-fiat-shamir-04.

This is test tooling. It is written separately from the Go code on purpose
(INV-TST-4) so that a mistake in one is not repeated in the other. It uses
only the Python standard library. It is NOT constant time and must never
handle real secrets.
"""
from __future__ import annotations

import hashlib

# SHAKE128 rate in bytes: block size at which the XOF absorbs input
# (draft section 9, table 1).
RATE: int = 168

# Domain separator of DeriveSessionID: exactly 32 bytes (draft section 5.1).
SESSION_ID_DS: bytes = b"irtf-cfrg-fiat-shamir/session-id"
assert len(SESSION_ID_DS) == 32


def xof(message: bytes, length: int) -> bytes:
    """XOF(M, L): SHAKE128 of M, L bytes of output."""
    return hashlib.shake_128(message).digest(length)


class Sponge:
    """The XOF duplex sponge of draft section 4.2.

    The state is the bytes absorbed so far (m) and the number of output
    bytes already squeezed since m last changed (offset). Squeeze re-hashes
    m on every call, which is quadratic in the number of rounds; that is fine
    for a reference and keeps it identical to the draft's definition.
    """

    def __init__(self, session_id: bytes) -> None:
        if len(session_id) != 32:
            raise ValueError("session_id must be 32 bytes")
        # Init: the session identifier padded with zeros to one rate block.
        self.m: bytes = session_id + bytes(RATE - 32)
        self.offset: int = 0

    def absorb(self, x: bytes) -> None:
        """Absorbing the empty string leaves the state unchanged."""
        if x:
            self.m += x
            self.offset = 0

    def squeeze(self, n: int) -> bytes:
        out = xof(self.m, self.offset + n)[self.offset : self.offset + n]
        self.offset += n
        return out


def derive_session_id(tag: bytes) -> bytes:
    """DeriveSessionID(tag), draft section 5.1."""
    s = Sponge(SESSION_ID_DS)
    s.absorb(tag)
    return s.squeeze(32)


def le(n: int, width: int) -> bytes:
    """LE(n, w): little-endian, fails if n does not fit."""
    if not 0 <= n < 256**width:
        raise ValueError("integer does not fit")
    return n.to_bytes(width, "little")


def le2ip(data: bytes) -> int:
    """LE2IP(x): little-endian bytes to a non-negative integer."""
    return int.from_bytes(data, "little")


def decode_uint(buf: bytes, modulus: int, ns: int) -> int:
    """DecodeUint, draft appendix A.1.2: Ns + 16 bytes, little-endian, mod M."""
    if len(buf) != ns + 16:
        raise ValueError("buffer must be Ns + 16 bytes")
    return le2ip(buf) % modulus
