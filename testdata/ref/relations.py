# File: testdata/ref/relations.py
"""Generate sigma_relations.txt: vectors for the three relations of
SPEC 2.10. Both the Python reference (testdata/ref) and the Go proof
engine (internal/proof) read the output file; a mismatch is a finding.

Usage:
    python3 testdata/ref/relations.py
"""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Iterator

import fs
import h2c
import p256

Point = p256.Point
G = p256.G
N = p256.N

H_TAG = b"SEPKV-V01-PARAMS-H"
NYM_TAG = b"SEPKV-V01-NYM-SCOPE"
PARAMS_DOMAIN = b"SEPKV-PARAMS-V01"
TYPE_TAG = 0x10
SUITE_ID = 1
VERSION = 1

def rel_eq_dlog(B1: Point, P1: Point, B2: Point, P2: Point):
    """P1 = k*B1, P2 = k*B2. Witness (k). Statement: B1, P1, B2, P2."""
    return [B1, P1, B2, P2], [P1, P2], [[B1], [B2]]

def rel_sign(B: Point, Q: Point):
    """Q = k*B. Witness (k). Statement: B, Q; msg is the D field."""
    return [B, Q], [Q], [[B]]

def _scalar(label: str) -> int:
    """Deterministic nonzero scalar in [1, N-1] from a label."""
    m = hashlib.shake_128(label.encode("ascii")).digest(64)
    return int.from_bytes(m, "big") % (N - 1) + 1

def _uniform_scalar(label: str) -> int:
    """Deterministic scalar in [0, N-1] from a label."""
    m = hashlib.shake_128(label.encode("ascii")).digest(64)
    return int.from_bytes(m, "big") % N

def _len4(b: bytes) -> bytes:
    return len(b).to_bytes(4, "little") + b


# Suite constant: the second generator, derived from the documented tag.
H: Point = h2c.hash_to_curve(b"", H_TAG)
if H is None:
    raise AssertionError("H is the identity")


def fingerprint(epoch: int, X0: Point, X1: Point) -> bytes:
    enc = (bytes([TYPE_TAG, SUITE_ID])
           + VERSION.to_bytes(2, "big")
           + epoch.to_bytes(2, "big")
           + p256.compress(X0)
           + p256.compress(X1))
    return hashlib.shake_128(PARAMS_DOMAIN + enc).digest(32)


def tag_digest(relation: str, fields: list[bytes]) -> bytes:
    m = _len4(relation.encode("ascii"))
    for f in fields:
        m += _len4(f)
    return hashlib.shake_128(m).digest(32)


def tag(epoch: int, fp: bytes, relation: str, fields: list[bytes]) -> bytes:
    d = tag_digest(relation, fields)
    t = (
        f"SEPKV-V01-{epoch:04d}-CMPT-with-sigma-proofs_Shake128_P256-"
        f"{fp.hex()}-{d.hex()}"
    ).encode("ascii")
    assert len(t) == 181, len(t)
    return t


def challenge(tag_b: bytes, statement: list[Point],
              commitments: list[Point]) -> int:
    s = fs.Sponge(fs.derive_session_id(tag_b))
    for p in statement:
        s.absorb(p256.compress(p))
    for a in commitments:
        s.absorb(p256.compress(a))
    return fs.decode_uint(s.squeeze(48), N, 32)


def _sum(coeffs: list[Point | None], scalars: list[int]) -> Point:
    acc: Point = None
    for c, k in zip(coeffs, scalars):
        if c is None:
            continue
        term = p256.mul(k, c)
        acc = term if acc is None else p256.add(acc, term)
    if acc is None:
        raise ValueError("equation with no terms")
    return acc


def prove(tag_b: bytes, statement: list[Point],
          X: list[list[Point | None]], witness: list[int],
          nonces: list[int]) -> bytes:
    """Compact proof c || responses; each scalar 32-byte BE."""
    A = [_sum(row, nonces) for row in X]
    c = challenge(tag_b, statement, A)
    out = c.to_bytes(32, "big")
    for n, w in zip(nonces, witness):
        out += ((n + c * w) % N).to_bytes(32, "big")
    return out


def verify(tag_b: bytes, statement: list[Point], Y: list[Point],
           X: list[list[Point | None]], proof: bytes) -> bool:
    n_w = max(len(row) for row in X)
    if len(proof) != 32 * (1 + n_w):
        return False
    c = int.from_bytes(proof[:32], "big")
    if c >= N:
        return False
    responses = []
    for i in range(n_w):
        s = int.from_bytes(proof[32 * (1 + i):32 * (2 + i)], "big")
        if s >= N:
            return False
        responses.append(s)
    # INV-ZK-8: identity image and identity commitment. None at a
    # coefficient position means "no term" (skipped, as in _sum); no
    # relation in this module places the identity at a coefficient, so
    # there is no identity-column check here.
    for y in Y:
        if y is None:
            return False
    A = []
    for i, row in enumerate(X):
        try:
            a = _sum(row, responses)
        except ValueError:
            # All terms cancelled: the commitment is identity.
            return False
        a = p256.add(a, p256.neg(p256.mul(c, Y[i])))
        if a is None:
            return False
        A.append(a)
    return challenge(tag_b, statement, A) == c


# --- The three relations of SPEC 2.10 --------------------------------------

def rel_request(X1: Point) -> list[list[Point | None]]:
    """Cp = k*X1 + s*G. Witness order (k, s). Statement absorbed: empty."""
    return [[X1, G]]


def rel_response(X0: Point, Up: Point, Vp: Point, Cp: Point):
    """X0 = x0*H, Up = u*G, Vp = x0*Up + u*Cp. Witness (x0, u)."""
    return [], [X0, Up, Vp], [[H, None], [None, G], [Up, Cp]]


def rel_registration(T: Point, Up: Point, C1: Point, Z: Point, Nym: Point,
                     X1: Point):
    """nym = k*T, C1 = k*Up + r1*G, Z = r1*X1 + rp*(-H). Witness (k,r1,rp)."""
    return (
        [T, Up, C1, Z, Nym],
        [Nym, C1, Z],
        [[T, None, None], [Up, G, None], [None, X1, p256.neg(H)]],
    )


# --- Generator -------------------------------------------------------------

def generate() -> Iterator[dict[str, str]]:
    x0s = _scalar("server.x0")
    x1s = _scalar("server.x1")
    X0 = p256.mul(x0s, H)
    X1 = p256.mul(x1s, G)
    fp0 = fingerprint(0, X0, X1)
    fp42 = fingerprint(42, X0, X1)

    # ---- issuance-request ----
    k = _scalar("req.k")
    s = _scalar("req.s")
    nk = _scalar("req.nk")
    ns = _scalar("req.ns")
    Cp = p256.add(p256.mul(k, X1), p256.mul(s, G))
    X = rel_request(X1)
    tag0 = tag(0, fp0, "issuance-request", [p256.compress(Cp)])
    proof = prove(tag0, [], X, [k, s], [nk, ns])
    base = {
        "Relation": "issuance-request",
        "Epoch": "0000",
        "X0": p256.compress(X0).hex(),
        "X1": p256.compress(X1).hex(),
        "Cp": p256.compress(Cp).hex(),
    }
    yield {**base, "Id": "sigma/issuance-request/accept",
           "Witness": k.to_bytes(32, "big").hex() + s.to_bytes(32, "big").hex(),
           "Nonces": nk.to_bytes(32, "big").hex() + ns.to_bytes(32, "big").hex(),
           "Proof": proof.hex(), "Verdict": "accept"}
    yield {**base, "Id": "sigma/issuance-request/tampered-challenge",
           "Proof": (bytes([proof[0] ^ 1]) + proof[1:]).hex(),
           "Verdict": "reject"}
    yield {**base, "Id": "sigma/issuance-request/tampered-response",
           "Proof": (proof[:32] + bytes([proof[32] ^ 1]) + proof[33:]).hex(),
           "Verdict": "reject"}
    yield {**base, "Id": "sigma/issuance-request/all-zero-proof",
           "Proof": "00" * (32 * 3), "Verdict": "reject"}
    k2 = _scalar("req.k2")
    s2 = _scalar("req.s2")
    Cp2 = p256.add(p256.mul(k2, X1), p256.mul(s2, G))
    proof_w = prove(tag(0, fp0, "issuance-request",
                        [p256.compress(Cp2)]),
                    [], [[X1, G]], [k, s], [nk, ns])
    yield {**base, "Id": "sigma/issuance-request/wrong-witness",
           "Cp": p256.compress(Cp2).hex(),
           "Proof": proof_w.hex(), "Verdict": "reject"}

    # ---- issuance-response ----
    u = _scalar("res.u")
    nx0 = _scalar("res.nx0")
    nu = _scalar("res.nu")
    Up = p256.mul(u, G)
    Vp = p256.add(p256.mul(x0s, Up), p256.mul(u, Cp))
    stmt, Y, X = rel_response(X0, Up, Vp, Cp)
    tag_r = tag(0, fp0, "issuance-response",
                [p256.compress(Up), p256.compress(Vp), p256.compress(Cp)])
    proof_r = prove(tag_r, stmt, X, [x0s, u], [nx0, nu])
    base_r = {
        "Relation": "issuance-response",
        "Epoch": "0000",
        "X0": p256.compress(X0).hex(),
        "X1": p256.compress(X1).hex(),
        "Up": p256.compress(Up).hex(),
        "Vp": p256.compress(Vp).hex(),
        "Cp": p256.compress(Cp).hex(),
    }
    yield {**base_r, "Id": "sigma/issuance-response/accept",
           "Witness": x0s.to_bytes(32, "big").hex() + u.to_bytes(32, "big").hex(),
           "Nonces": nx0.to_bytes(32, "big").hex() + nu.to_bytes(32, "big").hex(),
           "Proof": proof_r.hex(), "Verdict": "accept"}
    # A request proof must not verify as a response proof.
    yield {**base_r, "Id": "sigma/issuance-response/cross-relation",
           "Proof": proof.hex(), "Verdict": "reject"}

    # ---- registration ----
    cred_r = _scalar("cred.r")
    U = p256.mul(cred_r, Up)
    V = p256.mul(cred_r, p256.add(Vp, p256.neg(p256.mul(s, Up))))
    r2 = _scalar("reg.r2")
    rp = _uniform_scalar("reg.rp")   # was _scalar
    r1 = _uniform_scalar("reg.r1")   # was _scalar
    nrk = _scalar("reg.nk")
    nr1 = _scalar("reg.nr1")
    nrp = _scalar("reg.nrp")
    scope = b"test-scope"
    context = b"test-context"
    Ubar = p256.mul(r2, U)
    Vbar = p256.mul(r2, V)
    CV = p256.add(Vbar, p256.mul(rp, H))
    T = h2c.hash_to_curve(scope, NYM_TAG)
    Nym = p256.mul(k, T)
    C1 = p256.add(p256.mul(k, Ubar), p256.mul(r1, G))
    Z = p256.add(p256.mul(r1, X1), p256.neg(p256.mul(rp, H)))
    stmt, Y, X = rel_registration(T, Ubar, C1, Z, Nym, X1)
    tag_reg = tag(0, fp0, "registration", [context, p256.compress(CV)])
    proof_reg = prove(tag_reg, stmt, X, [k, r1, rp], [nrk, nr1, nrp])
    base_reg = {
        "Relation": "registration",
        "Epoch": "0000",
        "X0": p256.compress(X0).hex(),
        "X1": p256.compress(X1).hex(),
        "T": p256.compress(T).hex(),
        "Up": p256.compress(Ubar).hex(),
        "C1": p256.compress(C1).hex(),
        "Z": p256.compress(Z).hex(),
        "Nym": p256.compress(Nym).hex(),
        "Context": context.hex(),
        "CV": p256.compress(CV).hex(),
    }
    yield {**base_reg, "Id": "sigma/registration/accept",
           "Witness": (k.to_bytes(32, "big").hex()
                       + r1.to_bytes(32, "big").hex()
                       + rp.to_bytes(32, "big").hex()),
           "Nonces": (nrk.to_bytes(32, "big").hex()
                      + nr1.to_bytes(32, "big").hex()
                      + nrp.to_bytes(32, "big").hex()),
           "Proof": proof_reg.hex(), "Verdict": "accept"}

    tag_reg42 = tag(42, fp42, "registration", [context, p256.compress(CV)])
    proof_reg42 = prove(tag_reg42, stmt, X, [k, r1, rp], [nrk, nr1, nrp])
    yield {**base_reg, "Id": "sigma/registration/epoch-42",
           "Epoch": "0042", "Proof": proof_reg42.hex(), "Verdict": "accept"}

    yield {**base_reg, "Id": "sigma/registration/cross-epoch",
           "Proof": proof_reg42.hex(), "Verdict": "reject"}

    yield {**base_reg, "Id": "sigma/registration/wrong-context",
           "Context": b"other-context".hex(),
           "Proof": proof_reg.hex(), "Verdict": "reject"}

    # Pseudonym-base derivation: the Go suite.PseudonymBase must match.
    yield {
        "Id": "sigma/pseudonym-base/test-scope",
        "Relation": "pseudonym-base",
        "Scope": scope.hex(),
        "T": p256.compress(T).hex(),
        "Verdict": "accept",
    }
    yield {
        "Id": "sigma/pseudonym-base/empty",
        "Relation": "pseudonym-base",
        "Scope": "",
        "T": "",
        "Verdict": "reject",
    }

    # ---- eq-dlog (SPEC 4.8) ----
    kd = _scalar("eq.k")
    dom = b"test-domain"
    Bd1, Pd1 = G, p256.mul(kd, G)
    Bd2, Pd2 = H, p256.mul(kd, H)
    stmt_d, Yd, Xd = rel_eq_dlog(Bd1, Pd1, Bd2, Pd2)
    tgd = tag(0, fp0, "eq-dlog", [dom])
    nkd = _scalar("eq.nk")
    prd = prove(tgd, stmt_d, Xd, [kd], [nkd])

    base_d = {
        "Relation": "eq-dlog",
        "Epoch": "0000",
        "X0": p256.compress(X0).hex(),
        "X1": p256.compress(X1).hex(),
        "B1": p256.compress(Bd1).hex(),
        "P1": p256.compress(Pd1).hex(),
        "B2": p256.compress(Bd2).hex(),
        "P2": p256.compress(Pd2).hex(),
        "Domain": dom.hex(),
    }
    yield {**base_d, "Id": "sigma/eq-dlog/accept",
           "Witness": kd.to_bytes(32, "big").hex(),
           "Nonces": nkd.to_bytes(32, "big").hex(),
           "Proof": prd.hex(), "Verdict": "accept"}
    yield {**base_d, "Id": "sigma/eq-dlog/tampered-challenge",
           "Proof": (bytes([prd[0] ^ 1]) + prd[1:]).hex(), "Verdict": "reject"}
    yield {**base_d, "Id": "sigma/eq-dlog/tampered-response",
           "Proof": (prd[:32] + bytes([prd[32] ^ 1]) + prd[33:]).hex(),
           "Verdict": "reject"}
    yield {**base_d, "Id": "sigma/eq-dlog/tampered-p1",
           "P1": p256.compress(p256.add(Pd1, G)).hex(),
           "Proof": prd.hex(), "Verdict": "reject"}
    yield {**base_d, "Id": "sigma/eq-dlog/tampered-p2",
           "P2": p256.compress(p256.add(Pd2, H)).hex(),
           "Proof": prd.hex(), "Verdict": "reject"}
    yield {**base_d, "Id": "sigma/eq-dlog/tampered-b1",
           "B1": p256.compress(p256.mul(2, G)).hex(),
           "Proof": prd.hex(), "Verdict": "reject"}
    yield {**base_d, "Id": "sigma/eq-dlog/tampered-b2",
           "B2": p256.compress(p256.mul(2, H)).hex(),
           "Proof": prd.hex(), "Verdict": "reject"}
    yield {**base_d, "Id": "sigma/eq-dlog/tampered-domain",
           "Domain": b"other".hex(), "Proof": prd.hex(), "Verdict": "reject"}
    yield {**base_d, "Id": "sigma/eq-dlog/all-zero-proof",
           "Proof": "00" * 64, "Verdict": "reject"}
    # second base pair, accept
    Bd2b = X1
    Pd2b = p256.mul(kd, Bd2b)
    stmt_db, _, Xdb = rel_eq_dlog(G, Pd1, Bd2b, Pd2b)
    nkdb = _scalar("eq.nk2")
    prdb = prove(tgd, stmt_db, Xdb, [kd], [nkdb])
    yield {**base_d, "Id": "sigma/eq-dlog/accept-other-base",
           "B2": p256.compress(Bd2b).hex(),
           "P2": p256.compress(Pd2b).hex(),
           "Proof": prdb.hex(), "Verdict": "accept"}
    # nym variant: B1 = T = HashToGroup(scope, NYM_TAG), P1 = kd*T
    dscope = b"test-scope"
    Td = h2c.hash_to_curve(dscope, NYM_TAG)
    nymd = p256.mul(kd, Td)
    stmt_dn, _, Xdn = rel_eq_dlog(Td, nymd, Bd2, Pd2)
    nkdn = _scalar("eq.nk3")
    prdn = prove(tgd, stmt_dn, Xdn, [kd], [nkdn])
    yield {
        "Id": "sigma/eq-dlog/nym-accept",
        "Relation": "eq-dlog",
        "Epoch": "0000",
        "X0": p256.compress(X0).hex(),
        "X1": p256.compress(X1).hex(),
        "Scope": dscope.hex(),
        "B1": p256.compress(Td).hex(),
        "P1": p256.compress(nymd).hex(),
        "B2": p256.compress(Bd2).hex(),
        "P2": p256.compress(Pd2).hex(),
        "Domain": dom.hex(),
        "Proof": prdn.hex(), "Verdict": "accept",
    }

    # ---- sign (SPEC 4.9) ----
    ks_sign = _scalar("sign.k")
    smsg = b"test-message"
    Bsig = h2c.hash_to_curve(b"sign-scope", b"SEPKV-V01-SIG-SCOPE")
    Qsig = p256.mul(ks_sign, Bsig)
    stmt_s, _, Xs = rel_sign(Bsig, Qsig)
    tgs = tag(0, fp0, "sign", [smsg])
    nks = _scalar("sign.nk")
    prs = prove(tgs, stmt_s, Xs, [ks_sign], [nks])

    base_s = {
        "Relation": "sign",
        "Epoch": "0000",
        "X0": p256.compress(X0).hex(),
        "X1": p256.compress(X1).hex(),
        "B": p256.compress(Bsig).hex(),
        "Q": p256.compress(Qsig).hex(),
        "Msg": smsg.hex(),
    }
    yield {**base_s, "Id": "sigma/sign/accept",
           "Proof": prs.hex(), "Verdict": "accept"}
    yield {**base_s, "Id": "sigma/sign/tampered-challenge",
           "Proof": (bytes([prs[0] ^ 1]) + prs[1:]).hex(), "Verdict": "reject"}
    yield {**base_s, "Id": "sigma/sign/tampered-response",
           "Proof": (prs[:32] + bytes([prs[32] ^ 1]) + prs[33:]).hex(),
           "Verdict": "reject"}
    yield {**base_s, "Id": "sigma/sign/tampered-q",
           "Q": p256.compress(p256.add(Qsig, Bsig)).hex(),
           "Proof": prs.hex(), "Verdict": "reject"}
    yield {**base_s, "Id": "sigma/sign/tampered-b",
           "B": p256.compress(p256.mul(2, Bsig)).hex(),
           "Proof": prs.hex(), "Verdict": "reject"}
    yield {**base_s, "Id": "sigma/sign/tampered-msg",
           "Msg": b"other-message".hex(), "Proof": prs.hex(), "Verdict": "reject"}
    yield {**base_s, "Id": "sigma/sign/all-zero-proof",
           "Proof": "00" * 64, "Verdict": "reject"}

HEADER = """\
# File: testdata/vectors/sigma_relations.txt
#
# Vectors for the three sigma relations of SPEC 2.10, generated by
# testdata/ref/relations.py. Both the Python reference and the Go proof
# engine (internal/proof) read THIS file.
#
# Format: blocks separated by a blank line, "key = value" lines.
# Relation: issuance-request | issuance-response | registration.
# Verdict:  accept | reject.
# Element fields: 33-byte compressed points, lowercase hex.
# Witness, Nonces: 32-byte big-endian scalars, concatenated in order.
# Context: arbitrary bytes, hex.
"""


def main() -> None:
    out = Path(__file__).resolve().parents[1] / "vectors" / "sigma_relations.txt"
    blocks = ["\n".join(f"{k} = {v}" for k, v in rec.items())
              for rec in generate()]
    out.write_text(HEADER + "\n" + "\n\n".join(blocks) + "\n")
    print(f"wrote {out} ({len(blocks)} records)")


if __name__ == "__main__":
    main()
