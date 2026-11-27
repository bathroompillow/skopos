# File: testdata/ref/check.py
"""Checks the Python reference against published test vectors.

Exit status 0 means every check passed. Run from the repository root:

    python3 testdata/ref/check.py

Sources (vector Ids are those of the drafts):
  FS-04     draft-irtf-cfrg-fiat-shamir-04, appendix C: duplex sponge
            (C.1.1), session identifier (C.2), codec (C.3), and the
            sumcheck proof string (C.5.1), which exercises the whole
            Fiat-Shamir layer end to end without any elliptic curve.
  SIGMA-03  draft-irtf-cfrg-sigma-protocols-03, appendix A.2: the P-256
            discrete-logarithm proofs, batchable and compact, and the
            adversarial vector A1.

The sigma draft cites an older Fiat-Shamir draft (-02) than the newest
(-04). These checks show the vectors checked here agree with the -04 rules.
A mismatch is a finding to report, never something to fix by guessing.
"""
from __future__ import annotations

import sys
from pathlib import Path

import fs
import h2c
import p256

H = bytes.fromhex
results: list[tuple[str, bool]] = []


def check(name: str, ok: bool) -> None:
    results.append((name, ok))
    print(("PASS " if ok else "FAIL ") + name)


def check_sponge() -> None:
    sid = bytes(range(32))

    s = fs.Sponge(sid)
    check("FS-04 shake128/init_squeeze", s.squeeze(32) == H(
        "63e1b3543377fab6fb8cf0f7698a9980ca0211d5bc4aba213dd7a6ef7dd63cfa"))

    s = fs.Sponge(sid)
    s.absorb(b"hello world")
    check("FS-04 shake128/absorb_squeeze", s.squeeze(64) == H(
        "f627ff348dfee50d2aa5918a2621a0c1daf74c7ef930d49b5ea6eae73455e8c7"
        "56d433cbde0ade711bdd55d7ed5de38bb9adea8b2eec4402a0df090c16371413"))

    s = fs.Sponge(sid)
    s.absorb(b"ab")
    s.absorb(b"c")
    check("FS-04 shake128/absorb_split", s.squeeze(32) == H(
        "a629c32a309dda7605798fd07ce20ab14c76635446868eb46e20b6dfd1dd9e41"))

    s = fs.Sponge(sid)
    s.absorb(b"abc")
    out = s.squeeze(32)
    s.absorb(b"")
    out += s.squeeze(32)
    check("FS-04 shake128/empty_absorb", out == H(
        "a629c32a309dda7605798fd07ce20ab14c76635446868eb46e20b6dfd1dd9e41"
        "d88e36c20e053248b90967a90051ba319688a10783c2ce174602eccc02e8d1a6"))

    s = fs.Sponge(sid)
    s.absorb(bytes(range(10)))
    out = s.squeeze(16)
    s.absorb(b"more data")
    out += s.squeeze(16)
    check("FS-04 shake128/interleave", out == H(
        "2da3c7e3a65c6e92901e8b668c43917eb9f02e9988e66d5ce2fbd833a0ecb93e"))

    s = fs.Sponge(sid)
    s.absorb(b"abc")
    s.squeeze(0)
    s.absorb(b"def")
    check("FS-04 shake128/squeeze_zero", s.squeeze(32) == H(
        "fc876a5ffbdc960106af16ca50e3b17b14a172f985f3a6f5df09c9a649ebf588"))


def check_session_and_codec() -> None:
    check("FS-04 session-id/shake128/derive_sid",
          fs.derive_session_id(b"interop-test-v00") == H(
              "b508aca89eecac56cd33e4a28f817f43f849d035922f354173ae8466628308cf"))

    order = p256.N
    s = fs.Sponge(bytes(range(32)))
    s.absorb(fs.le(8, 4) + b"instance")
    buf = s.squeeze(48)
    check("FS-04 codec/shake128/decode_uint (bytes)", buf == H(
        "7124d02b7cdfec99c4033dfd05624cfe2ff3af2c0e71656f770e676bd36de622"
        "8f85fcb39f34f7bfc24c9f54ab35ddba"))
    check("FS-04 codec/shake128/decode_uint (value)",
          fs.decode_uint(buf, order, 32) ==
          0xF860997C65F8DABECBCC3459A7B89BF69301B19FA1A0E036EB0D132724436D4F)


def check_sumcheck() -> None:
    """Appendix B and C.5.1: the whole Fiat-Shamir layer, end to end."""
    p = 2**31 - 1
    sid = fs.derive_session_id(b"sumcheck")
    check("FS-04 narg/shake128/sumcheck (session id)", sid == H(
        "0568cefdf774622a3854d82934915fb3e38bc89dc44b6d673fc91b972c886fc2"))
    w = [2**i for i in range(16)]
    total = sum(w) % p
    state = fs.Sponge(sid)
    state.absorb(fs.le(4, 4) + fs.le(total, 4))
    narg = b""
    while len(w) > 1:
        a0 = sum(w[0::2]) % p
        a1 = (sum(w[1::2]) - a0) % p
        msg = fs.le(a0, 4) + fs.le(a1, 4)
        state.absorb(msg)
        narg += msg
        r = fs.le2ip(state.squeeze(4)) % p
        w = [(w[2 * i] + r * (w[2 * i + 1] - w[2 * i])) % p
             for i in range(len(w) // 2)]
    check("FS-04 narg/shake128/sumcheck (proof string)", narg == H(
        "555500005555000023e362696ba9283c90a3362a74953379afc3b041d3eb126f"))
    check("FS-04 narg/shake128/sumcheck (final evaluation)", w[0] == 0x3EBFB3B3)


def challenge(tag: bytes, instance: bytes, commitment: bytes) -> int:
    """DeriveChallenge of SIGMA-03 section 5.2."""
    s = fs.Sponge(fs.derive_session_id(tag))
    s.absorb(instance)
    s.absorb(commitment)
    return fs.decode_uint(s.squeeze(48), p256.N, 32)


def check_sigma() -> None:
    # Instance of sigma-protocols/p256/discrete_logarithm: X = x * G.
    instance = H(
        "0100000001000000010000000000000000000000000000000000000000000000"
        "0000000000000000000000010100000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000103f0f109368d010f"
        "5adf85ad7ce620a87291f3d4cabcf72fd8d2b91bc50f541fa8")
    x_pt: p256.Point = p256.decompress(H(
        "03f0f109368d010f5adf85ad7ce620a87291f3d4cabcf72fd8d2b91bc50f541fa8"))
    g: p256.Point = p256.G

    tag_b = b"discrete_logarithm-DSFS-with-sigma-proofs_Shake128_P256"
    check("SIGMA-03 p256/discrete_logarithm session id (batchable)",
          fs.derive_session_id(tag_b) == H(
              "72eeaaf4b2af14a6020b59d9b0501f7263bdbb16a403d93d7af1635546dcc503"))
    nb = H("037e00143a98c515388e00397c050c46729f010e30752f00172c2e9444cd323e"
           "199dda433231690cefaaaceb1bf372b37ca060a6a3a87b40dafea0a8d2f5e171"
           "3b")
    if len(nb) != 65:
        raise AssertionError("bad batchable vector length")
    a_pt: p256.Point = p256.decompress(nb[:33])
    s = int.from_bytes(nb[33:], "big")
    c = challenge(tag_b, instance, nb[:33])
    check("SIGMA-03 p256/discrete_logarithm/batchable verifies",
          p256.mul(s, g) == p256.add(a_pt, p256.mul(c, x_pt)))

    tag_c = b"discrete_logarithm-CMPT-with-sigma-proofs_Shake128_P256"
    check("SIGMA-03 p256/discrete_logarithm session id (compact)",
          fs.derive_session_id(tag_c) == H(
              "2934314b80877ce535bf39bb9074bc541c98e171b563b74dff82a63a921c6858"))
    nc = H("3f29987a13e3ea094f2f7ee8f1ccc37ef3239bd303535a9959ca3aacca1f216c"
           "cfa4f6e2f3a7a88a485fc90cc1eba4019f4d66756cd8b3df83a6a43044ab1c28")
    c2 = int.from_bytes(nc[:32], "big")
    s2 = int.from_bytes(nc[32:], "big")
    if c2 >= p256.N or s2 >= p256.N:
        raise AssertionError("scalars must be canonical")
    # SimulateCommitment: A = s*G - c*X, then the challenge must match.
    a2: p256.Point = p256.add(p256.mul(s2, g), p256.neg(p256.mul(c2, x_pt)))
    check("SIGMA-03 p256/discrete_logarithm/compact verifies",
          challenge(tag_c, instance, p256.compress(a2)) == c2)

    # Adversarial A1: an uncompressed prefix (0x04) must be rejected.
    try:
        p256.decompress(bytes([4]) + nb[1:33])
        rejected = False
    except ValueError:
        rejected = True
    check("SIGMA-03 p256/discrete_logarithm/batchable/A1 rejected", rejected)


def read_vectors(path: Path) -> list[dict[str, list[str]]]:
    """Parse the shared vector files (format described in their header)."""
    blocks: list[dict[str, list[str]]] = []
    cur: dict[str, list[str]] = {}
    for raw in path.read_text().splitlines():
        line = raw.rstrip("\n")
        if line.startswith("#"):
            continue
        if not line.strip():
            if cur:
                blocks.append(cur)
                cur = {}
            continue
        key, _, value = line.partition(" = ")
        if not _:
            key, value = line.rstrip(" =").strip(), ""
        cur.setdefault(key.strip(), []).append(value.strip())
    if cur:
        blocks.append(cur)
    return blocks


def run_sponge_ops(v: dict[str, list[str]]) -> bytes:
    s = fs.Sponge(H(v["SessionId"][0]))
    out = b""
    for op in v.get("op", []):
        name, _, arg = op.partition(" ")
        if name == "absorb":
            s.absorb(H(arg))
        elif name == "absorb-repeat":
            h, count = arg.split(" ")
            s.absorb(H(h) * int(count))
        elif name == "absorb-range":
            s.absorb(bytes(range(int(arg))))
        elif name == "squeeze":
            out += s.squeeze(int(arg))
        else:
            raise AssertionError("unknown op " + op)
    return out


def check_vector_file() -> None:
    """The file shared with the Go tests must itself agree with the reference."""
    path = Path(__file__).resolve().parents[1] / "vectors" / "fs04_shake128.txt"
    for v in read_vectors(path):
        vid = v["Id"][0]
        if v["Function"][0] == "DuplexSponge":
            check("vectors " + vid, run_sponge_ops(v) == H(v["Output"][0]))
        elif v["Function"][0] == "DeriveSessionID":
            check("vectors " + vid,
                  fs.derive_session_id(H(v["Tag"][0])) == H(v["SessionId"][0]))
        else:
            raise AssertionError("unknown function in " + vid)


def check_h2c() -> None:
    """RFC 9380 vectors for P256_XMD:SHA-256_SSWU_RO_, and the SSWU map alone."""
    root = Path(__file__).resolve().parents[1] / "vectors"

    def num(s: str) -> int:
        return int(s, 16)

    for v in read_vectors(root / "rfc9380_p256.txt"):
        vid, dst, msg = v["Id"][0], v["Dst"][0].encode(), H(v["Msg"][0])
        if v["Function"][0] == "ExpandMessageXMD":
            got = h2c.expand_message_xmd(msg, dst, int(v["LenInBytes"][0]))
            check("RFC 9380 " + vid, got == H(v["UniformBytes"][0]))
        else:
            u0, u1 = h2c.hash_to_field(msg, dst, 2)
            q0, q1 = h2c.map_to_curve_sswu(u0), h2c.map_to_curve_sswu(u1)
            p = h2c.hash_to_curve(msg, dst)
            ok = (u0 == num(v["U0"][0]) and u1 == num(v["U1"][0])
                  and q0 == (num(v["Q0x"][0]), num(v["Q0y"][0]))
                  and q1 == (num(v["Q1x"][0]), num(v["Q1y"][0]))
                  and p == (num(v["Px"][0]), num(v["Py"][0])))
            check("RFC 9380 " + vid, ok)
    for v in read_vectors(root / "h2c_p256_map.txt"):
        pt = h2c.map_to_curve_sswu(num(v["U"][0]))
        check("map " + v["Id"][0], pt == (num(v["X"][0]), num(v["Y"][0])))


def check_p256_ops() -> None:
    """The operation vectors must agree with the reference they came from."""
    root = Path(__file__).resolve().parents[1] / "vectors"

    def pt(s: str) -> p256.Point:
        return None if s == "identity" else p256.decompress(H(s))

    def enc(q: p256.Point) -> str:
        return "identity" if q is None else p256.compress(q).hex()

    for v in read_vectors(root / "p256_ops.txt"):
        f = v["Function"][0]
        if f == "ScalarMult":
            got = enc(p256.mul(int(v["K"][0], 16), pt(v["P"][0])))
        elif f == "Add":
            got = enc(p256.add(pt(v["P"][0]), pt(v["Q"][0])))
        elif f == "Neg":
            got = enc(p256.neg(pt(v["P"][0])))
        else:
            raise AssertionError("unknown function " + f)
        check("p256 ops " + v["Id"][0], got == v["R"][0])


def main() -> int:
    check_sponge()
    check_session_and_codec()
    check_sumcheck()
    check_sigma()
    check_vector_file()
    check_h2c()
    check_p256_ops()
    failed = [name for name, ok in results if not ok]
    print(f"{len(results) - len(failed)} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
