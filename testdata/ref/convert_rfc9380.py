# File: testdata/ref/convert_rfc9380.py
"""Converts the RFC 9380 test vector files (JSON) into this project's format.

Usage: python3 convert_rfc9380.py P256_RO.json expand_xmd_38.json > out.txt

The JSON files come from the draft's repository (poc/vectors) and carry the
same values as RFC 9380 appendices J.1.1 and K.1. This script exists so the
provenance of testdata/vectors/rfc9380_p256.txt is reproducible.
"""
from __future__ import annotations

import json
import sys


def hex32(s: str) -> str:
    return format(int(s, 16), "064x")


def main(ro_path: str, xmd_path: str) -> None:
    ro = json.load(open(ro_path))
    xmd = json.load(open(xmd_path))
    if ro["ciphersuite"] != "P256_XMD:SHA-256_SSWU_RO_":
        raise SystemExit("not the P-256 random-oracle suite")
    if xmd["name"] != "expand_message_xmd" or xmd["hash"] != "SHA256":
        raise SystemExit("not the SHA-256 expand_message_xmd vectors")
    for i, t in enumerate(xmd["tests"]):
        print(f"Id = rfc9380/expand_message_xmd/sha256/{i}")
        print("Function = ExpandMessageXMD")
        print(f"Dst = {xmd['DST']}")
        print(f"Msg = {t['msg'].encode().hex()}")
        print(f"LenInBytes = {int(t['len_in_bytes'], 16)}")
        print(f"UniformBytes = {t['uniform_bytes']}")
        print()
    for i, v in enumerate(ro["vectors"]):
        print(f"Id = rfc9380/hash_to_curve/P256_XMD:SHA-256_SSWU_RO_/{i}")
        print("Function = HashToCurve")
        print(f"Dst = {ro['dst']}")
        print(f"Msg = {v['msg'].encode().hex()}")
        for name in ("u",):
            for j, u in enumerate(v[name]):
                print(f"U{j} = {hex32(u)}")
        for q in ("Q0", "Q1", "P"):
            print(f"{q}x = {hex32(v[q]['x'])}")
            print(f"{q}y = {hex32(v[q]['y'])}")
        print()


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
