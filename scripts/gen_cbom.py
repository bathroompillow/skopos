#!/usr/bin/env python3
# File: scripts/gen_cbom.py
"""Generate docs/CBOM.json from docs/ASSUMPTIONS.txt (INV-AST-4).

One component per registry record: name = record name, bom-ref =
record id, description = record statement, cryptoProperties for an
algorithm, primitive mapped from the record name, nistQuantumSecurityLevel
= 0 when quantum == "broken", and the qualitative statuses in
component properties.

Usage:
    python3 scripts/gen_cbom.py            # write docs/CBOM.json
    python3 scripts/gen_cbom.py --check    # fail if stale
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_registry import parse  # noqa: E402


PRIMITIVE = {
    "dl-ddh-p256": "key-agree",
    "mac-agm-3dl": "mac",
    "fs-sponge-ro": "xof",
    "h2c-ro": "hash",
    "keccak-sha2": "hash",
    "os-rng": "drbg",
    "nym-prf": "other",
    "h2c-implementation": "hash",
}


def component(rec: dict[str, str]) -> dict:
    name = rec["name"]
    alg: dict[str, object] = {"primitive": PRIMITIVE.get(name, "other")}
    if name == "dl-ddh-p256":
        alg["curve"] = "P-256"
    if rec["quantum"] == "broken":
        alg["nistQuantumSecurityLevel"] = 0
    return {
        "type": "cryptographic-asset",
        "bom-ref": rec["id"],
        "name": name,
        "description": rec["statement"],
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": alg,
        },
        "properties": [
            {"name": "anoncreds:registry-id", "value": rec["id"]},
            {"name": "anoncreds:kind", "value": rec["kind"]},
            {"name": "anoncreds:classical", "value": rec["classical"]},
            {"name": "anoncreds:quantum", "value": rec["quantum"]},
            {"name": "anoncreds:review-by", "value": rec["review-by"]},
        ],
    }


def generate() -> dict:
    records = parse(Path("docs/ASSUMPTIONS.txt").read_text())
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "tools": {
                "components": [{
                    "type": "application",
                    "name": "anoncreds/scripts/gen_cbom.py",
                }],
            },
            "component": {"type": "application", "name": "anoncreds"},
        },
        "components": [component(r) for r in records],
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    out = Path("docs/CBOM.json")
    body = json.dumps(generate(), indent=2) + "\n"

    if args.check:
        if not out.exists() or out.read_text() != body:
            print(f"cbom: {out} is stale; run scripts/gen_cbom.py",
                  file=sys.stderr)
            return 1
        print(f"cbom: {out} is up to date")
        return 0

    out.write_text(body)
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
