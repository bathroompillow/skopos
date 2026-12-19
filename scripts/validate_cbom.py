#!/usr/bin/env python3
# File: scripts/validate_cbom.py
"""Structural validation of docs/CBOM.json against CycloneDX 1.6.

Structural check, not full JSON Schema validation: the fields
required by the published schema (bomFormat, specVersion, version,
components; cryptoProperties with assetType) and the constraints
INV-AST-4 adds (one component per registry record, quantum status
present, nistQuantumSecurityLevel 0 where the record is
quantum-broken). Full schema validation is left to an external tool
(e.g. cyclonedx-cli validate); this script does not depend on
Python packages outside the standard library.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_registry import parse  # noqa: E402

ASSET_TYPES = {"algorithm", "certificate", "protocol",
               "related-crypto-material"}


def fail(msg: str) -> int:
    print(f"cbom: {msg}", file=sys.stderr)
    return 1


def main() -> int:
    data = json.loads(Path("docs/CBOM.json").read_text())
    if data.get("bomFormat") != "CycloneDX":
        return fail("bomFormat != CycloneDX")
    if data.get("specVersion") != "1.6":
        return fail("specVersion != 1.6")
    v = data.get("version")
    if not isinstance(v, int) or v < 1:
        return fail("version missing or not a positive integer")
    comps = data.get("components")
    if not isinstance(comps, list) or not comps:
        return fail("components missing or empty")

    records = parse(Path("docs/ASSUMPTIONS.txt").read_text())
    by_id = {r["id"]: r for r in records}
    seen: set[str] = set()

    for i, c in enumerate(comps):
        for k in ("type", "bom-ref", "name", "cryptoProperties"):
            if k not in c:
                return fail(f"component {i}: missing {k}")
        if c["type"] != "cryptographic-asset":
            return fail(f"component {i}: type {c['type']!r}")
        cp = c["cryptoProperties"]
        if cp.get("assetType") not in ASSET_TYPES:
            return fail(f"component {i}: assetType {cp.get('assetType')!r}")
        props = {p["name"]: p["value"] for p in c.get("properties", [])}
        if "anoncreds:quantum" not in props:
            return fail(f"component {i}: missing anoncreds:quantum")
        rid = c["bom-ref"]
        if rid not in by_id:
            return fail(f"component {i}: bom-ref {rid!r} not in registry")
        if rid in seen:
            return fail(f"component {i}: duplicate bom-ref {rid}")
        seen.add(rid)
        if props["anoncreds:quantum"] != by_id[rid]["quantum"]:
            return fail(f"{rid}: quantum status mismatch")
        if props.get("anoncreds:classical") != by_id[rid]["classical"]:
            return fail(f"{rid}: classical status mismatch")
        if by_id[rid]["quantum"] == "broken":
            ap = cp.get("algorithmProperties", {})
            if ap.get("nistQuantumSecurityLevel") != 0:
                return fail(f"{rid}: quantum broken but "
                            f"nistQuantumSecurityLevel not 0")

    missing = set(by_id) - seen
    if missing:
        return fail(f"registry records missing from CBOM: {sorted(missing)}")

    print(f"cbom: {len(comps)} components validated")
    return 0


if __name__ == "__main__":
    sys.exit(main())
