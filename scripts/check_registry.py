#!/usr/bin/env python3
# File: scripts/check_registry.py
"""Registry freshness check (INV-AST-3).

Parse docs/ASSUMPTIONS.txt with the grammar of its own section 1 and
exit non-zero if any review-by, policy-deprecate-after or
policy-disallow-after date is within 30 days or has passed. Also
fail on a malformed record: missing required key, unknown key,
duplicate key, bad id, duplicate id, bad enumerated value, malformed
date.

Only blocks that begin with "id: AS-" are records. The prose around
them (sections 1 and 3, section headings, the format example) is
skipped.

This is the CI job, not the library API. Health(now) per INV-AST-3
takes now as input and is deterministic; this script reads the clock.
"""
from __future__ import annotations

import datetime
import re
import sys
from pathlib import Path

REQUIRED = {"id", "name", "statement", "kind", "classical", "quantum",
            "if-broken", "basis", "review-by"}
OPTIONAL = {"policy-deprecate-after", "policy-disallow-after",
            "policy-source", "watch"}
ALLOWED = REQUIRED | OPTIONAL
KINDS = {"assumption", "idealised-model", "conjecture",
         "unconditional", "implementation"}
STATUSES = {"holds", "unconditional", "conjecture", "unreviewed",
            "broken", "unknown", "not-applicable"}
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
ID = re.compile(r"^AS-[0-9]+$")
WINDOW = datetime.timedelta(days=30)


def parse(text: str) -> list[dict[str, str]]:
    records: list[dict[str, str]] = []
    cur: dict[str, str] | None = None
    last_key: str | None = None
    seen_ids: set[str] = set()

    def flush() -> None:
        nonlocal cur, last_key
        if cur is None:
            return
        missing = REQUIRED - cur.keys()
        if missing:
            raise ValueError(f"{cur['id']}: missing {sorted(missing)}")
        if cur["id"] in seen_ids:
            raise ValueError(f"duplicate id {cur['id']}")
        seen_ids.add(cur["id"])
        if cur["kind"] not in KINDS:
            raise ValueError(f"{cur['id']}: bad kind {cur['kind']!r}")
        for k in ("classical", "quantum"):
            if cur[k] not in STATUSES:
                raise ValueError(f"{cur['id']}: bad {k} {cur[k]!r}")
        for k in ("review-by", "policy-deprecate-after",
                  "policy-disallow-after"):
            v = cur.get(k)
            if v is not None and not DATE.match(v):
                raise ValueError(f"{cur['id']}: bad {k} {v!r}")
        records.append(cur)
        cur = None
        last_key = None

    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip("\n")
        if line.startswith("#"):
            continue
        if line.strip() == "":
            flush()
            continue
        if cur is None:
            if line.startswith("id: "):
                val = line[4:].strip()
                if ID.match(val):
                    cur = {"id": val}
                    last_key = "id"
                elif val.startswith("AS-"):
                    raise ValueError(
                        f"line {lineno}: bad id {val!r}")
            # else: prose; skip
            continue
        if line.startswith("  "):
            if last_key is None:
                raise ValueError(
                    f"line {lineno}: continuation with no key")
            cur[last_key] = (cur[last_key] + " " + line[2:]).strip()
            continue
        if ": " not in line and not line.endswith(":"):
            raise ValueError(
                f"line {lineno}: not a key: value line: {line!r}")
        key, _, value = line.partition(": ")
        key = key.strip().lower()
        if key not in ALLOWED:
            raise ValueError(f"line {lineno}: unknown key {key!r}")
        if key in cur:
            raise ValueError(f"line {lineno}: duplicate key {key!r}")
        cur[key] = value.strip()
        last_key = key

    flush()
    return records


def main() -> int:
    path = Path("docs/ASSUMPTIONS.txt")
    try:
        records = parse(path.read_text())
    except ValueError as e:
        print(f"registry: {e}", file=sys.stderr)
        return 1

    today = datetime.date.today()
    failures = 0
    for r in records:
        for key in ("review-by", "policy-deprecate-after",
                    "policy-disallow-after"):
            v = r.get(key)
            if v is None:
                continue
            try:
                d = datetime.date.fromisoformat(v)
            except ValueError:
                print(f"{r['id']}: {key} {v!r} not a date",
                      file=sys.stderr)
                failures += 1
                continue
            if d - today <= WINDOW:
                print(f"{r['id']}: {key} {v} is due or past",
                      file=sys.stderr)
                failures += 1

    if failures:
        print(f"registry: {failures} freshness failure(s)",
              file=sys.stderr)
        return 1
    print(f"registry: {len(records)} records, all fresh")
    return 0


if __name__ == "__main__":
    sys.exit(main())
