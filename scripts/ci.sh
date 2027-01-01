#!/bin/sh
# File: scripts/ci.sh
#
# Runs the CI matrix from anywhere. Exit status is 0 iff every check
# passes. Host-specific files (e.g. .github/workflows/ci.yml) are thin
# wrappers that call this script.
#
# Short fuzz per target (FUZZTIME, default 10s) on every change; a
# scheduled job runs the long fuzz (FUZZTIME=600s) and the registry
# freshness check (INV-AST-3, INV-TST-5).
set -eu

cd "$(dirname "$0")/.."

FUZZTIME="${FUZZTIME:-10s}"
SKIP_RACE="${SKIP_RACE:-0}"
SKIP_PUREGO="${SKIP_PUREGO:-0}"
SKIP_FUZZ="${SKIP_FUZZ:-0}"

say() { printf '\n== %s\n' "$1"; }

say "go vet"
go vet ./...

say "gofmt"
unformatted=$(find . -name '*.go' -not -path './.git/*' -exec gofmt -l {} +)
if [ -n "$unformatted" ]; then
    printf 'gofmt -l:\n%s\n' "$unformatted" >&2
    exit 1
fi

say "go test (default)"
go test ./...

if [ "$SKIP_PUREGO" != 1 ]; then
    say "go test -tags purego"
    go test -tags purego ./...
fi

if [ "$SKIP_RACE" != 1 ]; then
    say "go test -race"
    go test -race ./...
fi

say "python reference"
python3 testdata/ref/check.py | tail -1

say "registry freshness"
python3 scripts/check_registry.py
if [ "$SKIP_FUZZ" != 1 ]; then
    say "fuzz (short, ${FUZZTIME} each)"
    while IFS=' ' read -r pkg fuzz; do
        [ -n "$pkg" ] || continue
        say "fuzz $pkg $fuzz ${FUZZTIME}"
        go test "$pkg" -run '^$' -fuzz "$fuzz" -fuzztime "$FUZZTIME"
    done <<'TARGETS'
./internal/params FuzzDecode
./internal/transcript FuzzTag
./internal/proof FuzzUnmarshal
./internal/wire FuzzUnframe
./internal/group FuzzPointFromBytes
./internal/group FuzzScalarFromBytes
./internal/group FuzzScalarArithmetic
./internal/h2c FuzzHashToCurveP256
./internal/sponge FuzzAbsorbSplitAndSqueezeChunks
./ FuzzParseAssumptions
./ FuzzVerifierVerify
./ FuzzIssuerIssue
./ FuzzUnblind
./ FuzzLoadCredential
./ FuzzLoadKeySet
./ FuzzLoadParams
./ FuzzVerifyEqDlog
./ FuzzVerifyP256
./ FuzzLoadIssuanceState
TARGETS
fi

say "docs width"
if awk 'length > 72 && $0 !~ /https?:\/\// { print FILENAME":"FNR": "length; bad=1 } END { exit bad }' \
    docs/*.txt docs/DEVLOG/*.txt README.md; then :; else exit 1; fi
say "cbom"
python3 scripts/gen_cbom.py --check
python3 scripts/validate_cbom.py

say "OK"
