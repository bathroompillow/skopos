# anoncreds

Anonymous, scope-exclusive pseudonyms for joining a group, issued
against an account without the server learning which account.

Status: specification phase. No code yet.

What it is for:

A client holds one secret per account. For each scope (for example
a channel) it derives a pseudonym that the server can check came
from a secret the server issued a credential for, that is the same
every time for that secret and scope (so a ban cannot be evaded by
rerolling), and that the server cannot link to the account, to the
issuance, or to the client's pseudonyms in other scopes.
Registration is a single unauthenticated message.

How:

Keyed-verification credentials (a MAC checked only by the issuing
server) over P-256 with one attribute, plus the
Naor-Pinkas-Reingold PRF as the pseudonym. See docs/SPEC.txt.

What it does not provide:

- Network-layer anonymity. Send registration over a fresh anonymous
  connection.
- Sybil resistance, key recovery, or key rotation without a reroll
  window. One account gets one credential.
- Post-quantum security. A future quantum attacker could link a
  client's pseudonyms across scopes from recorded messages.
- Publicly verifiable credentials, multiple attributes, selective
  disclosure, revocation, or expiry.

Compared with what exists (claims are goals until tests and review
show them):

- ARC (IETF/CFRG drafts): rate-limited tokens with counters. This
  library is single-purpose: one pseudonym per account per scope, an
  issue-once account model, and one unauthenticated message.
- BBS with per-verifier pseudonyms (CFRG drafts): publicly verifiable
  but needs pairings. This library is verified only by the issuing
  server, needs no pairings, and uses P-256. If independent verifiers
  are needed, BBS is the better fit.
- Lattice rate-limited tokens (research): post-quantum, but about a
  megabyte per proof and on candidate assumptions. No standard.

What this library aims to add: a small fixed surface; account-to-
pseudonym unlinkability that needs no computational assumption for
the data the protocol creates; conformance to the CFRG proof layer
with its published vectors, plus adversarial, differential and fuzz
testing; and a machine-readable assumption registry with review dates
and a cryptography bill of materials, so a future reviewer can tell
what has stopped holding even if nobody maintains it.

If every review-by date in docs/ASSUMPTIONS.txt is in the past, treat
the library as unmaintained.

Documents (read in this order):

- docs/THREAT_MODEL.txt  who attacks what, what is and is not promised
- docs/INVARIANTS.txt    testable invariants with IDs
- docs/SPEC.txt          the construction (draft)
- docs/ASSUMPTIONS.txt   what the security rests on, with review dates
- docs/TEST_PLAN.txt     the tests, written before the code
- docs/REFERENCES.txt    sources, and exactly what was read
- testdata/ref/          independent Python reference and vector checks

Toolchain (planned):

- Group: P-256 through filippo.io/nistec (points) and filippo.io/bigmod
  (scalars); both still to be read at source level.
- Proofs: the CFRG sigma-protocols draft, suite
  sigma-proofs_Shake128_P256.
- Hashing: the standard library's crypto/sha3 (SHAKE128) for the
  Fiat-Shamir duplex sponge, SHA-256 inside the RFC 9380 hash-to-curve
  suite. Hash to curve itself is still to be decided.

Checks (run from the repository root):

- python3 testdata/ref/check.py   independent reference and vector checks
- go test ./...                   the Go tests, with the toolchain in go.mod
- go test ./internal/sponge -run '^$' -fuzz FuzzAbsorbSplitAndSqueezeChunks
                                  a fuzz run (add -fuzztime 30s)

License: Apache-2.0.
