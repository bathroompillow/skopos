# anoncreds

Anonymous, scope-exclusive pseudonyms for joining a group, issued
against an account without the server learning which account.

Status: implementation in progress. Internal packages exist for
group, hash-to-curve, parameters, sponge, transcript, proofs, suite,
wire, issuance and registration; the public anoncreds package
implements SPEC 4; the assumption registry is embedded (INV-AST-1).
No release yet. Open items are in docs/INVARIANTS.txt and
docs/THREAT_MODEL.txt section 10.


What it is for:

A client normally holds one secret per account. For each scope (for
example a channel) it derives a pseudonym that the server can check
came from a secret the server issued a credential for, that is the
same every time for that secret and scope (so a holder cannot change
it by re-presenting the same credential), and that the server cannot
link to the account, to the issuance, or to the client's pseudonyms
in other scopes, if all holders use the same server parameters.
Stopping a banned holder from getting a new secret is the issuer's
policy of one credential per account, which the cryptography does not
enforce. Registration is a single unauthenticated message.

How:

Keyed-verification credentials (a MAC checked only by the issuing
server) over P-256 with one attribute, plus the
Naor-Pinkas-Reingold PRF as the pseudonym. See docs/SPEC.txt.

What it does not provide:

- Network-layer anonymity. Send registration over a fresh anonymous
  connection.
- Sybil resistance, key recovery, or key rotation without a reroll
  window.
- Cryptographic enforcement of one credential per account. That is
  the issuer's policy: a malicious issuer can issue several
  credentials to one account, and a malicious application can ignore
  its own bans.
- Protection from an issuer that gives different holders different
  pins. The library accepts only pinned parameters; that every
  holder was configured with the same, authentic pins is up to the
  deployment.
- Post-quantum security. A future quantum attacker could link a
  client's pseudonyms across scopes within one epoch from recorded
  messages. Fresh secrets every epoch bound that window; they do not
  remove it.
- Bans that outlive an epoch. A pseudonym ban ends with its epoch.
- Publicly verifiable credentials, multiple attributes, selective
  disclosure, revocation, or expiry.

Compared with what exists (claims are goals until tests and review
show them):

- ARC (IETF/CFRG drafts): rate-limited tokens with counters. This
  library is single-purpose: one pseudonym per secret per scope, an
  issuer policy of one credential per account, and one
  unauthenticated message.
- BBS with per-verifier pseudonyms (CFRG drafts): publicly verifiable
  but needs pairings. This library is verified only by the issuing
  server, needs no pairings, and uses P-256. If independent verifiers
  are needed, BBS is the better fit.
- Lattice rate-limited tokens (research): post-quantum, but about a
  megabyte per proof and on candidate assumptions. No standard.

What this library aims to add: a small fixed surface; account-to-
pseudonym unlinkability that, by an argument derived in this project
and not yet reviewed, needs no computational assumption for the data
the protocol creates, provided holders share the issuer's parameters;
conformance to the CFRG proof layer with its published vectors, plus
adversarial, differential and fuzz testing; and a machine-readable
assumption registry with review dates and a cryptography bill of
materials, so a future reviewer can tell what has stopped holding
even if nobody maintains it.

If every review-by date in docs/ASSUMPTIONS.txt is in the past, treat
the library as unmaintained.

Documents (read in this order):

- docs/THREAT_MODEL.txt  who attacks what, what is and is not promised
- docs/INVARIANTS.txt    testable invariants with IDs
- docs/SPEC.txt          the construction (draft)
- docs/ASSUMPTIONS.txt   what the security rests on, with review dates
- docs/TEST_PLAN.txt     the tests, written before the code
- docs/PARAMETERS.txt    canonical parameters and how they are pinned
- docs/REFERENCES.txt    sources, and exactly what was read
- testdata/ref/          independent Python reference and vector checks
- testdata/vectors/      published-vector files shared by Python and Go
- testdata/fuzz/         fuzz corpus and regression seeds
- scripts/               CI and CBOM generators

Toolchain:

- Group: P-256 through filippo.io/nistec (points) and filippo.io/bigmod
  (scalars); the constant-time source review is still open (AS-7).
- Proofs: the CFRG sigma-protocols draft, suite
  sigma-proofs_Shake128_P256, in internal/proof.
- Hashing: the standard library's crypto/sha3 (SHAKE128) for the
  Fiat-Shamir duplex sponge; RFC 9380 P256_XMD:SHA-256_SSWU_RO_ in
  internal/h2c.


Checks (run from the repository root):

- sh scripts/ci.sh                the CI matrix: vet, gofmt, go test,
                                  -tags purego, -race, the Python
                                  reference, registry freshness,
                                  short fuzz
- SKIP_RACE=1 SKIP_FUZZ=1 sh scripts/ci.sh
                                  on a sandbox without TSan or -fuzz
- python3 testdata/ref/check.py   independent reference and vector
                                  checks
- python3 scripts/check_registry.py
                                  registry freshness (INV-AST-3)

License: Apache-2.0.
