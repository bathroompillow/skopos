# skopos

Give each member a pseudonym for a group that the server can verify
was issued to some account, without learning which account, and
exactly one pseudonym per member per group, so a ban sticks.

skopos is a Go library for anonymous, scope-exclusive pseudonyms. A
client holds one secret per account and, for each scope (for example
a channel), derives a pseudonym that the server can check came from
a secret the server issued a credential for, that is the same every
time for that secret and scope (a holder cannot change it by
re-presenting the same credential), and that the server cannot link
to the account, to the issuance, or to the client's pseudonyms in
other scopes, if all holders use the same server parameters.

Status: v0.1.0, first release. No independent cryptographic review
yet. docs/ASSUMPTIONS.txt records what the security rests on, with
entries marked unreviewed; the review-by dates there are the
enforcement. If every review-by date is in the past, treat the
library as unmaintained.

## Quick start

    ks, _ := skopos.GenerateKeySet()
    p0, _ := ks.Params(0)
    encoded := p0.Encode()   // 72 bytes; deliver to holders

    pins, _ := skopos.NewPins(p0.Fingerprint())
    p, _ := skopos.LoadParams(encoded[:], pins)
    req, state, _ := skopos.IssueRequest(p)

    issuer, _ := skopos.NewIssuer(ks, 0, myStore{})
    resp, _ := issuer.Issue(account, req)

    cred, _ := skopos.Unblind(p, state, resp)
    msg, _ := skopos.Register(p, cred, scope, ctx)

    verifier, _ := skopos.NewVerifier(ks, 0)
    nym, epoch, _ := verifier.Verify(scope, ctx, msg)

The full API is in docs/SPEC.txt section 4. scope and context are
application-level byte strings, not wire fields; the application
transports them separately (SPEC 3.3). The library owns no
persistent state: myStore is an implementation of IssuanceStore,
and the application atomically claims the returned pseudonym in its
scope-specific store (INV-POL-1, INV-POL-2).

## Install

    go get github.com/bathroompillow/skopos

The module targets Go 1.27.1 (see go.mod).

## How

[Keyed-verification credentials][CMZ14] (a MAC checked only by the
issuing server) over P-256 with one attribute, plus the
[Naor-Pinkas-Reingold PRF][NPR99] as the pseudonym; the compiler is
[Orru][ORRU] section 8.3. See docs/SPEC.txt.

Stopping a banned holder from getting a new secret is the issuer's
policy of one credential per account, which the cryptography does
not enforce. Registration is a single unauthenticated message.

## AI usage

Developed with an AI assistant (Claude), which wrote code,
documentation, tests and the self-audit report; the author decided
the design, ran the checks, and signed the commits and tags. No AI is
an author of record or a signer. An AI self-audit is not an
independent review; the unreviewed entries in docs/ASSUMPTIONS.txt
stand until a person who has not seen the author's reasoning reads
them. See docs/AI-USAGE.txt.

## What it does not provide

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
  messages. Fresh secrets every epoch bound that window; they do
  not remove it.
- Bans that outlive an epoch. A pseudonym ban ends with its epoch.
- Publicly verifiable credentials, multiple attributes, selective
  disclosure, revocation, or expiry.
- Replay of a registration. A registration message is publicly
  re-submittable and always verifies to the same pseudonym (the
  pseudonym is the identity, so this is by design). An application
  that needs freshness puts a fresh server-issued random value in the
  context and consumes it on success (INV-CTX-3).

## Compared with what exists

(claims are goals until tests and review show them):

- [ARC][ARC] (IETF/CFRG drafts): rate-limited tokens with counters. This
  library is single-purpose: one pseudonym per secret per scope, an
  issuer policy of one credential per account, and one
  unauthenticated message.
- [BBS with per-verifier pseudonyms][BBSNYM] (CFRG drafts): publicly
  verifiable but needs pairings. This library is verified only by
  the issuing server, needs no pairings, and uses P-256. If
  independent verifiers are needed, BBS is the better fit.
- Lattice rate-limited tokens (research): post-quantum, but about a
  megabyte per proof and on candidate assumptions. No standard.

## What this library adds

- A small fixed surface; account-to-pseudonym unlinkability that,
  by an argument derived in this project and not yet reviewed, needs
  no computational assumption for the data the protocol creates,
  provided holders share the issuer's parameters.
- Conformance to the CFRG proof layer with its published vectors,
  plus adversarial, differential and fuzz testing.
- A machine-readable assumption registry with review dates and a
  cryptography bill of materials, so a future reviewer can tell what
  has stopped holding even if nobody maintains it.

## Documents (read in this order)

- [docs/THREAT_MODEL.txt](docs/THREAT_MODEL.txt)
  who attacks what, what is and is not promised
- [docs/INVARIANTS.txt](docs/INVARIANTS.txt)
  testable invariants with IDs
- [docs/SPEC.txt](docs/SPEC.txt)
  the construction, API (4) and vectors (5)
- [docs/ASSUMPTIONS.txt](docs/ASSUMPTIONS.txt)
  what the security rests on, with review dates
- [docs/TEST_PLAN.txt](docs/TEST_PLAN.txt)
  the tests, written before the code
- [docs/PARAMETERS.txt](docs/PARAMETERS.txt)
  canonical parameters and how they are pinned
- [docs/REFERENCES.txt](docs/REFERENCES.txt)
  sources, and exactly what was read
- [docs/DEVLOG/](docs/DEVLOG/)
  the development log; one file per entry
- [docs/RELEASE-NOTES/](docs/RELEASE-NOTES/)
  human release notes, one file per release
- [testdata/ref/](testdata/ref/)
  independent Python reference and vector checks
- [testdata/vectors/](testdata/vectors/)
  vector files shared by Python and Go
- [testdata/fuzz/](testdata/fuzz/)
  fuzz corpus and regression seeds

## References

The construction is the [cNYM][ORRU] compiler over
[Chase-Meiklejohn-Zaverucha][CMZ14] keyed-verification credentials,
with the [Naor-Pinkas-Reingold][NPR99] PRF as the pseudonym. The
proof layer is the [CFRG sigma-protocols][SIGMA] and
[Fiat-Shamir][FS] drafts and [RFC 9380][RFC9380]. The group arithmetic
is [filippo.io/nistec][NISTEC] and [filippo.io/bigmod][BIGMOD].

- [Revisiting Keyed-Verification Anonymous Credentials][ORRU] — Orru,
  ePrint 2024/1552, CCS 2025. Section 8.3 is cNYM[KVAC, PRF];
  Theorem 8.9 is the unlinkability and unforgeability bounds.
- [Algebraic MACs and Keyed-Verification Anonymous Credentials][CMZ14]
  — Chase, Meiklejohn, Zaverucha, CCS 2014. μCMZ.
- [Distributed Pseudo-random Functions and KDCs][NPR99] — Naor,
  Pinkas, Reingold, EUROCRYPT 1999. The PRF nym = k*H(scp).
- [Oblivious issuance of proofs][OIP] — Orru, Tessaro, Zaverucha,
  Zhu, CRYPTO 2024. Concurrently secure blind signatures; not
  adopted (SPEC 2.9).
- [draft-irtf-cfrg-sigma-protocols][SIGMA] — the sigma-protocols
  draft, suite sigma-proofs_Shake128_P256.
- [draft-irtf-cfrg-fiat-shamir][FS] — the Fiat-Shamir draft, duplex
  sponge and DecodeUint.
- [RFC 9380][RFC9380] — Hashing to Elliptic Curves.
- [draft-ietf-privacypass-arc-crypto][ARC] — anonymous rate-limited
  credentials; compared with above.
- [draft-irtf-cfrg-bbs-per-verifier-linkability][BBSNYM] — BBS
  per-verifier pseudonyms; compared with above.
- [docs/AI-USAGE.txt](docs/AI-USAGE.txt)
  how the library was developed, and with what AI assistance
- [docs/AUDITS/](docs/AUDITS/)
  self-audit reports (not independent reviews)

[ORRU]: https://eprint.iacr.org/2024/1552
[CMZ14]: https://eprint.iacr.org/2013/516
[NPR99]: https://doi.org/10.1007/3-540-48910-X_23
[OIP]: https://eprint.iacr.org/2023/1635
[SIGMA]: https://datatracker.ietf.org/doc/draft-irtf-cfrg-sigma-protocols/
[FS]: https://datatracker.ietf.org/doc/draft-irtf-cfrg-fiat-shamir/
[RFC9380]: https://www.rfc-editor.org/rfc/rfc9380
[ARC]: https://datatracker.ietf.org/doc/draft-ietf-privacypass-arc-crypto/
[BBSNYM]: https://datatracker.ietf.org/doc/draft-irtf-cfrg-bbs-per-verifier-linkability/
[NISTEC]: https://pkg.go.dev/filippo.io/nistec
[BIGMOD]: https://pkg.go.dev/filippo.io/bigmod
[GOSHA3]: https://pkg.go.dev/crypto/sha3

## Toolchain

- Group: P-256 through [filippo.io/nistec][NISTEC] (points) and
  [filippo.io/bigmod][BIGMOD] (scalars); both read at source level
  (AS-7).
- Proofs: the [CFRG sigma-protocols][SIGMA] draft, suite
  sigma-proofs_Shake128_P256, in internal/proof.
- Hashing: the standard library's [crypto/sha3][GOSHA3] (SHAKE128)
  for the Fiat-Shamir duplex sponge; [RFC 9380][RFC9380]
  P256_XMD:SHA-256_SSWU_RO_ in internal/h2c.

## Checks (run from the repository root)

- sh scripts/ci.sh                the CI matrix: vet, gofmt, go test,
                                  -tags purego, -race, the Python
                                  reference, registry freshness, CBOM
                                  validation, docs width, short fuzz
- SKIP_RACE=1 SKIP_FUZZ=1 sh scripts/ci.sh
                                  on a sandbox without TSan or -fuzz
- python3 testdata/ref/check.py   independent reference and vectors
- python3 scripts/check_registry.py
                                  registry freshness (INV-AST-3)
- CI also runs govulncheck (reachable vulnerabilities in the stdlib and
  dependencies) and actionlint. Neither is a cryptographic audit; see
  docs/ASSUMPTIONS.txt for what is unreviewed.

- A self-audit report lives at docs/AUDITS/2026-12-20-self-audit.md.
  It is a self-audit, not an independent review: it records what was
  read, what was run, and what was found, and is the kind of document
  the registry expects. The `unreviewed` entries in
  docs/ASSUMPTIONS.txt stand until an independent reader says otherwise.

## Releases

Releases are built and signed locally, not in CI. Each release
directory holds the artifacts (source tarball, CBOM), a SHA256SUMS
manifest, and the manifest's signatures under the release subkey,
Ed25519 and ML-DSA-65, which the identity log
(github.com/bathroompillow/identity) attests by two of its three
roots. bpid-verify.sh in that repository checks the chain against
the identity fingerprint; that fingerprint, obtained out of band,
is the only fact a verifier must supply. MANUAL.md walks through
the same checks with openssl and sha256sum.

The git tag is signed with the git signing key and its message
carries the tarball sha256. That says the commit is the author's,
not that the release bytes are the identity's. Both are recorded.

What the checks prove and do not prove is in the identity
repository: the bytes are the ones signed, not that the release is
free of bugs.

## License

Apache-2.0.
