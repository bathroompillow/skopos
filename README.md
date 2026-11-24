# anoncreds (working name)

Anonymous, scope-exclusive pseudonyms for joining a group, issued
against an account without the server learning which account.

Status: specification phase. No code yet. The name will change:
it collides with Hyperledger AnonCreds.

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

Documents (read in this order):

- docs/THREAT_MODEL.txt  who attacks what, what is and is not promised
- docs/INVARIANTS.txt    testable invariants with IDs
- docs/SPEC.txt          the construction (draft)
- docs/REFERENCES.txt    sources, and exactly what was read

Toolchain (planned):

- Group: P-256 (the implementation is still to be vetted).
- Proofs: the CFRG sigma-protocols draft, suite
  sigma-proofs_Shake128_P256.
- Hashing: SHAKE128 duplex sponge for Fiat-Shamir, SHA-256 inside the
  RFC 9380 hash-to-curve suite.

License: Apache-2.0.
