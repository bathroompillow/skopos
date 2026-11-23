# anoncreds

Anonymous credentials over BLS12-381: blind issuance, unlinkable
presentation, and scope-exclusive pseudonyms.

Status: specification phase. No code yet.

What this library will provide:

- CL signatures (Camenisch-Lysyanskaya), unblinded, with test
  vectors from the paper.
- Blind issuance: an issuer signs a credential without seeing the
  hidden attribute.
- Unlinkable presentation: a zero-knowledge proof of possession of
  a valid credential over a hidden attribute.
- Scope-exclusive pseudonyms: the same secret yields the same
  pseudonym within a scope and different pseudonyms across scopes.

What it will not provide:

- A complete anonymous-credential system. The library exposes
  primitives; applications decide policy.
- Revocation, multi-attribute credentials, credential expiry, or
  delegation. Each is a separate design if it is ever needed.
- Defence against a compromised issuer or a compromised holder.

Reference:

Camenisch and Lysyanskaya, "Signature Schemes and Anonymous
Credentials from Bilinear Maps", CRYPTO 2004. Section 3.2 is the
signature scheme; section 4.2 is the blind signing extension.

Toolchain:

- Pairings: cloudflare/circl/ecc/bls12381.
- Hashing: golang.org/x/crypto/sha3 (SHAKE256).

License: Apache-2.0.
