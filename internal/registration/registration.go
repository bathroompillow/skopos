// File: internal/registration/registration.go

// Package registration implements the one-message, sessionless
// registration flow of SPEC 2.6.
//
// The framed message is exactly 264 bytes (SPEC 3.3): a 4-byte header
// (type 0x52 'R', suite 0x01, version 0x0001), four 33-byte
// compressed points (nym, Ubar, CV, C1), and a 128-byte compact proof
// (challenge + three responses). scope and context are
// application-level inputs, not wire fields; the client and server
// supply the same bytes (INV-CTX-1, INV-CTX-4). The context is one
// opaque byte string, length-prefixed in the transcript digest; the
// library does not parse it.
//
// ServerVerify performs cryptographic verification only and returns
// the canonical pseudonym on success. The application must atomically
// insert that pseudonym into its scope-specific uniqueness store (or
// reject if present) before treating the registration as accepted; a
// check-then-insert inside the library would be racy under concurrent
// requests. The application records the pseudonym only after
// successful verification. The library owns no persistent state
// (INV-POL-2).
package registration

import (
	"errors"
	"io"

	"github.com/bathroompillow/skopos/internal/group"
	"github.com/bathroompillow/skopos/internal/issuance"
	"github.com/bathroompillow/skopos/internal/params"
	"github.com/bathroompillow/skopos/internal/proof"
	"github.com/bathroompillow/skopos/internal/suite"
	"github.com/bathroompillow/skopos/internal/wire"
)

// ErrRegistration is returned by every function in this package for
// every refusal: malformed message, invalid proof, wrong parameter
// fingerprint, empty scope or context, identity point. One
// undifferentiated outcome (INV-API-2).
var ErrRegistration = errors.New("registration: refused")

// ClientRegister builds the framed 264-byte registration message
// (SPEC 2.6).
//
// Inputs:
//
//	p     - the parameter set. Its fingerprint must equal cred.Fp
//	        (INV-PAR-4).
//	cred  - the credential from issuance (U, V, K), bound to p.
//	scope - the scope byte string (non-empty, INV-NYM-5). Derives
//	        T = HashToGroup("SEPKV-V01-NYM-SCOPE", scope) and
//	        nym = K*T.
//	ctx   - the context byte string (non-empty, INV-CTX-2). One
//	        opaque value; the library does not parse it.
//	r     - randomness source.
//
// Sampling (SPEC 2.6): r2 is a uniform nonzero scalar (the
// credential re-blind); r' and r1 are uniform scalars over the full
// field (the commitment blinds); the proof's nonces are uniform over
// the field (proof.Prove). k comes from cred.K and is not resampled.
//
// ClientRegister does not send r', r1, r2, k, or Z: they stay on the
// client. Z is only computed by the server, from its own secrets,
// during verification.
func ClientRegister(p *params.Params, cred *issuance.Credential,
	scope, ctx []byte, r io.Reader) ([]byte, error) {
	if !p.Valid() || cred == nil {
		return nil, ErrRegistration
	}
	if len(scope) == 0 || len(ctx) == 0 {
		return nil, ErrRegistration
	}
	if cred.Fp != p.Fingerprint() {
		return nil, ErrRegistration
	}
	if cred.U.IsIdentity() || cred.V.IsIdentity() || cred.K.IsZero() {
		return nil, ErrRegistration
	}
	h, err := suite.H()
	if err != nil {
		return nil, ErrRegistration
	}
	T, err := suite.PseudonymBase(scope)
	if err != nil {
		return nil, ErrRegistration
	}

	r2, err := group.RandomNonzeroScalar(r)
	if err != nil {
		return nil, ErrRegistration
	}
	rp, err := group.RandomScalar(r)
	if err != nil {
		return nil, ErrRegistration
	}
	r1, err := group.RandomScalar(r)
	if err != nil {
		return nil, ErrRegistration
	}

	witness := []group.Scalar{cred.K, r1, rp}
	defer func() {
		r2.Wipe()
		rp.Wipe()
		r1.Wipe()
		for i := range witness {
			witness[i].Wipe()
		}
	}()

	Ubar := cred.U.ScalarMult(r2)
	Vbar := cred.V.ScalarMult(r2)
	CV := Vbar.Add(h.ScalarMult(rp))
	C1 := Ubar.ScalarMult(cred.K).Add(group.Generator().ScalarMult(r1))
	nym := T.ScalarMult(cred.K)
	Z := p.X1().ScalarMult(r1).Add(h.Neg().ScalarMult(rp))

	rel := proof.RegistrationRelation(h, p.X1(), T, Ubar, C1, Z, nym)
	tr, err := proof.RegistrationTranscript(p, ctx, CV, T, Ubar, C1, Z, nym)
	if err != nil {
		return nil, ErrRegistration
	}
	defer tr.Wipe()
	pr, err := proof.Prove(rel, witness, tr, r)
	if err != nil {
		return nil, ErrRegistration
	}

	nymB, err := nym.Bytes()
	if err != nil {
		return nil, ErrRegistration
	}
	ubarB, err := Ubar.Bytes()
	if err != nil {
		return nil, ErrRegistration
	}
	cvB, err := CV.Bytes()
	if err != nil {
		return nil, ErrRegistration
	}
	c1B, err := C1.Bytes()
	if err != nil {
		return nil, ErrRegistration
	}
	prB := pr.Marshal()
	payload := make([]byte, 0, 4*33+len(prB))
	payload = append(payload, nymB[:]...)
	payload = append(payload, ubarB[:]...)
	payload = append(payload, cvB[:]...)
	payload = append(payload, c1B[:]...)
	payload = append(payload, prB...)
	framed, err := wire.Frame(wire.TypeRegistration, payload)
	if err != nil {
		return nil, ErrRegistration
	}
	return framed, nil
}

// ServerVerify verifies a 264-byte registration message and, on
// success, returns the canonical pseudonym encoding. On any failure
// it returns ErrRegistration and a nil pseudonym.
//
// Inputs:
//
//	k     - the issuer's key set. Its public points must match p.
//	p     - the parameter set. Its X0 and X1 must equal k.X0() and
//	        k.X1() (defence against a misconfigured caller passing
//	        a parameter set from a different key set or epoch).
//	scope - the scope byte string (non-empty).
//	ctx   - the context byte string (non-empty).
//	msg   - the framed 264-byte registration message.
//
// The server computes Z = x0*Ubar + x1*C1 - CV from its own secret
// keys (INV-MAC-2). The client does not send Z; the message does not
// contain it.
//
// ServerVerify does no pseudonym bookkeeping. It returns the
// canonical pseudonym bytes after cryptographic verification, and
// the caller must atomically insert them into its scope-specific
// uniqueness store (or reject if present) before accepting the
// registration. A check-then-insert here would be racy under
// concurrent requests; the application owns the atomic claim. The
// application must not record the pseudonym before ServerVerify
// returns nil.
func ServerVerify(k *suite.KeySet, p *params.Params,
	scope, ctx, msg []byte) ([]byte, error) {
	if k == nil || !p.Valid() {
		return nil, ErrRegistration
	}
	if !p.X0().Equal(k.X0()) || !p.X1().Equal(k.X1()) {
		return nil, ErrRegistration
	}
	if len(scope) == 0 || len(ctx) == 0 {
		return nil, ErrRegistration
	}
	payload, err := wire.Unframe(wire.TypeRegistration, msg)
	if err != nil {
		return nil, ErrRegistration
	}
	nym, err := group.PointFromBytes(payload[0:33])
	if err != nil {
		return nil, ErrRegistration
	}
	Ubar, err := group.PointFromBytes(payload[33:66])
	if err != nil {
		return nil, ErrRegistration
	}
	CV, err := group.PointFromBytes(payload[66:99])
	if err != nil {
		return nil, ErrRegistration
	}
	C1, err := group.PointFromBytes(payload[99:132])
	if err != nil {
		return nil, ErrRegistration
	}
	if Ubar.IsIdentity() || nym.IsIdentity() {
		return nil, ErrRegistration
	}
	pr, err := proof.UnmarshalProof(payload[132:], 3)
	if err != nil {
		return nil, ErrRegistration
	}
	h, err := suite.H()
	if err != nil {
		return nil, ErrRegistration
	}
	T, err := suite.PseudonymBase(scope)
	if err != nil {
		return nil, ErrRegistration
	}
	Z := k.ComputeZ(Ubar, C1, CV)
	rel := proof.RegistrationRelation(h, p.X1(), T, Ubar, C1, Z, nym)
	tr, err := proof.RegistrationTranscript(p, ctx, CV, T, Ubar, C1, Z, nym)
	if err != nil {
		return nil, ErrRegistration
	}
	defer tr.Wipe()
	if err := proof.Verify(rel, pr, tr); err != nil {
		return nil, ErrRegistration
	}
	nymB, err := nym.Bytes()
	if err != nil {
		return nil, ErrRegistration
	}
	return nymB[:], nil
}
