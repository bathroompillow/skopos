// File: skopos.go

// Package skopos implements keyed-verification anonymous credentials
// with scope-exclusive pseudonyms: one pseudonym per secret per scope,
// verified against issued credentials without revealing the account.
//
// A holder proves to the server that a scope pseudonym derives from a
// credential the server issued, without revealing which account; the
// same secret and scope always give the same pseudonym, and different
// scopes are unlinkable.

package skopos

import (
	"crypto/rand"
	"errors"

	"github.com/bathroompillow/skopos/internal/group"
	"github.com/bathroompillow/skopos/internal/issuance"
	"github.com/bathroompillow/skopos/internal/params"
	"github.com/bathroompillow/skopos/internal/proof"
	"github.com/bathroompillow/skopos/internal/registration"
	"github.com/bathroompillow/skopos/internal/suite"
	"github.com/bathroompillow/skopos/internal/transcript"
	"github.com/bathroompillow/skopos/internal/wire"
)

// ErrVerify is returned by every refusal in the API (INV-API-2).
var ErrVerify = errors.New("skopos: refused")

// Fingerprint is a parameter fingerprint (SPEC 3.4).
type Fingerprint [32]byte

// Pins is a set of at most two fingerprints (INV-PAR-7). The zero
// value is the empty set: it refuses every parameter set
// (INV-PAR-8).
type Pins struct {
	p params.Pins
}

// NewPins builds a pin set from one or two fingerprints. Duplicates
// are collapsed. 0 or 3+ is ErrVerify (INV-PAR-7).
func NewPins(fps ...Fingerprint) (Pins, error) {
	pfs := make([]params.Fingerprint, len(fps))
	for i, f := range fps {
		pfs[i] = params.Fingerprint(f)
	}
	p, err := params.NewPins(pfs...)
	if err != nil {
		return Pins{}, ErrVerify
	}
	return Pins{p: p}, nil
}

// Len returns the number of pins in the set.
func (p Pins) Len() int { return p.p.Len() }

// Params is an immutable pinned parameter set, obtained only from
// LoadParams (INV-PAR-3).
type Params struct {
	p *params.Params
}

// LoadParams decodes the 72-byte canonical encoding (INV-PAR-1) and
// refuses unless the fingerprint matches a pin (INV-PAR-2). Every
// refusal is ErrVerify.
func LoadParams(encoded []byte, pins Pins) (*Params, error) {
	p, err := params.Parse(encoded, pins.p)
	if err != nil {
		return nil, ErrVerify
	}
	return &Params{p: p}, nil
}

// Encode returns the 72-byte canonical encoding.
func (p *Params) Encode() [params.EncodedSize]byte { return p.p.Bytes() }

// Epoch returns the epoch of the parameter set.
func (p *Params) Epoch() uint16 { return p.p.Epoch() }

// Fingerprint returns the parameter fingerprint.
func (p *Params) Fingerprint() Fingerprint {
	return Fingerprint(p.p.Fingerprint())
}

// KeySet is one server key set: secrets (x0, x1) and public points
// X0 = x0*H, X1 = x1*G (INV-KEY-1, INV-KEY-2). The secrets are
// unexported.
type KeySet struct {
	k *suite.KeySet
}

// GenerateKeySet samples fresh x0 and x1 from crypto/rand.
func GenerateKeySet() (*KeySet, error) {
	k, err := suite.GenerateKeySet(rand.Reader)
	if err != nil {
		return nil, ErrVerify
	}
	return &KeySet{k: k}, nil
}

// LoadKeySet decodes the 130-byte encoding and checks X0 = x0*H,
// X1 = x1*G (INV-KEY-2). Every refusal is ErrVerify.
func LoadKeySet(encoded []byte) (*KeySet, error) {
	k, err := suite.LoadKeySetBytes(encoded)
	if err != nil {
		return nil, ErrVerify
	}
	return &KeySet{k: k}, nil
}

// Encode returns the 130-byte persisted form of the credential:
// U_compressed(33) || V_compressed(33) || K(32) || fp(32). Both K
// and the credential are secret material: this is for the client's
// own storage, not for transmission.
func (c *Credential) Encode() []byte {
	uB, _ := c.c.U.Bytes()
	vB, _ := c.c.V.Bytes()
	kB := c.c.K.Bytes()
	out := make([]byte, 0, 130)
	out = append(out, uB[:]...)
	out = append(out, vB[:]...)
	out = append(out, kB[:]...)
	out = append(out, c.c.Fp[:]...)
	return out
}

// LoadCredential decodes the 130-byte form and refuses structurally
// invalid input: wrong length, identity U or V, zero K (INV-ENC-2,
// INV-MAC-4). Every refusal is ErrVerify. The pairing V = (x0 +
// x1*K)*U cannot be checked here — the client does not hold x0, x1;
// the server's registration verification is what checks validity.
func LoadCredential(encoded []byte) (*Credential, error) {
	if len(encoded) != 130 {
		return nil, ErrVerify
	}
	u, err := group.PointFromBytes(encoded[0:33])
	if err != nil {
		return nil, ErrVerify
	}
	v, err := group.PointFromBytes(encoded[33:66])
	if err != nil {
		return nil, ErrVerify
	}
	k, err := group.ScalarFromBytes(encoded[66:98])
	if err != nil {
		return nil, ErrVerify
	}
	if u.IsIdentity() || v.IsIdentity() || k.IsZero() {
		return nil, ErrVerify
	}
	var fp params.Fingerprint
	copy(fp[:], encoded[98:130])
	return &Credential{
		c:  &issuance.Credential{U: u, V: v, K: k, Fp: fp},
		fp: Fingerprint(fp),
	}, nil
}

// Encode returns the 130-byte persisted form:
// x0(32) || x1(32) || X0_compressed(33) || X1_compressed(33).
func (k *KeySet) Encode() []byte {
	b := k.k.Encode()
	return b[:]
}

// Params returns the canonical parameter set for the given epoch
// (INV-PAR-1).
func (k *KeySet) Params(epoch uint16) (*Params, error) {
	p, err := suite.Params(k.k, epoch)
	if err != nil {
		return nil, ErrVerify
	}
	return &Params{p: p}, nil
}

// Wipe overwrites the key set's secret scalars, best effort
// (INV-SEC-3). The public points are not secret and are left in
// place. The key set must not be used after Wipe.
func (k *KeySet) Wipe() {
	if k != nil && k.k != nil {
		k.k.Wipe()
	}
}

// Credential is an opaque credential issued to the client, bound to
// the parameter fingerprint it was issued under (INV-PAR-4).
type Credential struct {
	c  *issuance.Credential
	fp Fingerprint
}

// Fingerprint returns the parameter fingerprint the credential was
// issued under.
func (c *Credential) Fingerprint() Fingerprint { return c.fp }

// Wipe overwrites the credential's secret scalar, best effort
// (INV-SEC-3). The credential must not be used after Wipe.
func (c *Credential) Wipe() {
	if c != nil && c.c != nil {
		c.c.K.Wipe()
	}
}

// IssuanceState is the client's state during one issuance round.
type IssuanceState struct {
	s *issuance.RequestState
}

// IssueRequest samples k fresh (INV-EPO-1), builds the 133-byte
// request message (SPEC 2.5, 3.3) and the client's state.
func IssueRequest(p *Params) ([]byte, *IssuanceState, error) {
	if p == nil || p.p == nil {
		return nil, nil, ErrVerify
	}
	req, st, err := issuance.ClientRequest(p.p, rand.Reader)
	if err != nil {
		return nil, nil, ErrVerify
	}
	return req, &IssuanceState{s: st}, nil
}

// Unblind parses the 166-byte response, refuses U' = identity
// (INV-ISS-3), verifies the response proof, and returns a Credential
// bound to p.Fingerprint().
func Unblind(p *Params, st *IssuanceState, resp []byte) (*Credential, error) {
	if p == nil || p.p == nil || st == nil || st.s == nil {
		return nil, ErrVerify
	}
	c, err := issuance.ClientUnblind(p.p, st.s, resp, rand.Reader)
	if err != nil {
		return nil, ErrVerify
	}
	return &Credential{c: c, fp: Fingerprint(c.Fp)}, nil
}

// Encode returns the 96-byte persisted form of the issuance state:
// k(32) || s(32) || fp(32). Refuses nil and consumed states. The
// encoding contains secret material: client storage only.
func (st *IssuanceState) Encode() ([]byte, error) {
	if st == nil || st.s == nil {
		return nil, ErrVerify
	}
	b, err := st.s.Encode()
	if err != nil {
		return nil, ErrVerify
	}
	return b, nil
}

// LoadIssuanceState decodes the 96-byte form produced by Encode.
// Refuses a wrong length and a zero k (s may be zero). The loaded
// state is not consumed; Unblind refuses it under parameters whose
// fingerprint differs.
func LoadIssuanceState(encoded []byte) (*IssuanceState, error) {
	st, err := issuance.LoadState(encoded)
	if err != nil {
		return nil, ErrVerify
	}
	return &IssuanceState{s: st}, nil
}

// Register builds the 264-byte registration message (SPEC 2.6).
// Refuses an empty scope (INV-NYM-5) or context (INV-CTX-2). Refuses
// a Credential whose fingerprint does not match p.Fingerprint()
// (INV-PAR-4).
func Register(p *Params, cred *Credential, scope, ctx []byte) ([]byte, error) {
	if len(scope) > transcript.MaxFieldLen {
		return nil, ErrVerify
	}
	if p == nil || p.p == nil || cred == nil || cred.c == nil {
		return nil, ErrVerify
	}
	msg, err := registration.ClientRegister(p.p, cred.c, scope, ctx, rand.Reader)
	if err != nil {
		return nil, ErrVerify
	}
	return msg, nil
}

// Point returns k*B for the credential's secret k, as a 33-byte
// compressed point, without exposing k (INV-API-1). Refuses an
// identity base, wrong length, or a zero secret.
func (c *Credential) Point(b []byte) ([]byte, error) {
	if c == nil || c.c == nil || c.c.K.IsZero() {
		return nil, ErrVerify
	}
	B, err := parseNonIdentityPoint(b)
	if err != nil {
		return nil, err
	}
	P := B.ScalarMult(c.c.K)
	pb, err := P.Bytes()
	if err != nil {
		return nil, ErrVerify
	}
	return pb[:], nil
}

// IssuanceStore is the application's atomic reservation (INV-POL-1).
// Reserve atomically stores a response for (account, epoch, cPrime),
// or returns the stored response if the same cPrime is already stored
// for (account, epoch), or refuses if a different cPrime is stored
// for that (account, epoch). compute is called only if no entry
// exists; the store must call it inside the atomic section.
type IssuanceStore interface {
	Reserve(account []byte, epoch uint16, cPrime []byte,
		compute func() ([]byte, error)) ([]byte, error)
}

// parseNonIdentityPoint decodes a 33-byte compressed point (INV-ENC-1)
// and refuses the identity (INV-ENC-2).
func parseNonIdentityPoint(b []byte) (group.Point, error) {
	p, err := group.PointFromBytes(b)
	if err != nil || p.IsIdentity() {
		return group.Point{}, ErrVerify
	}
	return p, nil
}

// ProveEqDlog proves, for the credential's secret k, that
// P1 = k*B1 and P2 = k*B2 (SPEC 4.8). Generic form. All four points
// are 33-byte compressed; domain is non-empty. Refuses identity
// points, empty domain, wrong lengths, and a credential whose
// fingerprint differs from p (INV-PAR-4).
func (c *Credential) ProveEqDlog(p *Params, B1, P1, B2, P2, domain []byte) ([]byte, error) {
	if p == nil || p.p == nil || c == nil || c.c == nil {
		return nil, ErrVerify
	}
	if len(domain) == 0 || c.fp != p.Fingerprint() || c.c.K.IsZero() {
		return nil, ErrVerify
	}
	b1, err := parseNonIdentityPoint(B1)
	if err != nil {
		return nil, err
	}
	p1, err := parseNonIdentityPoint(P1)
	if err != nil {
		return nil, err
	}
	b2, err := parseNonIdentityPoint(B2)
	if err != nil {
		return nil, err
	}
	p2, err := parseNonIdentityPoint(P2)
	if err != nil {
		return nil, err
	}
	rel := proof.EqDlogRelation(b1, p1, b2, p2)
	tr, err := proof.EqDlogTranscript(p.p, domain, b1, p1, b2, p2)
	if err != nil {
		return nil, ErrVerify
	}
	defer tr.Wipe()
	if !p1.Equal(b1.ScalarMult(c.c.K)) || !p2.Equal(b2.ScalarMult(c.c.K)) {
		return nil, ErrVerify
	}
	witness := []group.Scalar{c.c.K}
	defer func() {
		for i := range witness {
			witness[i].Wipe()
		}
	}()
	pr, err := proof.Prove(rel, witness, tr, rand.Reader)
	if err != nil {
		return nil, ErrVerify
	}
	return pr.Marshal(), nil
}

// VerifyEqDlog verifies an eq-dlog proof for P1 = k*B1 and P2 = k*B2
// (SPEC 4.8). Generic form: it does not check that P1 is the nym
// (use VerifyEqDlogNym for that). ErrVerify on any failure.
func VerifyEqDlog(p *Params, B1, P1, B2, P2, proofBytes, domain []byte) error {
	if p == nil || p.p == nil || len(domain) == 0 {
		return ErrVerify
	}
	b1, err := parseNonIdentityPoint(B1)
	if err != nil {
		return err
	}
	p1, err := parseNonIdentityPoint(P1)
	if err != nil {
		return err
	}
	b2, err := parseNonIdentityPoint(B2)
	if err != nil {
		return err
	}
	p2, err := parseNonIdentityPoint(P2)
	if err != nil {
		return err
	}
	pr, err := proof.UnmarshalProof(proofBytes, 1)
	if err != nil {
		return ErrVerify
	}
	rel := proof.EqDlogRelation(b1, p1, b2, p2)
	tr, err := proof.EqDlogTranscript(p.p, domain, b1, p1, b2, p2)
	if err != nil {
		return ErrVerify
	}
	defer tr.Wipe()
	if err := proof.Verify(rel, pr, tr); err != nil {
		return ErrVerify
	}
	return nil
}

// ProveEqDlogNym proves, for the credential's secret k, that the nym
// for the given scope and a second point P2 share k:
// nym = k*H(scope) and P2 = k*B2 (SPEC 4.8). B1 = H(scope) and
// P1 = k*H(scope) are derived internally.
func (c *Credential) ProveEqDlogNym(p *Params, scope, B2, P2, domain []byte) ([]byte, error) {
	if p == nil || p.p == nil || c == nil || c.c == nil {
		return nil, ErrVerify
	}
	if len(scope) == 0 || len(domain) == 0 || c.fp != p.Fingerprint() || c.c.K.IsZero() {
		return nil, ErrVerify
	}
	b1, err := suite.PseudonymBase(scope)
	if err != nil {
		return nil, ErrVerify
	}
	b2, err := parseNonIdentityPoint(B2)
	if err != nil {
		return nil, err
	}
	p2, err := parseNonIdentityPoint(P2)
	if err != nil {
		return nil, err
	}
	p1 := b1.ScalarMult(c.c.K)
	rel := proof.EqDlogRelation(b1, p1, b2, p2)
	tr, err := proof.EqDlogTranscript(p.p, domain, b1, p1, b2, p2)
	if err != nil {
		return nil, ErrVerify
	}
	defer tr.Wipe()
	witness := []group.Scalar{c.c.K}
	defer func() {
		for i := range witness {
			witness[i].Wipe()
		}
	}()
	pr, err := proof.Prove(rel, witness, tr, rand.Reader)
	if err != nil {
		return nil, ErrVerify
	}
	return pr.Marshal(), nil
}

// VerifyEqDlogNym verifies an eq-dlog proof for nym = k*H(scope) and
// P2 = k*B2 (SPEC 4.8). nym is the canonical 33-byte encoding returned
// by Verify (4.3); this function does not check that nym came from a
// valid credential. ErrVerify on any failure.
func VerifyEqDlogNym(p *Params, scope, nym, B2, P2, proofBytes, domain []byte) error {
	if p == nil || p.p == nil || len(scope) == 0 || len(domain) == 0 {
		return ErrVerify
	}
	b1, err := suite.PseudonymBase(scope)
	if err != nil {
		return ErrVerify
	}
	p1, err := parseNonIdentityPoint(nym)
	if err != nil {
		return err
	}
	b2, err := parseNonIdentityPoint(B2)
	if err != nil {
		return err
	}
	p2, err := parseNonIdentityPoint(P2)
	if err != nil {
		return err
	}
	pr, err := proof.UnmarshalProof(proofBytes, 1)
	if err != nil {
		return ErrVerify
	}
	rel := proof.EqDlogRelation(b1, p1, b2, p2)
	tr, err := proof.EqDlogTranscript(p.p, domain, b1, p1, b2, p2)
	if err != nil {
		return ErrVerify
	}
	defer tr.Wipe()
	if err := proof.Verify(rel, pr, tr); err != nil {
		return ErrVerify
	}
	return nil
}

// Issuer is the server's issuing side, bound to one key set, one
// epoch, and one IssuanceStore.
type Issuer struct {
	ks    *suite.KeySet
	p     *params.Params
	epoch uint16
	store IssuanceStore
}

// NewIssuer builds an Issuer for the given key set, epoch, and store.
func NewIssuer(ks *KeySet, epoch uint16, store IssuanceStore) (*Issuer, error) {
	if ks == nil || ks.k == nil || store == nil {
		return nil, ErrVerify
	}
	p, err := suite.Params(ks.k, epoch)
	if err != nil {
		return nil, ErrVerify
	}
	return &Issuer{ks: ks.k, p: p, epoch: epoch, store: store}, nil
}

// Issue verifies the 133-byte request (INV-ISS-2), extracts C', and
// calls store.Reserve with a compute function that samples u fresh
// (INV-ISS-6) and produces the 166-byte response.
func (i *Issuer) Issue(account, request []byte) ([]byte, error) {
	if len(account) == 0 {
		return nil, ErrVerify
	}
	payload, err := wire.Unframe(wire.TypeIssuanceRequest, request)
	if err != nil {
		return nil, ErrVerify
	}
	cp, err := group.PointFromBytes(payload[:33])
	if err != nil {
		return nil, ErrVerify
	}
	pr, err := proof.UnmarshalProof(payload[33:], 2)
	if err != nil {
		return nil, ErrVerify
	}
	rel := proof.IssuanceRequestRelation(i.p.X1(), cp)
	tr, err := proof.IssuanceRequestTranscript(i.p, cp)
	if err != nil {
		return nil, ErrVerify
	}
	if err := proof.Verify(rel, pr, tr); err != nil {
		return nil, ErrVerify
	}
	cpB, err := cp.Bytes()
	if err != nil {
		return nil, ErrVerify
	}
	resp, err := i.store.Reserve(account, i.epoch, cpB[:], func() ([]byte, error) {
		r, err := issuance.ServerResponse(i.ks, i.p, request, rand.Reader)
		if err != nil {
			return nil, ErrVerify
		}
		return r, nil
	})
	if err != nil {
		return nil, ErrVerify
	}
	return resp, nil
}

// Verifier is the server's verifying side, bound to one key set and
// one epoch, plus at most one retired key set for rotation
// (INV-KEY-3, INV-PAR-7).
type Verifier struct {
	curKS      *suite.KeySet
	curParams  *params.Params
	curEpoch   uint16
	prevKS     *suite.KeySet
	prevParams *params.Params
	prevEpoch  uint16
	hasPrev    bool
}

// NewVerifier builds a Verifier for the given key set and epoch. If
// previous is non-nil, the verifier also accepts the previous epoch
// (epoch-1) during the application's grace window (INV-EPO-6,
// INV-PAR-7). The verifier is immutable after construction; Verify is
// safe for concurrent use.
func NewVerifier(ks *KeySet, epoch uint16, previous *KeySet) (*Verifier, error) {
	if ks == nil || ks.k == nil {
		return nil, ErrVerify
	}
	p, err := suite.Params(ks.k, epoch)
	if err != nil {
		return nil, ErrVerify
	}
	v := &Verifier{curKS: ks.k, curParams: p, curEpoch: epoch}
	if previous != nil {
		if previous.k == nil || epoch == 0 {
			return nil, ErrVerify
		}
		pp, err := suite.Params(previous.k, epoch-1)
		if err != nil {
			return nil, ErrVerify
		}
		v.prevKS = previous.k
		v.prevParams = pp
		v.prevEpoch = epoch - 1
		v.hasPrev = true
	}
	return v, nil
}

// Verify parses the 264-byte message, rejects identity U' or nym
// (INV-MAC-1, INV-NYM-3), recomputes Z from the key set (INV-MAC-2),
// and verifies the proof against (scope, ctx, msg). It returns the
// canonical 33-byte pseudonym and the epoch it verified under. The
// application must atomically insert the pseudonym into its
// scope-specific uniqueness store (INV-POL-2).
func (v *Verifier) Verify(scope, ctx, msg []byte) ([]byte, uint16, error) {
	nym, err := registration.ServerVerify(v.curKS, v.curParams, scope, ctx, msg)
	if err == nil {
		return nym, v.curEpoch, nil
	}
	if v.hasPrev {
		nym, err = registration.ServerVerify(v.prevKS, v.prevParams, scope, ctx, msg)
		if err == nil {
			return nym, v.prevEpoch, nil
		}
	}
	return nil, 0, ErrVerify
}

// SigBase returns the scope's signing base B_sig(scope), 33-byte
// compressed: HashToCurve(scope, "SEPKV-V01-SIG-SCOPE") (SPEC 4.9).
func SigBase(scope []byte) ([]byte, error) {
	if len(scope) > transcript.MaxFieldLen {
		return nil, ErrVerify
	}
	if len(scope) == 0 {
		return nil, ErrVerify
	}
	b, err := suite.SignBase(scope)
	if err != nil {
		return nil, ErrVerify
	}
	bb, err := b.Bytes()
	if err != nil {
		return nil, ErrVerify
	}
	return bb[:], nil
}

// KemBase returns the scope's ECDH base B_kem(scope), 33-byte
// compressed: HashToCurve(scope, "SEPKV-V01-KEM-SCOPE") (SPEC 4.9).
func KemBase(scope []byte) ([]byte, error) {
	if len(scope) > transcript.MaxFieldLen {
		return nil, ErrVerify
	}
	if len(scope) == 0 {
		return nil, ErrVerify
	}
	b, err := suite.KemBase(scope)
	if err != nil {
		return nil, ErrVerify
	}
	bb, err := b.Bytes()
	if err != nil {
		return nil, ErrVerify
	}
	return bb[:], nil
}

// SignP256 returns a Schnorr-P256 signature under Q = k*B_sig(scope)
// for the credential's secret k (SPEC 4.9). It returns Q (33-byte
// compressed) and sig (64 bytes). NOT ECDSA-P256: VerifyP256 verifies
// against B_sig, not G, and a standard ECDSA verifier rejects. The
// tag binds the parameter fingerprint, so a signature made in one
// epoch does not verify in another. Refuses an empty scope, a zero
// secret, and a credential fingerprint mismatch.
func (c *Credential) SignP256(p *Params, scope, msg []byte) (Q, sig []byte, err error) {
	if p == nil || p.p == nil || c == nil || c.c == nil {
		return nil, nil, ErrVerify
	}
	if len(scope) == 0 || c.fp != p.Fingerprint() || c.c.K.IsZero() {
		return nil, nil, ErrVerify
	}
	b, err := suite.SignBase(scope)
	if err != nil {
		return nil, nil, ErrVerify
	}
	q := b.ScalarMult(c.c.K)
	tr, err := proof.SignTranscript(p.p, msg, b, q)
	if err != nil {
		return nil, nil, ErrVerify
	}
	defer tr.Wipe()
	rel := proof.SignRelation(b, q)
	witness := []group.Scalar{c.c.K}
	defer func() {
		for i := range witness {
			witness[i].Wipe()
		}
	}()
	pr, err := proof.Prove(rel, witness, tr, rand.Reader)
	if err != nil {
		return nil, nil, ErrVerify
	}
	qb, err := q.Bytes()
	if err != nil {
		return nil, nil, ErrVerify
	}
	return qb[:], pr.Marshal(), nil
}

// VerifyP256 verifies a Schnorr-P256 signature under Q for the scope
// (SPEC 4.9). ErrVerify on any failure.
func VerifyP256(p *Params, scope, Q, msg, sig []byte) error {
	if p == nil || p.p == nil || len(scope) == 0 {
		return ErrVerify
	}
	b, err := suite.SignBase(scope)
	if err != nil {
		return ErrVerify
	}
	q, err := parseNonIdentityPoint(Q)
	if err != nil {
		return ErrVerify
	}
	pr, err := proof.UnmarshalProof(sig, 1)
	if err != nil {
		return ErrVerify
	}
	tr, err := proof.SignTranscript(p.p, msg, b, q)
	if err != nil {
		return ErrVerify
	}
	defer tr.Wipe()
	if err := proof.Verify(proof.SignRelation(b, q), pr, tr); err != nil {
		return ErrVerify
	}
	return nil
}
