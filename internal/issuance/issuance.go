// File: internal/issuance/issuance.go

// Package issuance is the client and server halves of one-round
// credential issuance (SPEC 2.5; INV-ISS-1..4, INV-ISS-6).
//
// Request is one framed 133-byte message; response is one framed
// 166-byte message. No server-side session state exists between them
// (INV-ISS-1). The server samples u fresh for every response
// (INV-ISS-6); the client samples k fresh (INV-EPO-1) and refuses to
// reuse it.
package issuance

import (
	"errors"
	"io"

	"github.com/bathroompillow/skopos/internal/group"
	"github.com/bathroompillow/skopos/internal/params"
	"github.com/bathroompillow/skopos/internal/proof"
	"github.com/bathroompillow/skopos/internal/suite"
	"github.com/bathroompillow/skopos/internal/wire"
)

// ErrIssuance is returned for every refusal: malformed message,
// invalid proof, wrong fingerprint, or bad randomness. One
// undifferentiated outcome, as INV-API-2 requires.
var ErrIssuance = errors.New("issuance: refused")

// RequestState carries the client's secrets during one issuance:
// k (the credential secret, sampled fresh by ClientRequest, not
// supplier-chosen; INV-EPO-1) and s (the blinding scalar). The
// fingerprint of the parameters the request was made under is stored
// so unblinding under other params fails (INV-PAR-4).
type RequestState struct {
	k        group.Scalar
	s        group.Scalar
	fp       params.Fingerprint
	consumed bool
}

// Credential is the pair (U, V) from one issuance, together with the
// secret k it binds and the parameter fingerprint it was issued under
// (INV-PAR-4, INV-EPO-2).
type Credential struct {
	U  group.Point
	V  group.Point
	K  group.Scalar
	Fp params.Fingerprint
}

// ClientRequest samples k and s from r (both nonzero; INV-RNG-1,
// INV-ISS-6), builds C' = k*X1 + s*G and PK{(k, s): C' = k*X1 + s*G}
// (SPEC 2.5), and returns the framed 133-byte request message and the
// client state.
func ClientRequest(p *params.Params, r io.Reader) ([]byte, *RequestState, error) {
	if !p.Valid() {
		return nil, nil, ErrIssuance
	}
	k, err := group.RandomNonzeroScalar(r)
	if err != nil {
		return nil, nil, ErrIssuance
	}
	s, err := group.RandomScalar(r)
	if err != nil {
		k.Wipe()
		return nil, nil, ErrIssuance
	}
	witness := []group.Scalar{k, s}
	defer func() {
		k.Wipe()
		s.Wipe()
		for i := range witness {
			witness[i].Wipe()
		}
	}()
	X1 := p.X1()
	Cp := X1.ScalarMult(k).Add(group.Generator().ScalarMult(s))
	rel := proof.IssuanceRequestRelation(X1, Cp)
	tr, err := proof.IssuanceRequestTranscript(p, Cp)
	if err != nil {
		return nil, nil, ErrIssuance
	}
	defer tr.Wipe()
	pr, err := proof.Prove(rel, witness, tr, r)
	if err != nil {
		return nil, nil, ErrIssuance
	}
	cpBytes, err := Cp.Bytes()
	if err != nil {
		return nil, nil, ErrIssuance
	}
	prBytes := pr.Marshal()
	payload := make([]byte, 0, len(cpBytes)+len(prBytes))
	payload = append(payload, cpBytes[:]...)
	payload = append(payload, prBytes...)
	framed, err := wire.Frame(wire.TypeIssuanceRequest, payload)
	if err != nil {
		return nil, nil, ErrIssuance
	}
	return framed, &RequestState{k: k, s: s, fp: p.Fingerprint()}, nil
}

// ServerResponse parses and verifies a client request (INV-ISS-2),
// samples u fresh (INV-ISS-6), computes U' = u*G, V' = x0*U' + u*C'
// and PK{(x0, u)} via suite.KeySet.IssueResponse, and returns the
// framed 166-byte response message.
func ServerResponse(k *suite.KeySet, p *params.Params, requestMsg []byte, r io.Reader) ([]byte, error) {
	if k == nil || !p.Valid() {
		return nil, ErrIssuance
	}
	payload, err := wire.Unframe(wire.TypeIssuanceRequest, requestMsg)
	if err != nil {
		return nil, ErrIssuance
	}
	Cp, err := group.PointFromBytes(payload[:33])
	if err != nil {
		return nil, ErrIssuance
	}
	pr, err := proof.UnmarshalProof(payload[33:], 2)
	if err != nil {
		return nil, ErrIssuance
	}
	rel := proof.IssuanceRequestRelation(p.X1(), Cp)
	tr, err := proof.IssuanceRequestTranscript(p, Cp)
	if err != nil {
		return nil, ErrIssuance
	}
	defer tr.Wipe()
	if err := proof.Verify(rel, pr, tr); err != nil {
		return nil, ErrIssuance
	}
	u, err := group.RandomNonzeroScalar(r)
	if err != nil {
		return nil, ErrIssuance
	}
	defer u.Wipe()
	Up, Vp, respPr, err := k.IssueResponse(p, Cp, u, r)
	if err != nil {
		return nil, ErrIssuance
	}
	upB, err := Up.Bytes()
	if err != nil {
		return nil, ErrIssuance
	}
	vpB, err := Vp.Bytes()
	if err != nil {
		return nil, ErrIssuance
	}
	respPrBytes := respPr.Marshal()
	payloadOut := make([]byte, 0, len(upB)+len(vpB)+len(respPrBytes))
	payloadOut = append(payloadOut, upB[:]...)
	payloadOut = append(payloadOut, vpB[:]...)
	payloadOut = append(payloadOut, respPrBytes...)
	framed, err := wire.Frame(wire.TypeIssuanceResponse, payloadOut)
	if err != nil {
		return nil, ErrIssuance
	}
	return framed, nil
}

// ClientUnblind parses the response, refuses U' = identity
// (INV-ISS-3), checks that state's parameter fingerprint matches p
// (INV-PAR-4), verifies the response proof, and unblinds to (U, V)
// with a fresh r (INV-ISS-1).
func ClientUnblind(p *params.Params, state *RequestState, responseMsg []byte, r io.Reader) (*Credential, error) {
	if !p.Valid() || state == nil || state.fp != p.Fingerprint() || state.consumed {
		return nil, ErrIssuance
	}
	if state.k.IsZero() {
		return nil, ErrIssuance // state already consumed
	}
	defer func() {
		state.k.Wipe()
		state.s.Wipe()
	}()
	payload, err := wire.Unframe(wire.TypeIssuanceResponse, responseMsg)
	if err != nil {
		return nil, ErrIssuance
	}
	Up, err := group.PointFromBytes(payload[:33])
	if err != nil {
		return nil, ErrIssuance
	}
	if Up.IsIdentity() {
		return nil, ErrIssuance
	}
	Vp, err := group.PointFromBytes(payload[33:66])
	if err != nil {
		return nil, ErrIssuance
	}
	pr, err := proof.UnmarshalProof(payload[66:], 2)
	if err != nil {
		return nil, ErrIssuance
	}
	h, err := suite.H()
	if err != nil {
		return nil, ErrIssuance
	}
	Cp := p.X1().ScalarMult(state.k).Add(group.Generator().ScalarMult(state.s))
	rel := proof.IssuanceResponseRelation(h, p.X0(), Up, Vp, Cp)
	tr, err := proof.IssuanceResponseTranscript(p, Up, Vp, Cp)
	if err != nil {
		return nil, ErrIssuance
	}
	defer tr.Wipe()
	if err := proof.Verify(rel, pr, tr); err != nil {
		return nil, ErrIssuance
	}
	blind, err := group.RandomNonzeroScalar(r)
	if err != nil {
		return nil, ErrIssuance
	}
	defer blind.Wipe()
	U := Up.ScalarMult(blind)
	V := Vp.Sub(Up.ScalarMult(state.s)).ScalarMult(blind)
	cred := &Credential{U: U, V: V, K: state.k, Fp: p.Fingerprint()}
	state.k.Wipe()
	state.s.Wipe()
	state.consumed = true
	return cred, nil
}

// StateSize is the size of the encoded RequestState:
// k(32) || s(32) || fp(32).
const StateSize = 96

// Encode returns the 96-byte persisted form of the issuance state.
// It refuses a nil or consumed state: after a successful Unblind the
// secrets are wiped and must not be re-emitted. Contains secret
// material (k is the credential secret, s the issuance blind); it is
// for the client's own storage, not for transmission.
func (st *RequestState) Encode() ([]byte, error) {
	if st == nil || st.consumed || st.k.IsZero() {
		return nil, ErrIssuance
	}
	out := make([]byte, 0, StateSize)
	kb := st.k.Bytes()
	sb := st.s.Bytes()
	out = append(out, kb[:]...)
	out = append(out, sb[:]...)
	out = append(out, st.fp[:]...)
	return out, nil
}

// LoadState decodes the 96-byte form. It refuses a wrong length and
// a zero k; s may be zero (uniform since 0.2.1). The loaded state is
// not consumed; ClientUnblind refuses it under parameters whose
// fingerprint differs (INV-PAR-4).
func LoadState(b []byte) (*RequestState, error) {
	if len(b) != StateSize {
		return nil, ErrIssuance
	}
	k, err := group.ScalarFromBytes(b[0:32])
	if err != nil || k.IsZero() {
		return nil, ErrIssuance
	}
	s, err := group.ScalarFromBytes(b[32:64])
	if err != nil {
		return nil, ErrIssuance
	}
	var fp params.Fingerprint
	copy(fp[:], b[64:96])
	return &RequestState{k: k, s: s, fp: fp}, nil
}
