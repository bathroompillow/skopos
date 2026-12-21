// File: internal/proof/relations.go

// The three relations of SPEC 2.10, checked on 2026-12-19 against [ORRU]
// (2026-03-27 revision). The CCS 2025 published text was not separately
// read. Each builder returns the Relation and a Transcript builder whose
// tag and statement absorption follow SPEC 3.2 and the order recorded in the
// proof package doc.

package proof

import (
	"github.com/bathroompillow/skopos/internal/group"
	"github.com/bathroompillow/skopos/internal/params"
	"github.com/bathroompillow/skopos/internal/transcript"
)

// IssuanceRequestRelation is the relation
//
//	C' = k·X1 + s·G
//
// with witnesses (k, s). Statement: X1, C'.
func IssuanceRequestRelation(X1, Cp group.Point) *Relation {
	return &Relation{
		NumWitnesses: 2,
		Equations: []Equation{
			{Image: Cp, Terms: []Term{
				{Witness: 0, Element: X1},
				{Witness: 1, Element: group.Generator()},
			}},
		},
	}
}

// IssuanceRequestTranscript builds the request transcript. D = H(relation,
// C'). No statement element is absorbed beyond the tag.
func IssuanceRequestTranscript(p *params.Params, Cp group.Point) (*transcript.Transcript, error) {
	b, err := Cp.Bytes()
	if err != nil {
		return nil, ErrVerify
	}
	return transcript.New(p, transcript.RelationIssuanceRequest, b[:])
}

// IssuanceResponseRelation is the relation
//
//	X0 = x0·H,  U' = u·G,  V' = x0·U' + u·C'
//
// with witnesses (x0, u). H is the suite's second generator.
func IssuanceResponseRelation(H, X0, Up, Vp, Cp group.Point) *Relation {
	return &Relation{
		NumWitnesses: 2,
		Equations: []Equation{
			{Image: X0, Terms: []Term{{Witness: 0, Element: H}}},
			{Image: Up, Terms: []Term{{Witness: 1, Element: group.Generator()}}},
			{Image: Vp, Terms: []Term{
				{Witness: 0, Element: Up},
				{Witness: 1, Element: Cp},
			}},
		},
	}
}

// IssuanceResponseTranscript builds the response transcript. D = H(relation,
// U', V', C'). No statement element is absorbed beyond the tag.
func IssuanceResponseTranscript(p *params.Params, Up, Vp, Cp group.Point) (*transcript.Transcript, error) {
	up, err := Up.Bytes()
	if err != nil {
		return nil, ErrVerify
	}
	vp, err := Vp.Bytes()
	if err != nil {
		return nil, ErrVerify
	}
	cp, err := Cp.Bytes()
	if err != nil {
		return nil, ErrVerify
	}
	return transcript.New(p, transcript.RelationIssuanceResponse, up[:], vp[:], cp[:])
}

// RegistrationRelation is the relation
//
//	nym = k·T,  C1 = k·U' + r1·G,  Z = r1·X1 - r'·H
//
// with witnesses (k, r1, r'). The third equation is stored as
// Z = r1·X1 + r'·(-H), so every coefficient is a positive witness.
func RegistrationRelation(H, X1, T, Up, C1, Z, Nym group.Point) *Relation {
	return &Relation{
		NumWitnesses: 3,
		Equations: []Equation{
			{Image: Nym, Terms: []Term{{Witness: 0, Element: T}}},
			{Image: C1, Terms: []Term{
				{Witness: 0, Element: Up},
				{Witness: 1, Element: group.Generator()},
			}},
			{Image: Z, Terms: []Term{
				{Witness: 1, Element: X1},
				{Witness: 2, Element: H.Neg()},
			}},
		},
	}
}

// RegistrationTranscript builds the registration transcript. D = H(relation,
// context, CV). The statement elements T, U', C1, Z, nym are absorbed in
// that order, then Prove/Verify absorb the commitments.
func RegistrationTranscript(p *params.Params, ctx []byte, CV, T, Up, C1, Z, Nym group.Point) (*transcript.Transcript, error) {
	cv, err := CV.Bytes()
	if err != nil {
		return nil, ErrVerify
	}
	t, err := transcript.New(p, transcript.RelationRegistration, ctx, cv[:])
	if err != nil {
		return nil, ErrVerify
	}
	for _, pt := range []group.Point{T, Up, C1, Z, Nym} {
		if err := t.AbsorbPoint(pt); err != nil {
			return nil, ErrVerify
		}
	}
	return t, nil
}

// EqDlogRelation is the relation
//
//	P1 = k·B1,  P2 = k·B2
//
// with witness (k). Statement: B1, P1, B2, P2. Generic: the caller
// chooses the bases and the points (SPEC 4.8).
func EqDlogRelation(B1, P1, B2, P2 group.Point) *Relation {
	return &Relation{
		NumWitnesses: 1,
		Equations: []Equation{
			{Image: P1, Terms: []Term{{Witness: 0, Element: B1}}},
			{Image: P2, Terms: []Term{{Witness: 0, Element: B2}}},
		},
	}
}

// EqDlogTranscript builds the eq-dlog transcript. D = H(relation,
// domain). The statement elements B1, P1, B2, P2 are absorbed in
// that order, then Prove/Verify absorb the commitments.
func EqDlogTranscript(p *params.Params, domain []byte, B1, P1, B2, P2 group.Point) (*transcript.Transcript, error) {
	t, err := transcript.New(p, transcript.RelationEqDlog, domain)
	if err != nil {
		return nil, ErrVerify
	}
	for _, pt := range []group.Point{B1, P1, B2, P2} {
		if err := t.AbsorbPoint(pt); err != nil {
			return nil, ErrVerify
		}
	}
	return t, nil
}

// SignRelation is the relation
//
//	Q = k·B
//
// with witness (k). Statement: B, Q. The message is the per-message
// field (SPEC 4.9).
func SignRelation(B, Q group.Point) *Relation {
	return &Relation{
		NumWitnesses: 1,
		Equations: []Equation{
			{Image: Q, Terms: []Term{{Witness: 0, Element: B}}},
		},
	}
}

// SignTranscript builds the sign transcript. D = H(relation, msg).
// The statement elements B, Q are absorbed in that order, then
// Prove/Verify absorb the commitments.
func SignTranscript(p *params.Params, msg []byte, B, Q group.Point) (*transcript.Transcript, error) {
	t, err := transcript.New(p, transcript.RelationSign, msg)
	if err != nil {
		return nil, ErrVerify
	}
	for _, pt := range []group.Point{B, Q} {
		if err := t.AbsorbPoint(pt); err != nil {
			return nil, ErrVerify
		}
	}
	return t, nil
}
