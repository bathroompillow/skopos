// File: internal/proof/proof.go

// Package proof implements compact Fiat-Shamir sigma proofs for linear
// relations over P-256 (draft-irtf-cfrg-sigma-protocols-03, section 5).
//
// A Relation is a list of equations of the form Y_i = Σ_j w_j · X_{i,j},
// where w_j are witness scalars (by index) and X_{i,j}, Y_i are group
// elements. The prover commits to each equation (A_i = Σ_j r_j · X_{i,j}),
// absorbs the commitments into the transcript, squeezes the challenge and
// answers s_j = r_j + c · w_j. The verifier recomputes every A_i from the
// responses and the challenge and re-derives the challenge (INV-ZK-5).
//
// The proof is the compact flavor: challenge || responses, each a 32-byte
// big-endian scalar. The transcript (tag and statement elements) is built by
// the caller; Prove and Verify absorb the commitments themselves in equation
// order, so absorption and computation cannot drift apart (INV-ZK-10).
package proof

import (
	"errors"
	"io"

	"github.com/bathroompillow/skopos/internal/group"
	"github.com/bathroompillow/skopos/internal/transcript"
)

// ErrVerify is the single error returned for any proof that does not
// verify (INV-API-2). Causes are not distinguished.
var ErrVerify = errors.New("proof: verification failed")

// Term is one term of an equation: the witness at index Witness times
// Element. A negative witness is represented by negating Element (X.Neg()),
// so every Term has a positive coefficient.
type Term struct {
	Witness int
	Element group.Point
}

// Equation is Y = Σ Terms.
type Equation struct {
	Image group.Point
	Terms []Term
}

// Relation is a linear system over NumWitnesses witness scalars.
type Relation struct {
	NumWitnesses int
	Equations    []Equation
}

// valid checks INV-ZK-8: no identity image, no identity column, and every
// witness index in range. The generator and H are never the identity for a
// well-formed relation.
func (rel *Relation) valid() bool {
	if rel == nil || rel.NumWitnesses <= 0 || len(rel.Equations) == 0 {
		return false
	}
	for _, eq := range rel.Equations {
		if eq.Image.IsIdentity() {
			return false
		}
		for _, term := range eq.Terms {
			if term.Witness < 0 || term.Witness >= rel.NumWitnesses {
				return false
			}
			if term.Element.IsIdentity() {
				return false
			}
		}
	}
	return true
}

// Proof is a compact sigma proof: the challenge and one response per
// witness.
type Proof struct {
	Challenge group.Scalar
	Responses []group.Scalar
}

// Marshal encodes the proof as challenge || responses, each a 32-byte
// big-endian scalar.
func (p *Proof) Marshal() []byte {
	out := make([]byte, 0, group.ScalarSize*(1+len(p.Responses)))
	c := p.Challenge.Bytes()
	out = append(out, c[:]...)
	for _, s := range p.Responses {
		b := s.Bytes()
		out = append(out, b[:]...)
	}
	return out
}

// UnmarshalProof parses a compact proof with nw responses. Any length or
// scalar outside the canonical encoding is ErrVerify.
func UnmarshalProof(b []byte, nw int) (*Proof, error) {
	if nw <= 0 || len(b) != group.ScalarSize*(1+nw) {
		return nil, ErrVerify
	}
	c, err := group.ScalarFromBytes(b[:group.ScalarSize])
	if err != nil {
		return nil, ErrVerify
	}
	p := &Proof{Challenge: c, Responses: make([]group.Scalar, nw)}
	for i := range p.Responses {
		s, err := group.ScalarFromBytes(b[group.ScalarSize*(i+1) : group.ScalarSize*(i+2)])
		if err != nil {
			return nil, ErrVerify
		}
		p.Responses[i] = s
	}
	return p, nil
}

// Prove computes a compact proof of knowledge for rel with witness w. The
// transcript t must have the tag and the statement elements absorbed; Prove
// absorbs the commitments A_1..A_m and squeezes the challenge. Fresh nonces
// come from rng (INV-ZK-6).
func Prove(rel *Relation, w []group.Scalar, t *transcript.Transcript, rng io.Reader) (*Proof, error) {
	if !rel.valid() || len(w) != rel.NumWitnesses || t == nil {
		return nil, ErrVerify
	}
	r := make([]group.Scalar, rel.NumWitnesses)
	defer func() {
		for i := range r {
			r[i].Wipe()
		}
	}()
	for i := range r {
		var err error
		r[i], err = group.RandomScalar(rng)
		if err != nil {
			return nil, ErrVerify
		}
	}
	for _, eq := range rel.Equations {
		A := group.Identity()
		for _, term := range eq.Terms {
			A = A.Add(term.Element.ScalarMult(r[term.Witness]))
		}
		if err := t.AbsorbPoint(A); err != nil {
			return nil, ErrVerify // identity first move, INV-ZK-8
		}
	}
	c, err := t.Challenge()
	if err != nil {
		return nil, ErrVerify
	}
	responses := make([]group.Scalar, rel.NumWitnesses)
	for i := range responses {
		responses[i] = r[i].Add(c.Mul(w[i]))
	}
	for i := range r {
		r[i].Wipe()
	}
	return &Proof{Challenge: c, Responses: responses}, nil
}

// Verify checks a compact proof for rel. The transcript t must have the tag
// and the statement elements absorbed; Verify absorbs the recomputed
// commitments in equation order and checks the challenge. Any failure is
// ErrVerify.
func Verify(rel *Relation, p *Proof, t *transcript.Transcript) error {
	if !rel.valid() || p == nil || len(p.Responses) != rel.NumWitnesses || t == nil {
		return ErrVerify
	}
	for _, eq := range rel.Equations {
		A := group.Identity()
		for _, term := range eq.Terms {
			A = A.Add(term.Element.ScalarMult(p.Responses[term.Witness]))
		}
		A = A.Sub(eq.Image.ScalarMult(p.Challenge))
		if err := t.AbsorbPoint(A); err != nil {
			return ErrVerify // identity recomputed commitment, INV-ZK-8
		}
	}
	c, err := t.Challenge()
	if err != nil {
		return ErrVerify
	}
	if !c.Equal(p.Challenge) {
		return ErrVerify
	}
	return nil
}
