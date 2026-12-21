// File: skopos_internal_test.go
package skopos

import (
	"testing"

	"github.com/bathroompillow/skopos/internal/group"
	"github.com/bathroompillow/skopos/internal/suite"
)

func TestEqDlogRoundTripInternal(t *testing.T) {
	ks, err := GenerateKeySet()
	if err != nil {
		t.Fatal(err)
	}
	p0, err := ks.Params(0)
	if err != nil {
		t.Fatal(err)
	}
	pins, err := NewPins(p0.Fingerprint())
	if err != nil {
		t.Fatal(err)
	}
	enc := p0.Encode()
	p, err := LoadParams(enc[:], pins)
	if err != nil {
		t.Fatal(err)
	}

	req, st, err := IssueRequest(p)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := NewIssuer(ks, 0, &noopStore{})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := issuer.Issue([]byte("acct"), req)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := Unblind(p, st, resp)
	if err != nil {
		t.Fatal(err)
	}

	k := cred.c.K
	B1 := group.Generator()
	P1 := B1.ScalarMult(k)
	h, err := suite.H()
	if err != nil {
		t.Fatal(err)
	}
	B2 := h
	P2 := B2.ScalarMult(k)
	b1b, _ := B1.Bytes()
	p1b, _ := P1.Bytes()
	b2b, _ := B2.Bytes()
	p2b, _ := P2.Bytes()
	domain := []byte("test-domain")

	proof, err := cred.ProveEqDlog(p, b1b[:], p1b[:], b2b[:], p2b[:], domain)
	if err != nil {
		t.Fatalf("ProveEqDlog: %v", err)
	}
	if len(proof) != 64 {
		t.Fatalf("proof length %d, want 64", len(proof))
	}
	if err := VerifyEqDlog(p, b1b[:], p1b[:], b2b[:], p2b[:], proof, domain); err != nil {
		t.Fatalf("VerifyEqDlog: %v", err)
	}

	// tampered domain
	if err := VerifyEqDlog(p, b1b[:], p1b[:], b2b[:], p2b[:], proof, []byte("other")); err == nil {
		t.Fatal("tampered domain accepted")
	}
	// tampered P1
	p1bad := B1.ScalarMult(k).Add(group.Generator())
	p1badB, _ := p1bad.Bytes()
	if err := VerifyEqDlog(p, b1b[:], p1badB[:], b2b[:], p2b[:], proof, domain); err == nil {
		t.Fatal("tampered P1 accepted")
	}

	// nym form
	scope := []byte("scope-A")
	proofNym, err := cred.ProveEqDlogNym(p, scope, b2b[:], p2b[:], domain)
	if err != nil {
		t.Fatalf("ProveEqDlogNym: %v", err)
	}
	T, err := suite.PseudonymBase(scope)
	if err != nil {
		t.Fatal(err)
	}
	nym := T.ScalarMult(k)
	nymB, _ := nym.Bytes()
	if err := VerifyEqDlogNym(p, scope, nymB[:], b2b[:], p2b[:], proofNym, domain); err != nil {
		t.Fatalf("VerifyEqDlogNym: %v", err)
	}
	// wrong nym
	T2, _ := suite.PseudonymBase([]byte("scope-B"))
	nym2 := T2.ScalarMult(k)
	nym2B, _ := nym2.Bytes()
	if err := VerifyEqDlogNym(p, scope, nym2B[:], b2b[:], p2b[:], proofNym, domain); err == nil {
		t.Fatal("wrong nym accepted")
	}
}

type noopStore struct{}

func (noopStore) Reserve(account []byte, epoch uint16, cPrime []byte,
	compute func() ([]byte, error)) ([]byte, error) {
	return compute()
}
