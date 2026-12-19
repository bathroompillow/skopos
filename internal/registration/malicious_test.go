// File: internal/registration/malicious_test.go
package registration

import (
	"crypto/rand"
	"testing"

	"github.com/bathroompillow/anoncreds/internal/group"
	"github.com/bathroompillow/anoncreds/internal/issuance"
	"github.com/bathroompillow/anoncreds/internal/suite"
)

// M1: forged credential. Random (U, V) never issued by the server.
// ClientRegister succeeds (it does what it is told); the server
// recomputes Z from its own secrets and the proof does not verify.
func TestM1_RandomForgedCredential(t *testing.T) {
	k, err := suite.GenerateKeySet(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p, err := suite.Params(k, 0)
	if err != nil {
		t.Fatal(err)
	}

	a, err := group.RandomNonzeroScalar(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, err := group.RandomNonzeroScalar(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secretK, err := group.RandomNonzeroScalar(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cred := &issuance.Credential{
		U:  group.Generator().ScalarMult(a),
		V:  group.Generator().ScalarMult(b),
		K:  secretK,
		Fp: p.Fingerprint(),
	}
	scope, ctx := []byte("scope"), []byte("ctx")
	msg, err := ClientRegister(p, cred, scope, ctx, rand.Reader)
	if err != nil {
		t.Fatalf("ClientRegister: %v", err)
	}
	if _, err := ServerVerify(k, p, scope, ctx, msg); err == nil {
		t.Fatal("random forged credential accepted")
	}
}

// M1: U from one credential and V from another (same key set,
// possibly different secrets). The spliced pair does not satisfy
// V = (x0 + x1*k)*U for K = cred1.K, so the server's Z does not
// match the client's proof.
func TestM1_SplicedCredentialUV(t *testing.T) {
	k, err := suite.GenerateKeySet(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p, err := suite.Params(k, 0)
	if err != nil {
		t.Fatal(err)
	}
	cred1 := issueCredential(t, k, p)
	cred2 := issueCredential(t, k, p)
	if cred1.U.Equal(cred2.U) {
		t.Fatal("two issuances share U (defence: this test expects fresh U)")
	}
	spliced := &issuance.Credential{
		U:  cred1.U,
		V:  cred2.V,
		K:  cred1.K,
		Fp: p.Fingerprint(),
	}
	scope, ctx := []byte("scope"), []byte("ctx")
	msg, err := ClientRegister(p, spliced, scope, ctx, rand.Reader)
	if err != nil {
		t.Fatalf("ClientRegister: %v", err)
	}
	if _, err := ServerVerify(k, p, scope, ctx, msg); err == nil {
		t.Fatal("spliced credential accepted")
	}
}

// M1/M2: credential on k1 presented with a different K. The client
// builds a proof over the wrong K; the server recomputes Z from its
// own secrets and the proof fails. This is the "second pseudonym in a
// scope" attack: the holder tries to prove nym = k2*T for a k2 the
// server never issued on.
func TestM1_CredentialForDifferentK(t *testing.T) {
	k, err := suite.GenerateKeySet(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p, err := suite.Params(k, 0)
	if err != nil {
		t.Fatal(err)
	}
	cred := issueCredential(t, k, p)
	k2, err := group.RandomNonzeroScalar(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	forged := &issuance.Credential{
		U:  cred.U,
		V:  cred.V,
		K:  k2,
		Fp: p.Fingerprint(),
	}
	scope, ctx := []byte("scope"), []byte("ctx")
	msg, err := ClientRegister(p, forged, scope, ctx, rand.Reader)
	if err != nil {
		t.Fatalf("ClientRegister: %v", err)
	}
	if _, err := ServerVerify(k, p, scope, ctx, msg); err == nil {
		t.Fatal("credential with different K accepted")
	}
}

// M2: a valid message whose nym bytes are replaced with a point from
// another scope. The proof was over the original nym (which is a
// statement element in the challenge transcript); the server rejects.
func TestM2_MutatedNymBytes(t *testing.T) {
	k, err := suite.GenerateKeySet(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p, err := suite.Params(k, 0)
	if err != nil {
		t.Fatal(err)
	}
	cred := issueCredential(t, k, p)
	scope, ctx := []byte("scope-a"), []byte("ctx")
	msg, err := ClientRegister(p, cred, scope, ctx, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	T2, err := suite.PseudonymBase([]byte("scope-b"))
	if err != nil {
		t.Fatal(err)
	}
	nym2 := T2.ScalarMult(cred.K)
	nym2B, err := nym2.Bytes()
	if err != nil {
		t.Fatal(err)
	}

	bad := append([]byte(nil), msg...)
	copy(bad[4:37], nym2B[:])
	if _, err := ServerVerify(k, p, scope, ctx, bad); err == nil {
		t.Fatal("mutated nym accepted")
	}
}

// M4: credential with K = 0 (zero scalar). ClientRegister rejects
// before building a proof (an identity nym would result).
func TestM4_ZeroCredentialK(t *testing.T) {
	k, err := suite.GenerateKeySet(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p, err := suite.Params(k, 0)
	if err != nil {
		t.Fatal(err)
	}
	cred := issueCredential(t, k, p)
	zero := &issuance.Credential{
		U:  cred.U,
		V:  cred.V,
		K:  group.Scalar{}, // zero
		Fp: p.Fingerprint(),
	}
	if _, err := ClientRegister(p, zero, []byte("scope"), []byte("ctx"), rand.Reader); err == nil {
		t.Fatal("credential with zero K accepted")
	}
}

// M9: related secrets. Presenting k+1 or 2k instead of k must fail,
// for the same reason as TestM1_CredentialForDifferentK (the server's
// Z depends on the credentialed k and the proof depends on the
// prover's k; they do not match).
func TestM9_RelatedSecrets(t *testing.T) {
	k, err := suite.GenerateKeySet(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p, err := suite.Params(k, 0)
	if err != nil {
		t.Fatal(err)
	}
	cred := issueCredential(t, k, p)

	var oneBytes [32]byte
	oneBytes[31] = 1
	one, err := group.ScalarFromBytes(oneBytes[:])
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		K    group.Scalar
	}{
		{"k+1", cred.K.Add(one)},
		{"2k", cred.K.Add(cred.K)},
	}
	scope, ctx := []byte("scope"), []byte("ctx")
	for _, c := range cases {
		forged := &issuance.Credential{
			U:  cred.U,
			V:  cred.V,
			K:  c.K,
			Fp: p.Fingerprint(),
		}
		msg, err := ClientRegister(p, forged, scope, ctx, rand.Reader)
		if err != nil {
			t.Fatalf("%s: ClientRegister: %v", c.name, err)
		}
		if _, err := ServerVerify(k, p, scope, ctx, msg); err == nil {
			t.Fatalf("%s: accepted", c.name)
		}
	}
}

// M10 (server key safety) is structural: ServerVerify rejects invalid
// point bytes at group.PointFromBytes (INV-ENC-1, INV-ENC-2) before
// KeySet.ComputeZ is called, so no attacker-controlled point reaches
// a secret-key scalar multiplication. Concrete point-rejection cases
// are in TestINV_REG_MalformedMessageRefused and
// TestINV_REG_IdentityPointsRefused; no test here.
//
// M11 (one undifferentiated error) is in TestINV_REG_OneError.
//
// M8 (concurrent issuance) is about issuance, not registration:
// internal/issuance/malicious_test.go.
