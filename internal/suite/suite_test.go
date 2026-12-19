// File: internal/suite/suite_test.go
package suite

import (
	"crypto/rand"
	"errors"
	"testing"

	"github.com/bathroompillow/anoncreds/internal/group"
)

func TestINV_GEN_1_HDerivation(t *testing.T) {
	h1, err := H()
	if err != nil {
		t.Fatalf("H: %v", err)
	}
	if h1.IsIdentity() {
		t.Fatal("H is identity")
	}
	h2, err := H()
	if err != nil {
		t.Fatalf("H: %v", err)
	}
	if !h1.Equal(h2) {
		t.Fatal("H not deterministic")
	}
	if h1.Equal(group.Generator()) {
		t.Fatal("H == G")
	}
}

func TestINV_KEY_1_GenerateNonzeroSecrets(t *testing.T) {
	for i := 0; i < 32; i++ {
		k, err := GenerateKeySet(rand.Reader)
		if err != nil {
			t.Fatalf("iter %d: %v", i, err)
		}
		if k.x0.IsZero() || k.x1.IsZero() {
			t.Fatalf("iter %d: zero secret", i)
		}
		if k.p0.IsIdentity() || k.p1.IsIdentity() {
			t.Fatalf("iter %d: identity public point", i)
		}
	}
}

func TestINV_KEY_2_LoadChecksPairing(t *testing.T) {
	k, err := GenerateKeySet(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKeySet(k.x0, k.x1, k.p0, k.p1); err != nil {
		t.Fatalf("valid load: %v", err)
	}
	if _, err := LoadKeySet(k.x0, k.x1, k.p1, k.p1); err == nil {
		t.Fatal("mismatched X0 accepted")
	}
	if _, err := LoadKeySet(k.x0, k.x1, k.p0, k.p0); err == nil {
		t.Fatal("mismatched X1 accepted")
	}
	if _, err := LoadKeySet(k.x0, k.x1, group.Identity(), k.p1); err == nil {
		t.Fatal("identity X0 accepted")
	}
	if _, err := LoadKeySet(group.Scalar{}, k.x1, k.p0, k.p1); err == nil {
		t.Fatal("zero x0 accepted")
	}
}

func TestINV_KEY_3_KeyRingBounds(t *testing.T) {
	k1, err := GenerateKeySet(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := GenerateKeySet(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k3, err := GenerateKeySet(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	r, err := NewKeyRing(k1)
	if err != nil {
		t.Fatal(err)
	}
	if r.Active() != k1 {
		t.Fatal("active not k1")
	}
	if r.Retired() != nil {
		t.Fatal("retired should be nil")
	}

	if err := r.Rotate(k2); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if r.Active() != k2 {
		t.Fatal("active not k2 after rotate")
	}
	if r.Retired() != k1 {
		t.Fatal("retired not k1 after rotate")
	}

	if err := r.Rotate(k3); err == nil {
		t.Fatal("second rotation accepted")
	}
	if r.Active() != k2 || r.Retired() != k1 {
		t.Fatal("refused rotate changed state")
	}

	r.DropRetired()
	if r.Retired() != nil {
		t.Fatal("retired not dropped")
	}
	if err := r.Rotate(k3); err != nil {
		t.Fatalf("rotate after drop: %v", err)
	}
}

func TestINV_PAR_4_ParamsBinding(t *testing.T) {
	k, err := GenerateKeySet(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p0, err := Params(k, 0)
	if err != nil {
		t.Fatal(err)
	}
	p1, err := Params(k, 1)
	if err != nil {
		t.Fatal(err)
	}
	if p0.Fingerprint() == p1.Fingerprint() {
		t.Fatal("epoch change did not change fingerprint")
	}
	p0b, err := Params(k, 0)
	if err != nil {
		t.Fatal(err)
	}
	if p0.Fingerprint() != p0b.Fingerprint() {
		t.Fatal("same inputs gave different fingerprint")
	}
	k2, err := GenerateKeySet(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p0c, err := Params(k2, 0)
	if err != nil {
		t.Fatal(err)
	}
	if p0.Fingerprint() == p0c.Fingerprint() {
		t.Fatal("different key set gave same fingerprint")
	}
}

func TestINV_SEC_3_Wipe(t *testing.T) {
	k, err := GenerateKeySet(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k.Wipe()
	if !k.x0.IsZero() || !k.x1.IsZero() {
		t.Fatal("wipe did not zero secrets")
	}
}

type failReader struct{}

func (failReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

func TestINV_RNG_2_GenerateKeySetFailsOnBadReader(t *testing.T) {
	if _, err := GenerateKeySet(failReader{}); err == nil {
		t.Fatal("expected error on failing reader")
	}
}

func TestINV_NYM_1_Deterministic(t *testing.T) {
	t1, err := PseudonymBase([]byte("scope-a"))
	if err != nil {
		t.Fatal(err)
	}
	t2, err := PseudonymBase([]byte("scope-a"))
	if err != nil {
		t.Fatal(err)
	}
	if !t1.Equal(t2) {
		t.Fatal("PseudonymBase not deterministic")
	}
}

func TestINV_NYM_1_DifferentScopes(t *testing.T) {
	t1, err := PseudonymBase([]byte("scope-a"))
	if err != nil {
		t.Fatal(err)
	}
	t2, err := PseudonymBase([]byte("scope-b"))
	if err != nil {
		t.Fatal(err)
	}
	if t1.Equal(t2) {
		t.Fatal("different scopes gave same T")
	}
}

func TestINV_NYM_5_EmptyScopeRefused(t *testing.T) {
	if _, err := PseudonymBase(nil); err == nil {
		t.Fatal("nil scope accepted")
	}
	if _, err := PseudonymBase([]byte{}); err == nil {
		t.Fatal("empty scope accepted")
	}
}

func TestINV_CTX_4_TagsDiffer(t *testing.T) {
	if HTag == PseudonymBaseTag {
		t.Fatal("H and pseudonym-base tags are equal")
	}
}
