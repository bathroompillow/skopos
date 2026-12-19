// File: internal/registration/registration_test.go
package registration

import (
	"crypto/rand"
	"errors"
	"io"
	"testing"

	//	"github.com/bathroompillow/anoncreds/internal/group"
	"github.com/bathroompillow/anoncreds/internal/issuance"
	"github.com/bathroompillow/anoncreds/internal/params"
	"github.com/bathroompillow/anoncreds/internal/suite"
	"github.com/bathroompillow/anoncreds/internal/wire"
)

func issueCredential(t *testing.T, k *suite.KeySet, p *params.Params) *issuance.Credential {
	t.Helper()
	msg, state, err := issuance.ClientRequest(p, rand.Reader)
	if err != nil {
		t.Fatalf("ClientRequest: %v", err)
	}
	resp, err := issuance.ServerResponse(k, p, msg, rand.Reader)
	if err != nil {
		t.Fatalf("ServerResponse: %v", err)
	}
	cred, err := issuance.ClientUnblind(p, state, resp, rand.Reader)
	if err != nil {
		t.Fatalf("ClientUnblind: %v", err)
	}
	return cred
}

func TestINV_REG_HonestFlow(t *testing.T) {
	k, err := suite.GenerateKeySet(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p, err := suite.Params(k, 0)
	if err != nil {
		t.Fatal(err)
	}
	cred := issueCredential(t, k, p)
	scope := []byte("test-channel")
	ctx := []byte("invite-42")
	msg, err := ClientRegister(p, cred, scope, ctx, rand.Reader)
	if err != nil {
		t.Fatalf("ClientRegister: %v", err)
	}
	if len(msg) != wire.SizeRegistration {
		t.Fatalf("len = %d, want %d", len(msg), wire.SizeRegistration)
	}
	nym, err := ServerVerify(k, p, scope, ctx, msg)
	if err != nil {
		t.Fatalf("ServerVerify: %v", err)
	}
	if len(nym) != 33 {
		t.Fatalf("nym length = %d, want 33", len(nym))
	}
	// nym = k*T where T = PseudonymBase(scope), verified directly.
	T, err := suite.PseudonymBase(scope)
	if err != nil {
		t.Fatal(err)
	}
	want, err := T.ScalarMult(cred.K).Bytes()
	if err != nil {
		t.Fatal(err)
	}
	for i := range nym {
		if nym[i] != want[i] {
			t.Fatalf("nym mismatch at byte %d", i)
		}
	}
}

func TestINV_REG_MismatchedScopeRefused(t *testing.T) {
	k, _ := suite.GenerateKeySet(rand.Reader)
	p, _ := suite.Params(k, 0)
	cred := issueCredential(t, k, p)
	msg, err := ClientRegister(p, cred, []byte("scope-a"), []byte("ctx"), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ServerVerify(k, p, []byte("scope-b"), []byte("ctx"), msg); err == nil {
		t.Fatal("mismatched scope accepted")
	}
}

func TestINV_REG_MismatchedContextRefused(t *testing.T) {
	k, _ := suite.GenerateKeySet(rand.Reader)
	p, _ := suite.Params(k, 0)
	cred := issueCredential(t, k, p)
	msg, err := ClientRegister(p, cred, []byte("scope"), []byte("ctx-a"), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ServerVerify(k, p, []byte("scope"), []byte("ctx-b"), msg); err == nil {
		t.Fatal("mismatched context accepted")
	}
}

func TestINV_REG_EmptyScopeOrContextRefused(t *testing.T) {
	k, _ := suite.GenerateKeySet(rand.Reader)
	p, _ := suite.Params(k, 0)
	cred := issueCredential(t, k, p)

	if _, err := ClientRegister(p, cred, nil, []byte("ctx"), rand.Reader); err == nil {
		t.Fatal("nil scope accepted by client")
	}
	if _, err := ClientRegister(p, cred, []byte("scope"), nil, rand.Reader); err == nil {
		t.Fatal("nil ctx accepted by client")
	}
	msg, _ := ClientRegister(p, cred, []byte("scope"), []byte("ctx"), rand.Reader)
	if _, err := ServerVerify(k, p, nil, []byte("ctx"), msg); err == nil {
		t.Fatal("nil scope accepted by server")
	}
	if _, err := ServerVerify(k, p, []byte("scope"), nil, msg); err == nil {
		t.Fatal("nil ctx accepted by server")
	}
}

func TestINV_REG_MalformedMessageRefused(t *testing.T) {
	k, _ := suite.GenerateKeySet(rand.Reader)
	p, _ := suite.Params(k, 0)
	cred := issueCredential(t, k, p)
	scope, ctx := []byte("scope"), []byte("ctx")
	msg, _ := ClientRegister(p, cred, scope, ctx, rand.Reader)

	cases := []struct {
		name string
		mut  func([]byte) []byte
	}{
		{"truncated", func(m []byte) []byte { return m[:len(m)-1] }},
		{"extended", func(m []byte) []byte { return append(append([]byte(nil), m...), 0) }},
		{"header-type", func(m []byte) []byte { c := append([]byte(nil), m...); c[0] = 0x51; return c }},
		{"header-suite", func(m []byte) []byte { c := append([]byte(nil), m...); c[1] = 0x02; return c }},
		{"header-version", func(m []byte) []byte { c := append([]byte(nil), m...); c[3] = 0x02; return c }},
		{"short-header", func(m []byte) []byte { return m[:3] }},
		{"empty", func(m []byte) []byte { return nil }},
		{"nym-byte", func(m []byte) []byte { c := append([]byte(nil), m...); c[5] ^= 0x01; return c }},
		{"ubar-byte", func(m []byte) []byte { c := append([]byte(nil), m...); c[38] ^= 0x01; return c }},
		{"cv-byte", func(m []byte) []byte { c := append([]byte(nil), m...); c[71] ^= 0x01; return c }},
		{"c1-byte", func(m []byte) []byte { c := append([]byte(nil), m...); c[104] ^= 0x01; return c }},
		{"proof-byte", func(m []byte) []byte { c := append([]byte(nil), m...); c[137] ^= 0x01; return c }},
	}
	for _, c := range cases {
		if _, err := ServerVerify(k, p, scope, ctx, c.mut(msg)); err == nil {
			t.Errorf("%s: accepted", c.name)
		}
	}
}

func TestINV_REG_IdentityPointsRefused(t *testing.T) {
	k, _ := suite.GenerateKeySet(rand.Reader)
	p, _ := suite.Params(k, 0)
	cred := issueCredential(t, k, p)
	scope, ctx := []byte("scope"), []byte("ctx")
	msg, _ := ClientRegister(p, cred, scope, ctx, rand.Reader)

	// Identity has no compressed form on P-256 (INV-ENC-1), so a
	// message field set to 33 zero bytes is rejected at point
	// decoding. The explicit Ubar/nym identity check in ServerVerify
	// is defence in depth.
	bad := append([]byte(nil), msg...)
	for i := 0; i < 33; i++ {
		bad[4+i] = 0 // nym = 33 zero bytes
	}
	if _, err := ServerVerify(k, p, scope, ctx, bad); err == nil {
		t.Fatal("zero-byte nym accepted")
	}
	bad = append([]byte(nil), msg...)
	for i := 0; i < 33; i++ {
		bad[37+i] = 0 // Ubar = 33 zero bytes
	}
	if _, err := ServerVerify(k, p, scope, ctx, bad); err == nil {
		t.Fatal("zero-byte Ubar accepted")
	}
}

func TestINV_REG_RepeatedPseudonymAtAppBoundary(t *testing.T) {
	// The library does not own the pseudonym store. Simulate an
	// application that atomically claims the returned pseudonym.
	k, _ := suite.GenerateKeySet(rand.Reader)
	p, _ := suite.Params(k, 0)
	cred := issueCredential(t, k, p)
	scope, ctx := []byte("scope"), []byte("ctx")

	seen := make(map[string]struct{})
	claim := func(nym []byte) bool {
		if _, ok := seen[string(nym)]; ok {
			return false
		}
		seen[string(nym)] = struct{}{}
		return true
	}

	for i := 0; i < 2; i++ {
		msg, err := ClientRegister(p, cred, scope, ctx, rand.Reader)
		if err != nil {
			t.Fatalf("iter %d: %v", i, err)
		}
		nym, err := ServerVerify(k, p, scope, ctx, msg)
		if err != nil {
			t.Fatalf("iter %d: ServerVerify: %v", i, err)
		}
		if !claim(nym) {
			// Expected on the second iteration: the pseudonym is
			// already claimed. The library itself did not reject —
			// the application did.
			if i == 0 {
				t.Fatal("first registration failed to claim")
			}
			return
		}
		if i == 1 {
			t.Fatal("second registration should have been rejected by the app")
		}
	}
}

func TestINV_REG_WrongCredentialRefused(t *testing.T) {
	k1, _ := suite.GenerateKeySet(rand.Reader)
	p1, _ := suite.Params(k1, 0)
	cred1 := issueCredential(t, k1, p1)

	k2, _ := suite.GenerateKeySet(rand.Reader)
	p2, _ := suite.Params(k2, 0)

	scope, ctx := []byte("scope"), []byte("ctx")
	msg, err := ClientRegister(p1, cred1, scope, ctx, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ServerVerify(k2, p2, scope, ctx, msg); err == nil {
		t.Fatal("cross-key-set registration accepted")
	}
}

func TestINV_REG_ParamsKeySetMismatchRefused(t *testing.T) {
	k1, _ := suite.GenerateKeySet(rand.Reader)
	p1, _ := suite.Params(k1, 0)
	cred := issueCredential(t, k1, p1)
	msg, _ := ClientRegister(p1, cred, []byte("scope"), []byte("ctx"), rand.Reader)

	k2, _ := suite.GenerateKeySet(rand.Reader)
	if _, err := ServerVerify(k2, p1, []byte("scope"), []byte("ctx"), msg); err == nil {
		t.Fatal("params from k1 accepted against k2")
	}
}

// TestINV_REG_OneError is a compile-time check that ServerVerify has
// the documented signature: (k, p, scope, ctx, msg) -> (nym, error).
// The error is ErrRegistration for every cause (INV-API-2).
func TestINV_REG_OneError(t *testing.T) {
	var _ func(*suite.KeySet, *params.Params, []byte, []byte, []byte) ([]byte, error) = ServerVerify
	k, _ := suite.GenerateKeySet(rand.Reader)
	p, _ := suite.Params(k, 0)
	cred := issueCredential(t, k, p)
	msg, _ := ClientRegister(p, cred, []byte("s"), []byte("c"), rand.Reader)

	// Try several refusal causes; each must return ErrRegistration.
	bad := append([]byte(nil), msg...)
	bad[0] = 0x00
	causes := [][]byte{
		bad,
		msg[:10],
		nil,
	}
	for i, m := range causes {
		_, err := ServerVerify(k, p, []byte("s"), []byte("c"), m)
		if !errors.Is(err, ErrRegistration) {
			t.Errorf("cause %d: err = %v, want ErrRegistration", i, err)
		}
	}
	_ = io.Discard
}
