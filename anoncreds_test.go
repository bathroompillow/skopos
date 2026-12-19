// File: anoncreds_test.go
package anoncreds_test

import (
	"bytes"
	"errors"
	"sync"
	"testing"

	"github.com/bathroompillow/anoncreds"
)

type memStore struct {
	mu sync.Mutex
	m  map[string]map[string][]byte
}

func (s *memStore) Reserve(account []byte, epoch uint16, cPrime []byte,
	compute func() ([]byte, error)) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = make(map[string]map[string][]byte)
	}
	acc := string(account)
	cp := string(cPrime)
	if m, ok := s.m[acc]; ok {
		if resp, ok := m[cp]; ok {
			return resp, nil
		}
		return nil, errors.New("different cPrime stored for account")
	}
	resp, err := compute()
	if err != nil {
		return nil, err
	}
	s.m[acc] = map[string][]byte{cp: resp}
	return resp, nil
}

func TestINV_API_1_Signatures(t *testing.T) {
	// Compile-time check: no exported function takes or returns a raw
	// element or scalar, and none takes a randomness argument
	// (INV-API-1, INV-RNG-3).
	var _ func() (*anoncreds.KeySet, error) = anoncreds.GenerateKeySet
	var _ func([]byte) (*anoncreds.KeySet, error) = anoncreds.LoadKeySet
	var _ func(*anoncreds.KeySet, uint16) (*anoncreds.Params, error) = (*anoncreds.KeySet).Params
	var _ func(*anoncreds.Params) ([]byte, *anoncreds.IssuanceState, error) = anoncreds.IssueRequest
	var _ func(*anoncreds.Params, *anoncreds.IssuanceState, []byte) (*anoncreds.Credential, error) = anoncreds.Unblind
	var _ func(*anoncreds.Params, *anoncreds.Credential, []byte, []byte) ([]byte, error) = anoncreds.Register
	var _ func(*anoncreds.KeySet, uint16, anoncreds.IssuanceStore) (*anoncreds.Issuer, error) = anoncreds.NewIssuer
	var _ func(*anoncreds.KeySet, uint16) (*anoncreds.Verifier, error) = anoncreds.NewVerifier
	var _ func(*anoncreds.Verifier, []byte, []byte, []byte) ([]byte, uint16, error) = (*anoncreds.Verifier).Verify
}

func setup(t *testing.T) (*anoncreds.KeySet, *anoncreds.Params, *anoncreds.Params) {
	t.Helper()
	ks, err := anoncreds.GenerateKeySet()
	if err != nil {
		t.Fatalf("GenerateKeySet: %v", err)
	}
	p0, err := ks.Params(0)
	if err != nil {
		t.Fatalf("Params: %v", err)
	}
	pins, err := anoncreds.NewPins(p0.Fingerprint())
	if err != nil {
		t.Fatalf("NewPins: %v", err)
	}
	enc := p0.Encode()
	p, err := anoncreds.LoadParams(enc[:], pins)
	if err != nil {
		t.Fatalf("LoadParams: %v", err)
	}
	return ks, p0, p
}

func TestHappyPath(t *testing.T) {
	ks, p0, p := setup(t)
	fp := p0.Fingerprint()

	req, state, err := anoncreds.IssueRequest(p)
	if err != nil {
		t.Fatalf("IssueRequest: %v", err)
	}
	issuer, err := anoncreds.NewIssuer(ks, 0, &memStore{})
	if err != nil {
		t.Fatalf("NewIssuer: %v", err)
	}
	resp, err := issuer.Issue([]byte("account-1"), req)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	cred, err := anoncreds.Unblind(p, state, resp)
	if err != nil {
		t.Fatalf("Unblind: %v", err)
	}
	if cred.Fingerprint() != fp {
		t.Fatal("credential fingerprint mismatch")
	}
	msg, err := anoncreds.Register(p, cred, []byte("scope"), []byte("ctx"))
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	verifier, err := anoncreds.NewVerifier(ks, 0)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	nym, epoch, err := verifier.Verify([]byte("scope"), []byte("ctx"), msg)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if len(nym) != 33 {
		t.Fatalf("nym length %d, want 33", len(nym))
	}
	if epoch != 0 {
		t.Fatalf("epoch %d, want 0", epoch)
	}
}

func TestPins(t *testing.T) {
	if _, err := anoncreds.NewPins(); err == nil {
		t.Fatal("0 pins accepted")
	}
	var fs [3]anoncreds.Fingerprint
	if _, err := anoncreds.NewPins(fs[0], fs[1], fs[2]); err == nil {
		t.Fatal("3 pins accepted")
	}
	p, err := anoncreds.NewPins(fs[0])
	if err != nil {
		t.Fatal(err)
	}
	if p.Len() != 1 {
		t.Fatalf("len %d, want 1", p.Len())
	}
	p, err = anoncreds.NewPins(fs[0], fs[0])
	if err != nil {
		t.Fatal(err)
	}
	if p.Len() != 1 {
		t.Fatalf("len %d after duplicate collapse, want 1", p.Len())
	}
	// Empty Pins refuses LoadParams (INV-PAR-8).
	ks, _ := anoncreds.GenerateKeySet()
	p0, _ := ks.Params(0)
	enc := p0.Encode()
	if _, err := anoncreds.LoadParams(enc[:], anoncreds.Pins{}); err == nil {
		t.Fatal("empty Pins accepted")
	}
}

func TestKeySetEncodeRoundTrip(t *testing.T) {
	ks, err := anoncreds.GenerateKeySet()
	if err != nil {
		t.Fatal(err)
	}
	enc := ks.Encode()
	if len(enc) != 130 {
		t.Fatalf("len %d, want 130", len(enc))
	}
	ks2, err := anoncreds.LoadKeySet(enc)
	if err != nil {
		t.Fatalf("LoadKeySet: %v", err)
	}
	p1, _ := ks.Params(0)
	p2, _ := ks2.Params(0)
	if p1.Fingerprint() != p2.Fingerprint() {
		t.Fatal("fingerprint mismatch after round trip")
	}
}

func TestVerifierRotation(t *testing.T) {
	ks, _, p := setup(t)
	req, state, _ := anoncreds.IssueRequest(p)
	issuer, _ := anoncreds.NewIssuer(ks, 0, &memStore{})
	resp, _ := issuer.Issue([]byte("a"), req)
	cred, _ := anoncreds.Unblind(p, state, resp)
	msg, _ := anoncreds.Register(p, cred, []byte("s"), []byte("c"))

	v, _ := anoncreds.NewVerifier(ks, 1)
	if err := v.AcceptPrevious(ks, 0); err != nil {
		t.Fatal(err)
	}
	nym, epoch, err := v.Verify([]byte("s"), []byte("c"), msg)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if epoch != 0 {
		t.Fatalf("epoch %d, want 0 (previous)", epoch)
	}
	if len(nym) != 33 {
		t.Fatal("bad nym length")
	}
	if err := v.AcceptPrevious(ks, 0); err == nil {
		t.Fatal("second AcceptPrevious accepted")
	}
}

func TestRegister_MismatchedFingerprint(t *testing.T) {
	ks, _, p := setup(t)
	req, state, _ := anoncreds.IssueRequest(p)
	issuer, _ := anoncreds.NewIssuer(ks, 0, &memStore{})
	resp, _ := issuer.Issue([]byte("a"), req)
	cred, _ := anoncreds.Unblind(p, state, resp)

	p1, _ := ks.Params(1)
	pins1, _ := anoncreds.NewPins(p1.Fingerprint())
	enc := p1.Encode()
	p1loaded, _ := anoncreds.LoadParams(enc[:], pins1)

	if _, err := anoncreds.Register(p1loaded, cred, []byte("s"), []byte("c")); err == nil {
		t.Fatal("register with wrong params accepted")
	}
}

func TestEmptyScopeOrContextRefused(t *testing.T) {
	ks, _, p := setup(t)
	req, state, _ := anoncreds.IssueRequest(p)
	issuer, _ := anoncreds.NewIssuer(ks, 0, &memStore{})
	resp, _ := issuer.Issue([]byte("a"), req)
	cred, _ := anoncreds.Unblind(p, state, resp)
	if _, err := anoncreds.Register(p, cred, nil, []byte("c")); err == nil {
		t.Fatal("nil scope accepted")
	}
	if _, err := anoncreds.Register(p, cred, []byte("s"), nil); err == nil {
		t.Fatal("nil ctx accepted")
	}
}

func TestStoreRefusesSecondCPrime(t *testing.T) {
	ks, _, p := setup(t)
	store := &memStore{}
	issuer, _ := anoncreds.NewIssuer(ks, 0, store)

	req1, _, _ := anoncreds.IssueRequest(p)
	resp1, err := issuer.Issue([]byte("a"), req1)
	if err != nil {
		t.Fatalf("first issue: %v", err)
	}

	req2, _, _ := anoncreds.IssueRequest(p)
	if _, err := issuer.Issue([]byte("a"), req2); err == nil {
		t.Fatal("second C' for same account accepted")
	}

	resp1b, err := issuer.Issue([]byte("a"), req1)
	if err != nil {
		t.Fatalf("retry same C': %v", err)
	}
	if !bytes.Equal(resp1, resp1b) {
		t.Fatal("retry returned different response for same C'")
	}
}

func TestErrVerify(t *testing.T) {
	// Every refusal is ErrVerify (INV-API-2). Sample several causes.
	if !errors.Is(anoncreds.ErrVerify, anoncreds.ErrVerify) {
		t.Fatal("ErrVerify not self")
	}
	if _, _, err := anoncreds.IssueRequest(nil); !errors.Is(err, anoncreds.ErrVerify) {
		t.Fatalf("IssueRequest(nil): %v, want ErrVerify", err)
	}
	if _, err := anoncreds.LoadKeySet(nil); !errors.Is(err, anoncreds.ErrVerify) {
		t.Fatalf("LoadKeySet(nil): %v, want ErrVerify", err)
	}
}

func TestCredentialEncodeRoundTrip(t *testing.T) {
	ks, _, p := setup(t)
	req, state, _ := anoncreds.IssueRequest(p)
	issuer, _ := anoncreds.NewIssuer(ks, 0, &memStore{})
	resp, _ := issuer.Issue([]byte("a"), req)
	cred, _ := anoncreds.Unblind(p, state, resp)

	enc := cred.Encode()
	if len(enc) != 130 {
		t.Fatalf("len %d, want 130", len(enc))
	}
	cred2, err := anoncreds.LoadCredential(enc)
	if err != nil {
		t.Fatalf("LoadCredential: %v", err)
	}
	if cred2.Fingerprint() != cred.Fingerprint() {
		t.Fatal("fingerprint mismatch after round trip")
	}
	// The round-tripped credential still registers and verifies.
	msg, err := anoncreds.Register(p, cred2, []byte("s"), []byte("c"))
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	v, _ := anoncreds.NewVerifier(ks, 0)
	if _, _, err := v.Verify([]byte("s"), []byte("c"), msg); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestLoadCredentialRefusesBadInput(t *testing.T) {
	ks, _, p := setup(t)
	req, state, _ := anoncreds.IssueRequest(p)
	issuer, _ := anoncreds.NewIssuer(ks, 0, &memStore{})
	resp, _ := issuer.Issue([]byte("a"), req)
	cred, _ := anoncreds.Unblind(p, state, resp)
	enc := cred.Encode()

	if _, err := anoncreds.LoadCredential(enc[:len(enc)-1]); err == nil {
		t.Fatal("short input accepted")
	}
	if _, err := anoncreds.LoadCredential(append(append([]byte(nil), enc...), 0)); err == nil {
		t.Fatal("long input accepted")
	}
	// Zero K (bytes 66..98).
	bad := append([]byte(nil), enc...)
	for i := 66; i < 98; i++ {
		bad[i] = 0
	}
	if _, err := anoncreds.LoadCredential(bad); err == nil {
		t.Fatal("zero K accepted")
	}
}
