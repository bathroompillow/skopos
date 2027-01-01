// File: skopos_test.go
package skopos_test

import (
	"bytes"
	"errors"
	"sync"
	"testing"

	"github.com/bathroompillow/skopos"
	"github.com/bathroompillow/skopos/internal/group"
	"github.com/bathroompillow/skopos/internal/suite"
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
	var _ func() (*skopos.KeySet, error) = skopos.GenerateKeySet
	var _ func([]byte) (*skopos.KeySet, error) = skopos.LoadKeySet
	var _ func(*skopos.KeySet, uint16) (*skopos.Params, error) = (*skopos.KeySet).Params
	var _ func(*skopos.Params) ([]byte, *skopos.IssuanceState, error) = skopos.IssueRequest
	var _ func(*skopos.Params, *skopos.IssuanceState, []byte) (*skopos.Credential, error) = skopos.Unblind
	var _ func(*skopos.Params, *skopos.Credential, []byte, []byte) ([]byte, error) = skopos.Register
	var _ func(*skopos.KeySet, uint16, skopos.IssuanceStore) (*skopos.Issuer, error) = skopos.NewIssuer
	var _ func(*skopos.KeySet, uint16, *skopos.KeySet) (*skopos.Verifier, error) = skopos.NewVerifier
	var _ func(*skopos.Verifier, []byte, []byte, []byte) ([]byte, uint16, error) = (*skopos.Verifier).Verify
}

func setup(t *testing.T) (*skopos.KeySet, *skopos.Params, *skopos.Params) {
	t.Helper()
	ks, err := skopos.GenerateKeySet()
	if err != nil {
		t.Fatalf("GenerateKeySet: %v", err)
	}
	p0, err := ks.Params(0)
	if err != nil {
		t.Fatalf("Params: %v", err)
	}
	pins, err := skopos.NewPins(p0.Fingerprint())
	if err != nil {
		t.Fatalf("NewPins: %v", err)
	}
	enc := p0.Encode()
	p, err := skopos.LoadParams(enc[:], pins)
	if err != nil {
		t.Fatalf("LoadParams: %v", err)
	}
	return ks, p0, p
}

func TestHappyPath(t *testing.T) {
	ks, p0, p := setup(t)
	fp := p0.Fingerprint()

	req, state, err := skopos.IssueRequest(p)
	if err != nil {
		t.Fatalf("IssueRequest: %v", err)
	}
	issuer, err := skopos.NewIssuer(ks, 0, &memStore{})
	if err != nil {
		t.Fatalf("NewIssuer: %v", err)
	}
	resp, err := issuer.Issue([]byte("account-1"), req)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	cred, err := skopos.Unblind(p, state, resp)
	if err != nil {
		t.Fatalf("Unblind: %v", err)
	}
	if cred.Fingerprint() != fp {
		t.Fatal("credential fingerprint mismatch")
	}
	msg, err := skopos.Register(p, cred, []byte("scope"), []byte("ctx"))
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	verifier, err := skopos.NewVerifier(ks, 0, nil)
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
	if _, err := skopos.NewPins(); err == nil {
		t.Fatal("0 pins accepted")
	}
	var fs [3]skopos.Fingerprint
	if _, err := skopos.NewPins(fs[0], fs[1], fs[2]); err == nil {
		t.Fatal("3 pins accepted")
	}
	p, err := skopos.NewPins(fs[0])
	if err != nil {
		t.Fatal(err)
	}
	if p.Len() != 1 {
		t.Fatalf("len %d, want 1", p.Len())
	}
	p, err = skopos.NewPins(fs[0], fs[0])
	if err != nil {
		t.Fatal(err)
	}
	if p.Len() != 1 {
		t.Fatalf("len %d after duplicate collapse, want 1", p.Len())
	}
	// Empty Pins refuses LoadParams (INV-PAR-8).
	ks, _ := skopos.GenerateKeySet()
	p0, _ := ks.Params(0)
	enc := p0.Encode()
	if _, err := skopos.LoadParams(enc[:], skopos.Pins{}); err == nil {
		t.Fatal("empty Pins accepted")
	}
}

func TestKeySetEncodeRoundTrip(t *testing.T) {
	ks, err := skopos.GenerateKeySet()
	if err != nil {
		t.Fatal(err)
	}
	enc := ks.Encode()
	if len(enc) != 130 {
		t.Fatalf("len %d, want 130", len(enc))
	}
	ks2, err := skopos.LoadKeySet(enc)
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
	req, state, _ := skopos.IssueRequest(p)
	issuer, _ := skopos.NewIssuer(ks, 0, &memStore{})
	resp, _ := issuer.Issue([]byte("a"), req)
	cred, _ := skopos.Unblind(p, state, resp)
	msg, _ := skopos.Register(p, cred, []byte("s"), []byte("c"))

	v, err := skopos.NewVerifier(ks, 1, ks) // current epoch 1, previous epoch 0
	if err != nil {
		t.Fatal(err)
	}
	nym, epoch, err := v.Verify([]byte("s"), []byte("c"), msg)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if epoch != 0 {
		// verified under the previous epoch
		t.Fatalf("epoch %d, want 0 (previous)", epoch)
	}
	if _, err := skopos.NewVerifier(ks, 0, ks); err == nil {
		t.Fatal("previous set at epoch 0")
	}
	if len(nym) != 33 {
		t.Fatal("bad nym length")
	}
	// No previous key set at epoch 0 is refused.
	if _, err := skopos.NewVerifier(ks, 0, ks); err == nil {
		t.Fatal("previous set at epoch 0 accepted")
	}
}

func TestRegister_MismatchedFingerprint(t *testing.T) {
	ks, _, p := setup(t)
	req, state, _ := skopos.IssueRequest(p)
	issuer, _ := skopos.NewIssuer(ks, 0, &memStore{})
	resp, _ := issuer.Issue([]byte("a"), req)
	cred, _ := skopos.Unblind(p, state, resp)

	p1, _ := ks.Params(1)
	pins1, _ := skopos.NewPins(p1.Fingerprint())
	enc := p1.Encode()
	p1loaded, _ := skopos.LoadParams(enc[:], pins1)

	if _, err := skopos.Register(p1loaded, cred, []byte("s"), []byte("c")); err == nil {
		t.Fatal("register with wrong params accepted")
	}
}

func TestEmptyScopeOrContextRefused(t *testing.T) {
	ks, _, p := setup(t)
	req, state, _ := skopos.IssueRequest(p)
	issuer, _ := skopos.NewIssuer(ks, 0, &memStore{})
	resp, _ := issuer.Issue([]byte("a"), req)
	cred, _ := skopos.Unblind(p, state, resp)
	if _, err := skopos.Register(p, cred, nil, []byte("c")); err == nil {
		t.Fatal("nil scope accepted")
	}
	if _, err := skopos.Register(p, cred, []byte("s"), nil); err == nil {
		t.Fatal("nil ctx accepted")
	}
}

func TestStoreRefusesSecondCPrime(t *testing.T) {
	ks, _, p := setup(t)
	store := &memStore{}
	issuer, _ := skopos.NewIssuer(ks, 0, store)

	req1, _, _ := skopos.IssueRequest(p)
	resp1, err := issuer.Issue([]byte("a"), req1)
	if err != nil {
		t.Fatalf("first issue: %v", err)
	}

	req2, _, _ := skopos.IssueRequest(p)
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
	if !errors.Is(skopos.ErrVerify, skopos.ErrVerify) {
		t.Fatal("ErrVerify not self")
	}
	if _, _, err := skopos.IssueRequest(nil); !errors.Is(err, skopos.ErrVerify) {
		t.Fatalf("IssueRequest(nil): %v, want ErrVerify", err)
	}
	if _, err := skopos.LoadKeySet(nil); !errors.Is(err, skopos.ErrVerify) {
		t.Fatalf("LoadKeySet(nil): %v, want ErrVerify", err)
	}
}

func TestCredentialEncodeRoundTrip(t *testing.T) {
	ks, _, p := setup(t)
	req, state, _ := skopos.IssueRequest(p)
	issuer, _ := skopos.NewIssuer(ks, 0, &memStore{})
	resp, _ := issuer.Issue([]byte("a"), req)
	cred, _ := skopos.Unblind(p, state, resp)

	enc := cred.Encode()
	if len(enc) != 130 {
		t.Fatalf("len %d, want 130", len(enc))
	}
	cred2, err := skopos.LoadCredential(enc)
	if err != nil {
		t.Fatalf("LoadCredential: %v", err)
	}
	if cred2.Fingerprint() != cred.Fingerprint() {
		t.Fatal("fingerprint mismatch after round trip")
	}
	// The round-tripped credential still registers and verifies.
	msg, err := skopos.Register(p, cred2, []byte("s"), []byte("c"))
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	v, _ := skopos.NewVerifier(ks, 0, nil)
	if _, _, err := v.Verify([]byte("s"), []byte("c"), msg); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestLoadCredentialRefusesBadInput(t *testing.T) {
	ks, _, p := setup(t)
	req, state, _ := skopos.IssueRequest(p)
	issuer, _ := skopos.NewIssuer(ks, 0, &memStore{})
	resp, _ := issuer.Issue([]byte("a"), req)
	cred, _ := skopos.Unblind(p, state, resp)
	enc := cred.Encode()

	if _, err := skopos.LoadCredential(enc[:len(enc)-1]); err == nil {
		t.Fatal("short input accepted")
	}
	if _, err := skopos.LoadCredential(append(append([]byte(nil), enc...), 0)); err == nil {
		t.Fatal("long input accepted")
	}
	// Zero K (bytes 66..98).
	bad := append([]byte(nil), enc...)
	for i := 66; i < 98; i++ {
		bad[i] = 0
	}
	if _, err := skopos.LoadCredential(bad); err == nil {
		t.Fatal("zero K accepted")
	}
}

// INV-NYM-4: same (k, scope) always gives the same pseudonym; same k
// with different scopes gives different ones. Tested at the public API.
func TestINV_NYM_4_PseudonymDeterminism(t *testing.T) {
	ks, _, p := setup(t)
	req, state, _ := skopos.IssueRequest(p)
	issuer, _ := skopos.NewIssuer(ks, 0, &memStore{})
	resp, _ := issuer.Issue([]byte("acct"), req)
	cred, _ := skopos.Unblind(p, state, resp)

	v, _ := skopos.NewVerifier(ks, 0, nil)
	scopeA, scopeB := []byte("scope-A"), []byte("scope-B")

	// Same credential, same scope, two registrations with different
	// contexts (the context only binds the proof; the pseudonym is
	// unchanged).
	m1, _ := skopos.Register(p, cred, scopeA, []byte("ctx-1"))
	m2, _ := skopos.Register(p, cred, scopeA, []byte("ctx-2"))
	nym1, _, err := v.Verify(scopeA, []byte("ctx-1"), m1)
	if err != nil {
		t.Fatalf("verify m1: %v", err)
	}
	nym2, _, err := v.Verify(scopeA, []byte("ctx-2"), m2)
	if err != nil {
		t.Fatalf("verify m2: %v", err)
	}
	if !bytes.Equal(nym1, nym2) {
		t.Fatal("same credential and scope gave different pseudonyms")
	}

	// Different scope: different pseudonym.
	m3, _ := skopos.Register(p, cred, scopeB, []byte("ctx-1"))
	nym3, _, err := v.Verify(scopeB, []byte("ctx-1"), m3)
	if err != nil {
		t.Fatalf("verify m3: %v", err)
	}
	if bytes.Equal(nym1, nym3) {
		t.Fatal("different scopes gave the same pseudonym")
	}
}

// TestEqDlogRoundTripPublicAPI does a full round trip through the
// public API: issue, prove eq-dlog over two bases (G and H), verify;
// then prove the nym binding via ProveEqDlogNym / VerifyEqDlogNym.
// Vectors are in internal/proof/relations_test.go.
func TestEqDlogRoundTripPublicAPI(t *testing.T) {
	ks, _, p := setup(t)

	req, st, err := skopos.IssueRequest(p)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := skopos.NewIssuer(ks, 0, &memStore{})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := issuer.Issue([]byte("acct"), req)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := skopos.Unblind(p, st, resp)
	if err != nil {
		t.Fatal(err)
	}

	gbA, err := group.Generator().Bytes()
	if err != nil {
		t.Fatal(err)
	}
	gb := gbA[:]

	h, err := suite.H()
	if err != nil {
		t.Fatal(err)
	}
	hbA, err := h.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	hb := hbA[:]

	// P1 = k*G, P2 = k*H, from Point, without exporting k.
	p1b, err := cred.Point(gb)
	if err != nil {
		t.Fatalf("Point(G): %v", err)
	}
	p2b, err := cred.Point(hb)
	if err != nil {
		t.Fatalf("Point(H): %v", err)
	}

	domain := []byte("test-domain")
	proof, err := cred.ProveEqDlog(p, gb, p1b, hb, p2b, domain)
	if err != nil {
		t.Fatalf("ProveEqDlog: %v", err)
	}
	if len(proof) != 64 {
		t.Fatalf("proof length %d, want 64", len(proof))
	}
	if err := skopos.VerifyEqDlog(p, gb, p1b, hb, p2b, proof, domain); err != nil {
		t.Fatalf("VerifyEqDlog: %v", err)
	}

	if err := skopos.VerifyEqDlog(p, gb, p1b, hb, p2b, proof, []byte("other")); err == nil {
		t.Fatal("tampered domain accepted")
	}

	// Tampered P1: flip a byte in the compressed encoding.
	badP1 := append([]byte(nil), p1b...)
	badP1[32] ^= 0x01
	if err := skopos.VerifyEqDlog(p, gb, badP1, hb, p2b, proof, domain); err == nil {
		t.Fatal("tampered P1 accepted")
	}

	// Nym form: register, get nym from Verify, prove and verify the
	// binding to P2 = k*H.
	scope, ctx := []byte("scope-A"), []byte("ctx-1")
	msg, err := skopos.Register(p, cred, scope, ctx)
	if err != nil {
		t.Fatal(err)
	}
	v, err := skopos.NewVerifier(ks, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	nym, _, err := v.Verify(scope, ctx, msg)
	if err != nil {
		t.Fatal(err)
	}
	proofNym, err := cred.ProveEqDlogNym(p, scope, hb[:], p2b, domain)
	if err != nil {
		t.Fatalf("ProveEqDlogNym: %v", err)
	}
	if err := skopos.VerifyEqDlogNym(p, scope, nym, hb[:], p2b, proofNym, domain); err != nil {
		t.Fatalf("VerifyEqDlogNym: %v", err)
	}

	// A nym from another scope must not verify for this scope.
	scope2 := []byte("scope-B")
	msg2, err := skopos.Register(p, cred, scope2, ctx)
	if err != nil {
		t.Fatal(err)
	}
	nym2, _, err := v.Verify(scope2, ctx, msg2)
	if err != nil {
		t.Fatal(err)
	}
	if err := skopos.VerifyEqDlogNym(p, scope, nym2, hb[:], p2b, proofNym, domain); err == nil {
		t.Fatal("wrong nym accepted")
	}
}

func issueOne(t *testing.T, ks *skopos.KeySet, p *skopos.Params, epoch uint16, acct string) *skopos.Credential {
	t.Helper()
	req, st, err := skopos.IssueRequest(p)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := skopos.NewIssuer(ks, epoch, &memStore{})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := issuer.Issue([]byte(acct), req)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := skopos.Unblind(p, st, resp)
	if err != nil {
		t.Fatal(err)
	}
	return cred
}

func TestINV_SIG_1_SignRoundTrip(t *testing.T) {
	ks, _, p := setup(t)
	cred := issueOne(t, ks, p, 0, "acct-1")
	scope, msg := []byte("scope-A"), []byte("hello")

	Q, sig, err := cred.SignP256(p, scope, msg)
	if err != nil {
		t.Fatalf("SignP256: %v", err)
	}
	if len(Q) != 33 || len(sig) != 64 {
		t.Fatalf("lengths Q=%d sig=%d", len(Q), len(sig))
	}
	if err := skopos.VerifyP256(p, scope, Q, msg, sig); err != nil {
		t.Fatalf("VerifyP256: %v", err)
	}
	if err := skopos.VerifyP256(p, scope, Q, []byte("hello!"), sig); err == nil {
		t.Fatal("tampered msg accepted")
	}
	bad := append([]byte(nil), sig...)
	bad[0] ^= 1
	if err := skopos.VerifyP256(p, scope, Q, msg, bad); err == nil {
		t.Fatal("tampered sig accepted")
	}
	if err := skopos.VerifyP256(p, []byte("scope-B"), Q, msg, sig); err == nil {
		t.Fatal("wrong scope accepted")
	}
	B, err := skopos.SigBase(scope)
	if err != nil {
		t.Fatal(err)
	}
	wantQ, err := cred.Point(B)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(Q, wantQ) {
		t.Fatal("Q is not k*SigBase(scope)")
	}
}

func TestINV_SIG_3_ECDH(t *testing.T) {
	ks, _, p := setup(t)
	a := issueOne(t, ks, p, 0, "acct-a")
	b := issueOne(t, ks, p, 0, "acct-b")
	scope := []byte("scope-A")

	kb, err := skopos.KemBase(scope)
	if err != nil {
		t.Fatal(err)
	}
	pubA, err := a.Point(kb)
	if err != nil {
		t.Fatal(err)
	}
	pubB, err := b.Point(kb)
	if err != nil {
		t.Fatal(err)
	}
	sA, err := a.Point(pubB)
	if err != nil {
		t.Fatal(err)
	}
	sB, err := b.Point(pubA)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sA, sB) {
		t.Fatal("ECDH shared secrets differ")
	}
	if bytes.Equal(pubA, pubB) {
		t.Fatal("two credentials share a public")
	}
}

func TestINV_SIG_4_EpochRotation(t *testing.T) {
	ks, _, p0 := setup(t)
	p1, err := ks.Params(1)
	if err != nil {
		t.Fatal(err)
	}
	cred0 := issueOne(t, ks, p0, 0, "acct")
	scope, msg := []byte("scope-A"), []byte("hello")

	Q0, sig0, err := cred0.SignP256(p0, scope, msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := skopos.VerifyP256(p1, scope, Q0, msg, sig0); err == nil {
		t.Fatal("epoch-0 signature verified under epoch 1")
	}
	cred1 := issueOne(t, ks, p1, 1, "acct")
	Q1, _, err := cred1.SignP256(p1, scope, msg)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(Q0, Q1) {
		t.Fatal("Q did not rotate with the epoch")
	}
}

func TestINV_ISS_7_StateSerialization(t *testing.T) {
	ks, _, p := setup(t)
	req, st, err := skopos.IssueRequest(p)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := st.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if len(enc) != 96 {
		t.Fatalf("len %d, want 96", len(enc))
	}
	st2, err := skopos.LoadIssuanceState(enc)
	if err != nil {
		t.Fatalf("LoadIssuanceState: %v", err)
	}

	issuer, err := skopos.NewIssuer(ks, 0, &memStore{})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := issuer.Issue([]byte("acct"), req)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := skopos.Unblind(p, st2, resp)
	if err != nil {
		t.Fatalf("Unblind with loaded state: %v", err)
	}
	if cred.Fingerprint() != p.Fingerprint() {
		t.Fatal("fingerprint mismatch")
	}

	// Encode after Unblind is refused (the state is consumed).
	if _, err := st2.Encode(); err == nil {
		t.Fatal("Encode after Unblind accepted")
	}

	// Short, long, zero k.
	if _, err := skopos.LoadIssuanceState(enc[:95]); err == nil {
		t.Fatal("short input accepted")
	}
	if _, err := skopos.LoadIssuanceState(append(append([]byte(nil), enc...), 0)); err == nil {
		t.Fatal("long input accepted")
	}
	zk := append([]byte(nil), enc...)
	for i := 0; i < 32; i++ {
		zk[i] = 0
	}
	if _, err := skopos.LoadIssuanceState(zk); err == nil {
		t.Fatal("zero k accepted")
	}

	// Cross-epoch: a state from epoch 0 is refused under epoch-1 params.
	p1raw, err := ks.Params(1)
	if err != nil {
		t.Fatal(err)
	}
	pins1, err := skopos.NewPins(p1raw.Fingerprint())
	if err != nil {
		t.Fatal(err)
	}
	e1 := p1raw.Encode()
	p1, err := skopos.LoadParams(e1[:], pins1)
	if err != nil {
		t.Fatal(err)
	}
	_, st3, err := skopos.IssueRequest(p)
	if err != nil {
		t.Fatal(err)
	}
	e3, err := st3.Encode()
	if err != nil {
		t.Fatal(err)
	}
	st4, err := skopos.LoadIssuanceState(e3)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := skopos.Unblind(p1, st4, resp); err == nil {
		t.Fatal("epoch-0 state accepted under epoch 1")
	}
}
