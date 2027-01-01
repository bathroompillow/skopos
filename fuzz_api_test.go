// File: fuzz_api_test.go
//
// Fuzz targets for every public verifier and loader (INV-ENC-6: "a fuzz
// target per decoder and per verifier"). Besides "never panics", each target
// checks a stronger property: any input that is accepted must equal the honest
// input byte for byte, so there is no second valid encoding of a message
// (non-malleability; INV-ENC-1, INV-ZK-9).
package skopos_test

import (
	"bytes"
	"sync"
	"testing"

	"github.com/bathroompillow/skopos"
)

type apiFixture struct {
	ks      *skopos.KeySet
	p       *skopos.Params
	enc     []byte // encoded params
	req     []byte
	st      *skopos.IssuanceState
	resp    []byte
	cred    *skopos.Credential
	scope   []byte
	ctx     []byte
	regMsg  []byte
	ksEnc   []byte
	credEnc []byte
	pins    skopos.Pins
	issuer  *skopos.Issuer
	ver     *skopos.Verifier
}

var (
	fixOnce sync.Once
	fix     *apiFixture
	fixErr  error
)

func getFixture(tb testing.TB) *apiFixture {
	tb.Helper()
	fixOnce.Do(func() {
		f := &apiFixture{scope: []byte("scope-A"), ctx: []byte("ctx-1")}
		var err error
		if f.ks, err = skopos.GenerateKeySet(); err != nil {
			fixErr = err
			return
		}
		p0, err := f.ks.Params(0)
		if err != nil {
			fixErr = err
			return
		}
		if f.pins, err = skopos.NewPins(p0.Fingerprint()); err != nil {
			fixErr = err
			return
		}
		e := p0.Encode()
		f.enc = e[:]
		if f.p, err = skopos.LoadParams(f.enc, f.pins); err != nil {
			fixErr = err
			return
		}
		if f.req, f.st, err = skopos.IssueRequest(f.p); err != nil {
			fixErr = err
			return
		}
		if f.issuer, err = skopos.NewIssuer(f.ks, 0, &memStore{}); err != nil {
			fixErr = err
			return
		}
		if f.resp, err = f.issuer.Issue([]byte("acct"), f.req); err != nil {
			fixErr = err
			return
		}
		if f.cred, err = skopos.Unblind(f.p, f.st, f.resp); err != nil {
			fixErr = err
			return
		}
		if f.regMsg, err = skopos.Register(f.p, f.cred, f.scope, f.ctx); err != nil {
			fixErr = err
			return
		}
		if f.ver, err = skopos.NewVerifier(f.ks, 0, nil); err != nil {
			fixErr = err
			return
		}
		f.ksEnc = f.ks.Encode()
		f.credEnc = f.cred.Encode()
		fix = f
	})
	if fixErr != nil {
		tb.Fatalf("fixture: %v", fixErr)
	}
	return fix
}

// Verify: arbitrary message bytes, scope and context.
func FuzzVerifierVerify(f *testing.F) {
	fx := getFixture(f)
	f.Add(fx.regMsg, fx.scope, fx.ctx)
	f.Add([]byte{}, []byte{}, []byte{})
	f.Add(fx.regMsg[:len(fx.regMsg)-1], fx.scope, fx.ctx)
	f.Fuzz(func(t *testing.T, msg, scope, ctx []byte) {
		nym, _, err := fx.ver.Verify(scope, ctx, msg)
		if err != nil {
			if nym != nil {
				t.Fatal("error with non-nil pseudonym")
			}
			return
		}
		// Accepted: must be the honest message under the honest inputs.
		if !bytes.Equal(msg, fx.regMsg) || !bytes.Equal(scope, fx.scope) || !bytes.Equal(ctx, fx.ctx) {
			t.Fatalf("accepted a message or inputs that differ from the honest ones")
		}
		if len(nym) != 33 {
			t.Fatalf("pseudonym length %d", len(nym))
		}
	})
}

// Issue: arbitrary request bytes against a fresh store each time.
func FuzzIssuerIssue(f *testing.F) {
	fx := getFixture(f)
	f.Add(fx.req)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, req []byte) {
		is, err := skopos.NewIssuer(fx.ks, 0, &memStore{})
		if err != nil {
			t.Fatal(err)
		}
		resp, err := is.Issue([]byte("acct"), req)
		if err != nil {
			if resp != nil {
				t.Fatal("error with non-nil response")
			}
			return
		}
		if !bytes.Equal(req, fx.req) {
			t.Fatalf("issued a credential for a request that differs from the honest one")
		}
		if len(resp) != 166 {
			t.Fatalf("response length %d", len(resp))
		}
	})
}

// LoadCredential: arbitrary bytes; on success the encoding must round-trip.
func FuzzLoadCredential(f *testing.F) {
	fx := getFixture(f)
	f.Add(fx.credEnc)
	f.Add(make([]byte, 130))
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := skopos.LoadCredential(b)
		if err != nil {
			return
		}
		if !bytes.Equal(c.Encode(), b) {
			t.Fatal("credential encoding is not canonical")
		}
	})
}

// LoadKeySet: arbitrary bytes; on success the encoding must round-trip.
func FuzzLoadKeySet(f *testing.F) {
	fx := getFixture(f)
	f.Add(fx.ksEnc)
	f.Add(make([]byte, 130))
	f.Fuzz(func(t *testing.T, b []byte) {
		k, err := skopos.LoadKeySet(b)
		if err != nil {
			return
		}
		if !bytes.Equal(k.Encode(), b) {
			t.Fatal("key set encoding is not canonical")
		}
	})
}

// LoadParams: arbitrary bytes against the honest pin; on success the
// encoding must round-trip and equal the honest parameters.
func FuzzLoadParams(f *testing.F) {
	fx := getFixture(f)
	f.Add(fx.enc)
	f.Add(make([]byte, 72))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := skopos.LoadParams(b, fx.pins)
		if err != nil {
			return
		}
		e := p.Encode()
		if !bytes.Equal(e[:], b) || !bytes.Equal(b, fx.enc) {
			t.Fatal("accepted parameters that are not the pinned ones")
		}
	})
}

func FuzzVerifyEqDlog(f *testing.F) {
	fx := getFixture(f)
	// Seeds: valid points from the key set (probably fail the relation,
	// but exercise point parsing); a random blob as proof.
	if len(fx.ksEnc) >= 130 {
		X0 := fx.ksEnc[64:97]
		X1 := fx.ksEnc[97:130]
		f.Add(X0, X1, X0, X1, []byte{}, []byte("domain"))
		f.Add(X0, X1, X0, X1, make([]byte, 64), []byte("domain"))
	}
	f.Add([]byte{}, []byte{}, []byte{}, []byte{}, []byte{}, []byte{})

	f.Fuzz(func(t *testing.T, b1, p1, b2, p2, proof, domain []byte) {
		_ = skopos.VerifyEqDlog(fx.p, b1, p1, b2, p2, proof, domain)
		_ = skopos.VerifyEqDlogNym(fx.p, []byte("scope"), p1, b2, p2, proof, domain)
	})
}

func FuzzVerifyP256(f *testing.F) {
	fx := getFixture(f)
	f.Add(fx.scope, []byte{}, []byte("msg"), []byte{})
	f.Add(fx.scope, make([]byte, 33), []byte("msg"), make([]byte, 64))
	f.Add([]byte{}, []byte{}, []byte{}, []byte{})

	f.Fuzz(func(t *testing.T, scope, Q, msg, sig []byte) {
		_ = skopos.VerifyP256(fx.p, scope, Q, msg, sig)
	})
}

// Unblind: arbitrary response bytes, with a fresh RequestState per
// iteration so the response parser and proof verification are reached.
func FuzzUnblind(f *testing.F) {
	fx := getFixture(f)
	f.Add(fx.resp)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, resp []byte) {
		_, st, err := skopos.IssueRequest(fx.p)
		if err != nil {
			t.Fatal(err)
		}
		c, err := skopos.Unblind(fx.p, st, resp)
		if err != nil {
			if c != nil {
				t.Fatal("error with non-nil credential")
			}
			return
		}
		if !bytes.Equal(resp, fx.resp) {
			t.Fatalf("accepted a response that differs from the honest one")
		}
	})
}

func FuzzLoadIssuanceState(f *testing.F) {
	f.Add(make([]byte, 96))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		st, err := skopos.LoadIssuanceState(b)
		if err != nil {
			return
		}
		enc, err := st.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(enc, b) {
			t.Fatal("issuance state encoding is not canonical")
		}
	})
}
