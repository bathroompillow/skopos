// File: internal/issuance/issuance_test.go
package issuance

import (
	"crypto/rand"
	"io"
	"testing"

	"github.com/bathroompillow/anoncreds/internal/group"
	"github.com/bathroompillow/anoncreds/internal/params"
	"github.com/bathroompillow/anoncreds/internal/suite"
	"github.com/bathroompillow/anoncreds/internal/wire"
)

func mustKeySet(t *testing.T) *suite.KeySet {
	t.Helper()
	k, err := suite.GenerateKeySet(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKeySet: %v", err)
	}
	return k
}

func mustParams(t *testing.T, k *suite.KeySet, epoch uint16) *params.Params {
	t.Helper()
	p, err := suite.Params(k, epoch)
	if err != nil {
		t.Fatalf("Params: %v", err)
	}
	return p
}

func TestINV_ISS_1_HonestFlow(t *testing.T) {
	k := mustKeySet(t)
	p := mustParams(t, k, 0)
	msg, state, err := ClientRequest(p, rand.Reader)
	if err != nil {
		t.Fatalf("ClientRequest: %v", err)
	}
	if len(msg) != wire.SizeIssuanceRequest {
		t.Fatalf("request length %d, want %d", len(msg), wire.SizeIssuanceRequest)
	}
	resp, err := ServerResponse(k, p, msg, rand.Reader)
	if err != nil {
		t.Fatalf("ServerResponse: %v", err)
	}
	if len(resp) != wire.SizeIssuanceResponse {
		t.Fatalf("response length %d, want %d", len(resp), wire.SizeIssuanceResponse)
	}
	cred, err := ClientUnblind(p, state, resp, rand.Reader)
	if err != nil {
		t.Fatalf("ClientUnblind: %v", err)
	}
	if !k.VerifyCredential(cred.K, cred.U, cred.V) {
		t.Fatal("credential does not verify against issuing key")
	}
	if cred.Fp != p.Fingerprint() {
		t.Fatal("credential fingerprint mismatch")
	}
}

func TestINV_ISS_2_TamperedRequestRefused(t *testing.T) {
	k := mustKeySet(t)
	p := mustParams(t, k, 0)
	msg, _, err := ClientRequest(p, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Flip a byte in the proof section (proof starts at offset 4+33=37).
	bad := append([]byte(nil), msg...)
	bad[37] ^= 0x01
	if _, err := ServerResponse(k, p, bad, rand.Reader); err == nil {
		t.Fatal("tampered proof accepted")
	}
	// Flip a byte in C' (offset 4..36).
	bad = append([]byte(nil), msg...)
	bad[4] ^= 0x01
	if _, err := ServerResponse(k, p, bad, rand.Reader); err == nil {
		t.Fatal("tampered C' accepted")
	}
	// Truncate.
	if _, err := ServerResponse(k, p, msg[:len(msg)-1], rand.Reader); err == nil {
		t.Fatal("truncated request accepted")
	}
}

func TestINV_ISS_3_TamperedResponseRefused(t *testing.T) {
	k := mustKeySet(t)
	p := mustParams(t, k, 0)
	msg, state, err := ClientRequest(p, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := ServerResponse(k, p, msg, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Proof starts at offset 4+33+33=70.
	bad := append([]byte(nil), resp...)
	bad[70] ^= 0x01
	if _, err := ClientUnblind(p, state, bad, rand.Reader); err == nil {
		t.Fatal("tampered response proof accepted")
	}
	// Flip a byte of U'.
	bad = append([]byte(nil), resp...)
	bad[4] ^= 0x01
	if _, err := ClientUnblind(p, state, bad, rand.Reader); err == nil {
		t.Fatal("tampered U' accepted")
	}
}

func TestINV_ISS_4_CrossParamsRefused(t *testing.T) {
	k := mustKeySet(t)
	p0 := mustParams(t, k, 0)
	p1 := mustParams(t, k, 1)
	msg, state, err := ClientRequest(p0, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := ServerResponse(k, p0, msg, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ClientUnblind(p1, state, resp, rand.Reader); err == nil {
		t.Fatal("cross-params unblind accepted")
	}
}

func TestINV_ISS_6_FreshU(t *testing.T) {
	k := mustKeySet(t)
	p := mustParams(t, k, 0)
	var ups [2]group.Point
	for i := 0; i < 2; i++ {
		msg, _, err := ClientRequest(p, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := ServerResponse(k, p, msg, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := wire.Unframe(wire.TypeIssuanceResponse, resp)
		if err != nil {
			t.Fatal(err)
		}
		up, err := group.PointFromBytes(payload[:33])
		if err != nil {
			t.Fatal(err)
		}
		ups[i] = up
	}
	if ups[0].Equal(ups[1]) {
		t.Fatal("two issuances share U'")
	}
}

// TestINV_ISS_6_NoUParameter is a compile-time check that ServerResponse
// has no u parameter: the server samples u internally, never taking it
// from the caller (INV-ISS-6).
func TestINV_ISS_6_NoUParameter(t *testing.T) {
	var _ func(*suite.KeySet, *params.Params, []byte, io.Reader) ([]byte, error) = ServerResponse
}
