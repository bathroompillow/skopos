// File: internal/proof/proof_test.go

package proof

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"testing"

	"github.com/bathroompillow/anoncreds/internal/group"
	"github.com/bathroompillow/anoncreds/internal/params"
	"github.com/bathroompillow/anoncreds/internal/sponge"
)

func randScalar(t *testing.T) group.Scalar {
	t.Helper()
	s, err := group.RandomNonzeroScalar(rand.Reader)
	if err != nil {
		t.Fatalf("RandomNonzeroScalar: %v", err)
	}
	return s
}

func randPoint(t *testing.T) group.Point {
	t.Helper()
	return group.Generator().ScalarMult(randScalar(t))
}

func testParams(t *testing.T, epoch uint16) *params.Params {
	t.Helper()
	p, err := params.Generate(epoch, randPoint(t), randPoint(t))
	if err != nil {
		t.Fatalf("params.Generate: %v", err)
	}
	return p
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

// request builds a valid issuance-request statement and witness.
func request(t *testing.T) (X1, Cp group.Point, k, s group.Scalar) {
	t.Helper()
	X1 = randPoint(t)
	k, s = randScalar(t), randScalar(t)
	Cp = X1.ScalarMult(k).Add(group.Generator().ScalarMult(s))
	return
}

// response builds a valid issuance-response statement and witness. H is a
// stand-in for the suite's second generator.
func response(t *testing.T) (H, X0, Up, Vp, Cp group.Point, x0, u group.Scalar) {
	t.Helper()
	H = randPoint(t)
	x0, u = randScalar(t), randScalar(t)
	X0 = H.ScalarMult(x0)
	Up = group.Generator().ScalarMult(u)
	Cp = randPoint(t)
	Vp = Up.ScalarMult(x0).Add(Cp.ScalarMult(u))
	return
}

// registration builds a valid registration statement and witness.
func registration(t *testing.T) (H, X1, T, Up, C1, Z, Nym, CV group.Point, k, r1, rp group.Scalar, ctx []byte) {
	t.Helper()
	H, X1, T, Up, CV = randPoint(t), randPoint(t), randPoint(t), randPoint(t), randPoint(t)
	k, r1, rp = randScalar(t), randScalar(t), randScalar(t)
	Nym = T.ScalarMult(k)
	C1 = Up.ScalarMult(k).Add(group.Generator().ScalarMult(r1))
	Z = X1.ScalarMult(r1).Add(H.Neg().ScalarMult(rp))
	ctx = []byte("invite-42")
	return
}

func proveRequest(t *testing.T, p *params.Params, X1, Cp group.Point, k, s group.Scalar) *Proof {
	t.Helper()
	tr, err := IssuanceRequestTranscript(p, Cp)
	if err != nil {
		t.Fatal(err)
	}
	pr, err := Prove(IssuanceRequestRelation(X1, Cp), []group.Scalar{k, s}, tr, rand.Reader)
	if err != nil {
		t.Fatalf("Prove: %v", err)
	}
	return pr
}

// TestINV_ZK_7_RequestRoundTrip: the issuance-request proof verifies.
func TestINV_ZK_7_RequestRoundTrip(t *testing.T) {
	p := testParams(t, 0)
	X1, Cp, k, s := request(t)
	pr := proveRequest(t, p, X1, Cp, k, s)
	tr, err := IssuanceRequestTranscript(p, Cp)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(IssuanceRequestRelation(X1, Cp), pr, tr); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

// TestINV_ZK_7_ResponseRoundTrip: the issuance-response proof verifies.
func TestINV_ZK_7_ResponseRoundTrip(t *testing.T) {
	p := testParams(t, 0)
	H, X0, Up, Vp, Cp, x0, u := response(t)
	tr, err := IssuanceResponseTranscript(p, Up, Vp, Cp)
	if err != nil {
		t.Fatal(err)
	}
	pr, err := Prove(IssuanceResponseRelation(H, X0, Up, Vp, Cp), []group.Scalar{x0, u}, tr, rand.Reader)
	if err != nil {
		t.Fatalf("Prove: %v", err)
	}
	tr2, err := IssuanceResponseTranscript(p, Up, Vp, Cp)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(IssuanceResponseRelation(H, X0, Up, Vp, Cp), pr, tr2); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

// TestINV_ZK_7_RegistrationRoundTrip: the registration proof verifies.
func TestINV_ZK_7_RegistrationRoundTrip(t *testing.T) {
	p := testParams(t, 0)
	H, X1, T, Up, C1, Z, Nym, CV, k, r1, rp, ctx := registration(t)
	tr, err := RegistrationTranscript(p, ctx, CV, T, Up, C1, Z, Nym)
	if err != nil {
		t.Fatal(err)
	}
	pr, err := Prove(RegistrationRelation(H, X1, T, Up, C1, Z, Nym), []group.Scalar{k, r1, rp}, tr, rand.Reader)
	if err != nil {
		t.Fatalf("Prove: %v", err)
	}
	tr2, err := RegistrationTranscript(p, ctx, CV, T, Up, C1, Z, Nym)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(RegistrationRelation(H, X1, T, Up, C1, Z, Nym), pr, tr2); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

// TestINV_ZK_5_TamperingRejected: flipping the challenge or any response
// makes verification fail (FS draft 8.6).
func TestINV_ZK_5_TamperingRejected(t *testing.T) {
	p := testParams(t, 0)
	X1, Cp, k, s := request(t)
	rel := IssuanceRequestRelation(X1, Cp)
	pr := proveRequest(t, p, X1, Cp, k, s)

	verify := func(bad *Proof) error {
		tr, err := IssuanceRequestTranscript(p, Cp)
		if err != nil {
			t.Fatal(err)
		}
		return Verify(rel, bad, tr)
	}
	if err := verify(&Proof{Challenge: pr.Challenge.Add(randScalar(t)), Responses: pr.Responses}); err == nil {
		t.Error("tampered challenge verified")
	}
	for i := range pr.Responses {
		resp := append([]group.Scalar(nil), pr.Responses...)
		resp[i] = resp[i].Add(randScalar(t))
		if err := verify(&Proof{Challenge: pr.Challenge, Responses: resp}); err == nil {
			t.Errorf("tampered response %d verified", i)
		}
	}
}

// TestINV_ZK_5_AllZeroProofRejected: all-zero challenge and responses make
// every recomputed commitment the identity, which INV-ZK-8 rejects.
func TestINV_ZK_5_AllZeroProofRejected(t *testing.T) {
	p := testParams(t, 0)
	X1, Cp, _, _ := request(t)
	tr, err := IssuanceRequestTranscript(p, Cp)
	if err != nil {
		t.Fatal(err)
	}
	pr := &Proof{Responses: make([]group.Scalar, 2)}
	if err := Verify(IssuanceRequestRelation(X1, Cp), pr, tr); err == nil {
		t.Error("all-zero proof verified")
	}
}

// TestINV_ZK_6_FreshNonces: two proofs of the same statement differ.
func TestINV_ZK_6_FreshNonces(t *testing.T) {
	p := testParams(t, 0)
	X1, Cp, k, s := request(t)
	a := proveRequest(t, p, X1, Cp, k, s)
	b := proveRequest(t, p, X1, Cp, k, s)
	if bytes.Equal(a.Marshal(), b.Marshal()) {
		t.Error("two proofs of the same statement are identical")
	}
}

// TestINV_ZK_7_WrongWitnessRejected: a proof with a witness that does not
// satisfy the relation fails verification.
func TestINV_ZK_7_WrongWitnessRejected(t *testing.T) {
	p := testParams(t, 0)
	X1, Cp, k, s := request(t)
	tr, err := IssuanceRequestTranscript(p, Cp)
	if err != nil {
		t.Fatal(err)
	}
	pr, err := Prove(IssuanceRequestRelation(X1, Cp), []group.Scalar{k, s.Add(randScalar(t))}, tr, rand.Reader)
	if err != nil {
		t.Fatalf("Prove: %v", err)
	}
	tr2, err := IssuanceRequestTranscript(p, Cp)
	if err != nil {
		t.Fatal(err)
	}
	if Verify(IssuanceRequestRelation(X1, Cp), pr, tr2) == nil {
		t.Error("proof with wrong witness verified")
	}
}

// TestINV_ZK_7_CrossStatementRejected: a proof for one statement does not
// verify for another (different X1, different C', different epoch).
func TestINV_ZK_7_CrossStatementRejected(t *testing.T) {
	p := testParams(t, 0)
	X1, Cp, k, s := request(t)
	pr := proveRequest(t, p, X1, Cp, k, s)

	// Different X1 (and recomputed Cp) under the same k, s.
	X1b := randPoint(t)
	CpB := X1b.ScalarMult(k).Add(group.Generator().ScalarMult(s))
	trB, err := IssuanceRequestTranscript(p, CpB)
	if err != nil {
		t.Fatal(err)
	}
	if Verify(IssuanceRequestRelation(X1b, CpB), pr, trB) == nil {
		t.Error("proof verified under a different statement")
	}

	// Same statement, different epoch (INV-PAR-4).
	p2 := testParams(t, 1)
	trE, err := IssuanceRequestTranscript(p2, Cp)
	if err != nil {
		t.Fatal(err)
	}
	if Verify(IssuanceRequestRelation(X1, Cp), pr, trE) == nil {
		t.Error("proof verified under a different epoch")
	}
}

// TestINV_ZK_7_CrossRelationRejected: a request proof does not verify as a
// response proof.
func TestINV_ZK_7_CrossRelationRejected(t *testing.T) {
	p := testParams(t, 0)
	X1, Cp, k, s := request(t)
	pr := proveRequest(t, p, X1, Cp, k, s)
	H, X0, Up, Vp, Cp2, _, _ := response(t)
	_ = H
	tr, err := IssuanceResponseTranscript(p, Up, Vp, Cp2)
	if err != nil {
		t.Fatal(err)
	}
	bad := &Proof{Challenge: pr.Challenge, Responses: []group.Scalar{pr.Responses[0], pr.Responses[1]}}
	if Verify(IssuanceResponseRelation(H, X0, Up, Vp, Cp2), bad, tr) == nil {
		t.Error("request proof verified as a response proof")
	}
}

// TestINV_ZK_8_InvalidInstanceRejected: identity images and identity columns
// are refused by relation validation and by transcript absorption.
func TestINV_ZK_8_InvalidInstanceRejected(t *testing.T) {
	p := testParams(t, 0)
	X1, Cp, k, s := request(t)
	pr := proveRequest(t, p, X1, Cp, k, s)

	// Identity image.
	rel := IssuanceRequestRelation(X1, group.Identity())
	tr, err := IssuanceRequestTranscript(p, Cp)
	if err != nil {
		t.Fatal(err)
	}
	if Verify(rel, pr, tr) == nil {
		t.Error("identity image accepted")
	}
	// Identity column.
	rel2 := IssuanceRequestRelation(group.Identity(), Cp)
	tr2, err := IssuanceRequestTranscript(p, Cp)
	if err != nil {
		t.Fatal(err)
	}
	if Verify(rel2, pr, tr2) == nil {
		t.Error("identity column accepted")
	}
	// Identity C' cannot even be encoded into the tag.
	if _, err := IssuanceRequestTranscript(p, group.Identity()); err == nil {
		t.Error("identity C' accepted in transcript")
	}
}

// TestINV_ZK_7_UnmarshalRoundTrip: a proof encodes to 96 bytes (2 witnesses)
// and decodes back.
func TestINV_ZK_7_UnmarshalRoundTrip(t *testing.T) {
	p := testParams(t, 0)
	X1, Cp, k, s := request(t)
	pr := proveRequest(t, p, X1, Cp, k, s)
	enc := pr.Marshal()
	if len(enc) != 96 {
		t.Fatalf("proof size %d, want 96", len(enc))
	}
	back, err := UnmarshalProof(enc, 2)
	if err != nil {
		t.Fatalf("UnmarshalProof: %v", err)
	}
	if !back.Challenge.Equal(pr.Challenge) || !back.Responses[0].Equal(pr.Responses[0]) || !back.Responses[1].Equal(pr.Responses[1]) {
		t.Error("round trip changed the proof")
	}
	if _, err := UnmarshalProof(enc[:95], 2); err == nil {
		t.Error("short proof accepted")
	}
	if _, err := UnmarshalProof(append(enc, 0), 2); err == nil {
		t.Error("long proof accepted")
	}
}

// draftChallenge is the draft's DeriveChallenge (SIGMA-03 section 5.2):
// sponge(sessionID(tag)) | absorb(instance) | absorb(commitment) | squeeze(48)
// | LE mod n. It is used only by the draft vector test.
func draftChallenge(t *testing.T, tag []byte, instance, commitment []byte) group.Scalar {
	t.Helper()
	sid := sponge.DeriveSessionID(tag)
	s, err := sponge.New(sid[:])
	if err != nil {
		t.Fatal(err)
	}
	s.Absorb(instance)
	s.Absorb(commitment)
	c, err := group.ScalarFromUniformLE(s.Squeeze(48))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestINV_TST_4_DraftDLVectors reproduces the sigma-protocols-03
// discrete_logarithm vectors (session IDs, batchable and compact proofs) and
// adversarial vector A1 from the Python reference (check.py). The draft's
// tag and instance serialization differ from ours by design, so this test
// exercises sponge, P-256, the proof layout and the sign convention directly
// rather than through the engine.
func TestINV_TST_4_DraftDLVectors(t *testing.T) {
	const (
		instanceHex = "0100000001000000010000000000000000000000000000000000000000000000" +
			"0000000000000000000000010100000000000000000000000000000000000000" +
			"00000000000000000000000000000000000000000000000103f0f109368d010f" +
			"5adf85ad7ce620a87291f3d4cabcf72fd8d2b91bc50f541fa8"
		tagB    = "discrete_logarithm-DSFS-with-sigma-proofs_Shake128_P256"
		tagC    = "discrete_logarithm-CMPT-with-sigma-proofs_Shake128_P256"
		sidBHex = "72eeaaf4b2af14a6020b59d9b0501f7263bdbb16a403d93d7af1635546dcc503"
		sidCHex = "2934314b80877ce535bf39bb9074bc541c98e171b563b74dff82a63a921c6858"
		xHex    = "03f0f109368d010f5adf85ad7ce620a87291f3d4cabcf72fd8d2b91bc50f541fa8"
		nbHex   = "037e00143a98c515388e00397c050c46729f010e30752f00172c2e9444cd323e" +
			"199dda433231690cefaaaceb1bf372b37ca060a6a3a87b40dafea0a8d2f5e1713b"
		ncHex = "3f29987a13e3ea094f2f7ee8f1ccc37ef3239bd303535a9959ca3aacca1f216c" +
			"cfa4f6e2f3a7a88a485fc90cc1eba4019f4d66756cd8b3df83a6a43044ab1c28"
	)
	instance := mustHex(t, instanceHex)
	x, err := group.PointFromBytes(mustHex(t, xHex))
	if err != nil {
		t.Fatal(err)
	}
	g := group.Generator()

	if got := sponge.DeriveSessionID([]byte(tagB)); hex.EncodeToString(got[:]) != sidBHex {
		t.Errorf("batchable session id = %x, want %s", got, sidBHex)
	}
	if got := sponge.DeriveSessionID([]byte(tagC)); hex.EncodeToString(got[:]) != sidCHex {
		t.Errorf("compact session id = %x, want %s", got, sidCHex)
	}

	// Batchable: s·G == A + c·X, c = challenge(tag, instance, A).
	nb := mustHex(t, nbHex)
	a, err := group.PointFromBytes(nb[:33])
	if err != nil {
		t.Fatal(err)
	}
	s, err := group.ScalarFromBytes(nb[33:])
	if err != nil {
		t.Fatal(err)
	}
	c := draftChallenge(t, []byte(tagB), instance, nb[:33])
	if !g.ScalarMult(s).Equal(a.Add(x.ScalarMult(c))) {
		t.Error("batchable vector does not verify")
	}

	// Compact: c || s, A = s·G − c·X, challenge(tag, instance, compress(A)) == c.
	nc := mustHex(t, ncHex)
	c2, err := group.ScalarFromBytes(nc[:32])
	if err != nil {
		t.Fatal(err)
	}
	s2, err := group.ScalarFromBytes(nc[32:])
	if err != nil {
		t.Fatal(err)
	}
	a2 := g.ScalarMult(s2).Sub(x.ScalarMult(c2))
	a2b, err := a2.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if c2c := draftChallenge(t, []byte(tagC), instance, a2b[:]); !c2c.Equal(c2) {
		t.Errorf("compact vector challenge = %x, want %x", c2c.Bytes(), c2.Bytes())
	}

	// Adversarial A1: uncompressed prefix 0x04 is rejected.
	if _, err := group.PointFromBytes(append([]byte{0x04}, nb[1:33]...)); err == nil {
		t.Error("uncompressed prefix accepted")
	}
}

// FuzzUnmarshal: UnmarshalProof never panics and accepted input re-encodes
// to the same bytes.
func FuzzUnmarshal(f *testing.F) {
	f.Add(make([]byte, 96), 2)
	f.Add(make([]byte, 64), 1)
	f.Add([]byte{}, 2)
	f.Fuzz(func(t *testing.T, b []byte, nw int) {
		if nw < 1 || nw > 8 {
			return
		}
		p, err := UnmarshalProof(b, nw)
		if err != nil {
			if p != nil {
				t.Fatal("proof returned with error")
			}
			return
		}
		if !bytes.Equal(p.Marshal(), b) {
			t.Fatal("accepted proof does not re-encode identically")
		}
	})
}
