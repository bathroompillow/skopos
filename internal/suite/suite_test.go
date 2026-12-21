// File: internal/suite/suite_test.go
package suite

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bathroompillow/skopos/internal/group"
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

func TestINV_ISS_1_IssueResponse(t *testing.T) {
	k, err := GenerateKeySet(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p, err := Params(k, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Build a valid C' = k·X1 + s·G directly.
	secret, err := group.RandomNonzeroScalar(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := group.RandomNonzeroScalar(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	Cp := k.X1().ScalarMult(secret).Add(group.Generator().ScalarMult(s))
	u, err := group.RandomNonzeroScalar(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	Up, Vp, _, err := k.IssueResponse(p, Cp, u, rand.Reader)
	if err != nil {
		t.Fatalf("IssueResponse: %v", err)
	}
	if Up.IsIdentity() || Vp.IsIdentity() {
		t.Fatal("identity output")
	}
	// V' = x0·U' + u·C' should satisfy V' - s·U' = (x0 + x1·secret)·U'.
	// We cannot reach s here, but we can check the pairing: for any
	// scalar t, (x0 + x1·secret)·t·U' should equal t·(V' - s·U')
	// — we don't have s, so check via the credential verification on a
	// synthetic credential (blind = 1, no unblinding).
	if !k.VerifyCredential(secret, Up, Vp.Sub(Up.ScalarMult(s))) {
		t.Fatal("issue-response pairing failed")
	}
}

func TestINV_ISS_6_FreshU(t *testing.T) {
	k, err := GenerateKeySet(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p, err := Params(k, 0)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := group.RandomNonzeroScalar(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := group.RandomNonzeroScalar(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	Cp := k.X1().ScalarMult(secret).Add(group.Generator().ScalarMult(s))
	u1, _ := group.RandomNonzeroScalar(rand.Reader)
	u2, _ := group.RandomNonzeroScalar(rand.Reader)
	Up1, _, _, err := k.IssueResponse(p, Cp, u1, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	Up2, _, _, err := k.IssueResponse(p, Cp, u2, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if Up1.Equal(Up2) {
		t.Fatal("two issuances share U'")
	}
}

func TestINV_ISS_2_IssueResponseRejectsIdentity(t *testing.T) {
	k, err := GenerateKeySet(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p, err := Params(k, 0)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := group.RandomNonzeroScalar(rand.Reader)
	if _, _, _, err := k.IssueResponse(p, group.Identity(), u, rand.Reader); err == nil {
		t.Fatal("identity Cp accepted")
	}
	if _, _, _, err := k.IssueResponse(p, k.X1(), group.Scalar{}, rand.Reader); err == nil {
		t.Fatal("zero u accepted")
	}
}

func TestINV_TST_4_PseudonymBaseVectors(t *testing.T) {
	path := filepath.Join("..", "..", "testdata", "vectors", "sigma_relations.txt")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var records []map[string]string
	cur := map[string]string{}
	flush := func() {
		if len(cur) > 0 {
			records = append(records, cur)
			cur = map[string]string{}
		}
	}
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimRight(raw, "\r")
		if strings.HasPrefix(line, "#") {
			continue
		}
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			cur[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	flush()

	found := 0
	for _, v := range records {
		if v["Relation"] != "pseudonym-base" {
			continue
		}
		found++
		id := v["Id"]
		var scope []byte
		if v["Scope"] != "" {
			scope, err = hex.DecodeString(v["Scope"])
			if err != nil {
				t.Fatalf("%s: bad hex scope: %v", id, err)
			}
		}
		got, err := PseudonymBase(scope)
		switch v["Verdict"] {
		case "accept":
			if err != nil {
				t.Fatalf("%s: PseudonymBase: %v", id, err)
			}
			wantBytes, err := hex.DecodeString(v["T"])
			if err != nil {
				t.Fatalf("%s: bad hex T: %v", id, err)
			}
			want, err := group.PointFromBytes(wantBytes)
			if err != nil {
				t.Fatalf("%s: T: %v", id, err)
			}
			if !got.Equal(want) {
				t.Fatalf("%s: PseudonymBase does not match reference", id)
			}
		case "reject":
			if err == nil {
				t.Fatalf("%s: PseudonymBase accepted, want reject", id)
			}
		default:
			t.Fatalf("%s: unknown Verdict %q", id, v["Verdict"])
		}
	}
	if found != 2 {
		t.Fatalf("expected 2 pseudonym-base records, found %d", found)
	}
}

func TestINV_SIG_2_BasesDistinct(t *testing.T) {
	scope := []byte("scope-A")
	n, err := PseudonymBase(scope)
	if err != nil {
		t.Fatal(err)
	}
	s, err := SignBase(scope)
	if err != nil {
		t.Fatal(err)
	}
	k, err := KemBase(scope)
	if err != nil {
		t.Fatal(err)
	}
	if n.Equal(s) || n.Equal(k) || s.Equal(k) {
		t.Fatal("bases are not pairwise distinct")
	}
	if _, err := SignBase(nil); err == nil {
		t.Fatal("empty scope accepted by SignBase")
	}
	if _, err := KemBase(nil); err == nil {
		t.Fatal("empty scope accepted by KemBase")
	}
}
