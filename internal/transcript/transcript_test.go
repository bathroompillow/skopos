// File: internal/transcript/transcript_test.go

package transcript

import (
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/bathroompillow/anoncreds/internal/group"
	"github.com/bathroompillow/anoncreds/internal/params"
	"github.com/bathroompillow/anoncreds/internal/sponge"
)

const (
	gHex    = "036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
	negGHex = "026b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

func mustPointTB(tb testing.TB, h string) group.Point {
	tb.Helper()
	b, err := hex.DecodeString(h)
	if err != nil {
		tb.Fatalf("bad hex %q: %v", h, err)
	}
	p, err := group.PointFromBytes(b)
	if err != nil {
		tb.Fatalf("bad test point %q: %v", h, err)
	}
	return p
}

func testParams(t *testing.T, epoch uint16) *params.Params {
	t.Helper()
	p, err := params.Generate(epoch, mustPointTB(t, gHex), mustPointTB(t, negGHex))
	if err != nil {
		t.Fatalf("params.Generate: %v", err)
	}
	return p
}

func testScalar(t *testing.T, b byte) group.Scalar {
	t.Helper()
	var raw [32]byte
	raw[31] = b
	s, err := group.ScalarFromBytes(raw[:])
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// independentDigest recomputes D in the test from the length-prefix rule, so
// the tag format is checked against something other than the code under
// test.
func independentDigest(fields ...[]byte) [32]byte {
	var buf []byte
	for _, f := range fields {
		var l [4]byte
		binary.LittleEndian.PutUint32(l[:], uint32(len(f)))
		buf = append(buf, l[:]...)
		buf = append(buf, f...)
	}
	sum := sha3.SumSHAKE128(buf, 32)
	var d [32]byte
	copy(d[:], sum)
	return d
}

// challengeOf builds a transcript, optionally absorbs, and returns the
// challenge.
func challengeOf(t *testing.T, p *params.Params, r Relation, fields [][]byte, absorb func(*Transcript)) group.Scalar {
	t.Helper()
	tr, err := New(p, r, fields...)
	if err != nil {
		t.Fatalf("New(%s): %v", r, err)
	}
	defer tr.Wipe()
	if absorb != nil {
		absorb(tr)
	}
	c, err := tr.Challenge()
	if err != nil {
		t.Fatalf("Challenge: %v", err)
	}
	return c
}

// TestINV_ZK_11_TagFormat pins the literal tag string: protocol id, version,
// 4-digit epoch, flavor and suite, 64 hex fingerprint, 64 hex D. US-ASCII,
// fixed length, deterministic.
func TestINV_ZK_11_TagFormat(t *testing.T) {
	p := testParams(t, 7)
	ctx := []byte("invite-42")
	cv := mustHex(t, gHex)

	tag, err := Tag(p, RelationRegistration, ctx, cv)
	if err != nil {
		t.Fatalf("Tag: %v", err)
	}
	d := independentDigest([]byte(RelationRegistration), ctx, cv)
	fp := p.Fingerprint()
	want := fmt.Sprintf("SEPKV-V01-0007-CMPT-with-sigma-proofs_Shake128_P256-%x-%x", fp[:], d[:])
	if tag != want {
		t.Fatalf("tag = %q, want %q", tag, want)
	}
	wantLen := len(ProtocolID) + 1 + len(version) + 1 + 4 + 1 + len(flavorAndSuite) + 1 + 64 + 1 + 64
	if len(tag) != wantLen {
		t.Errorf("tag length %d, want %d", len(tag), wantLen)
	}
	for i := 0; i < len(tag); i++ {
		if tag[i] < 0x21 || tag[i] > 0x7e {
			t.Fatalf("tag byte %d = %#x is not printable US-ASCII", i, tag[i])
		}
	}
	for _, e := range []uint16{0, 1, 42, 9999} {
		pe := testParams(t, e)
		te, err := Tag(pe, RelationRegistration, ctx, cv)
		if err != nil {
			t.Fatalf("Tag(epoch %d): %v", e, err)
		}
		if prefix := fmt.Sprintf("SEPKV-V01-%04d-", e); !strings.HasPrefix(te, prefix) {
			t.Errorf("epoch %d: tag %q does not start with %q", e, te, prefix)
		}
	}
	tag2, err := Tag(p, RelationRegistration, ctx, cv)
	if err != nil || tag2 != tag {
		t.Fatal("Tag is not deterministic")
	}
}

// TestINV_ZK_11_TagChangesWithEveryInput: the tag binds the context, CV, the
// epoch, the keys (through the fingerprint) and the relation.
func TestINV_ZK_11_TagChangesWithEveryInput(t *testing.T) {
	p := testParams(t, 7)
	ctx := []byte("invite-42")
	cv := mustHex(t, gHex)
	base, err := Tag(p, RelationRegistration, ctx, cv)
	if err != nil {
		t.Fatal(err)
	}
	tag := func(pp *params.Params, r Relation, fields ...[]byte) string {
		tt, err := Tag(pp, r, fields...)
		if err != nil {
			t.Fatalf("Tag: %v", err)
		}
		return tt
	}
	other, err := params.Generate(7, mustPointTB(t, negGHex), mustPointTB(t, gHex))
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"context":  tag(p, RelationRegistration, []byte("invite-43"), cv),
		"cv":       tag(p, RelationRegistration, ctx, mustHex(t, negGHex)),
		"epoch":    tag(testParams(t, 8), RelationRegistration, ctx, cv),
		"keys":     tag(other, RelationRegistration, ctx, cv),
		"relation": tag(p, RelationIssuanceRequest, cv),
	}
	for name, got := range cases {
		if got == base {
			t.Errorf("%s change did not change the tag", name)
		}
	}
}

// TestINV_ZK_4_RelationSeparation: the three proof types have three distinct
// tags and, with no absorbed values, three distinct challenges. An unknown
// relation is refused.
func TestINV_ZK_4_RelationSeparation(t *testing.T) {
	p := testParams(t, 7)
	f0 := mustHex(t, gHex)
	f1 := mustHex(t, negGHex)
	fields := map[Relation][][]byte{
		RelationIssuanceRequest:  {f0},
		RelationIssuanceResponse: {f0, f1, f0},
		RelationRegistration:     {[]byte("ctx"), f0},
	}
	tags := map[string]Relation{}
	chs := map[Relation]group.Scalar{}
	for r, fs := range fields {
		tag, err := Tag(p, r, fs...)
		if err != nil {
			t.Fatalf("Tag(%s): %v", r, err)
		}
		if prev, dup := tags[tag]; dup {
			t.Fatalf("%s and %s share a tag", prev, r)
		}
		tags[tag] = r
		chs[r] = challengeOf(t, p, r, fs, nil)
	}
	rs := []Relation{RelationIssuanceRequest, RelationIssuanceResponse, RelationRegistration}
	for i := range rs {
		for j := i + 1; j < len(rs); j++ {
			if chs[rs[i]].Equal(chs[rs[j]]) {
				t.Fatalf("%s and %s give the same empty-transcript challenge", rs[i], rs[j])
			}
		}
	}
	if _, err := Tag(p, Relation("other"), f0); err == nil {
		t.Fatal("unknown relation accepted")
	}
}

// TestINV_ZK_1_ChallengeBindsEverything: changing any statement field, the
// relation, the parameters, any absorbed value, or the absorb order changes
// the challenge; the challenge is deterministic.
func TestINV_ZK_1_ChallengeBindsEverything(t *testing.T) {
	p := testParams(t, 7)
	ctx := []byte("invite-42")
	cvEnc := mustHex(t, gHex)
	pt := mustPointTB(t, gHex)
	sc := testScalar(t, 1)
	scope := []byte("scope")
	fields := [][]byte{ctx, cvEnc}

	absorbBase := func(tr *Transcript) {
		if err := tr.AbsorbPoint(pt); err != nil {
			t.Fatal(err)
		}
		tr.AbsorbScalar(sc)
		if err := tr.AbsorbBytes(scope); err != nil {
			t.Fatal(err)
		}
	}
	base := challengeOf(t, p, RelationRegistration, fields, absorbBase)
	if again := challengeOf(t, p, RelationRegistration, fields, absorbBase); !again.Equal(base) {
		t.Fatal("challenge is not deterministic")
	}
	cases := map[string]group.Scalar{
		"context":  challengeOf(t, p, RelationRegistration, [][]byte{[]byte("invite-43"), cvEnc}, absorbBase),
		"cv":       challengeOf(t, p, RelationRegistration, [][]byte{ctx, mustHex(t, negGHex)}, absorbBase),
		"epoch":    challengeOf(t, testParams(t, 8), RelationRegistration, fields, absorbBase),
		"relation": challengeOf(t, p, RelationIssuanceRequest, [][]byte{cvEnc}, absorbBase),
		"point": challengeOf(t, p, RelationRegistration, fields, func(tr *Transcript) {
			tr.AbsorbPoint(mustPointTB(t, negGHex))
			tr.AbsorbScalar(sc)
			tr.AbsorbBytes(scope)
		}),
		"scalar": challengeOf(t, p, RelationRegistration, fields, func(tr *Transcript) {
			tr.AbsorbPoint(pt)
			tr.AbsorbScalar(testScalar(t, 2))
			tr.AbsorbBytes(scope)
		}),
		"bytes": challengeOf(t, p, RelationRegistration, fields, func(tr *Transcript) {
			tr.AbsorbPoint(pt)
			tr.AbsorbScalar(sc)
			tr.AbsorbBytes([]byte("scopE"))
		}),
		"order": challengeOf(t, p, RelationRegistration, fields, func(tr *Transcript) {
			tr.AbsorbBytes(scope)
			tr.AbsorbPoint(pt)
			tr.AbsorbScalar(sc)
		}),
		"omitted": challengeOf(t, p, RelationRegistration, fields, nil),
	}
	for name, c := range cases {
		if c.Equal(base) {
			t.Errorf("%s change did not change the challenge", name)
		}
	}
}

// TestINV_ZK_2_UnambiguousEncoding: length-prefixed fields and absorbs do
// not collide across field boundaries; a scalar is not a byte string of the
// same bytes; an empty string is not nothing.
func TestINV_ZK_2_UnambiguousEncoding(t *testing.T) {
	d1, err := perMessageDigest(RelationRegistration, [][]byte{[]byte("a"), []byte("bc")})
	if err != nil {
		t.Fatal(err)
	}
	d2, err := perMessageDigest(RelationRegistration, [][]byte{[]byte("ab"), []byte("c")})
	if err != nil {
		t.Fatal(err)
	}
	if d1 == d2 {
		t.Fatal("field boundary shift collides in D")
	}
	d3, err := perMessageDigest(RelationRegistration, [][]byte{[]byte(""), []byte("")})
	if err != nil {
		t.Fatal(err)
	}
	d4, err := perMessageDigest(RelationRegistration, nil)
	if err != nil {
		t.Fatal(err)
	}
	if d3 == d4 {
		t.Fatal("two empty fields collide with no fields in D")
	}

	p := testParams(t, 7)
	fields := [][]byte{[]byte("ctx"), mustHex(t, gHex)}
	c1 := challengeOf(t, p, RelationRegistration, fields, func(tr *Transcript) {
		tr.AbsorbBytes([]byte("a"))
		tr.AbsorbBytes([]byte("bc"))
	})
	c2 := challengeOf(t, p, RelationRegistration, fields, func(tr *Transcript) {
		tr.AbsorbBytes([]byte("ab"))
		tr.AbsorbBytes([]byte("c"))
	})
	if c1.Equal(c2) {
		t.Fatal("AbsorbBytes boundary shift collides")
	}

	sc := testScalar(t, 7)
	sb := sc.Bytes()
	c3 := challengeOf(t, p, RelationRegistration, fields, func(tr *Transcript) {
		tr.AbsorbScalar(sc)
	})
	c4 := challengeOf(t, p, RelationRegistration, fields, func(tr *Transcript) {
		tr.AbsorbBytes(sb[:])
	})
	if c3.Equal(c4) {
		t.Fatal("a scalar and a byte string with the same bytes collide")
	}

	c5 := challengeOf(t, p, RelationRegistration, fields, func(tr *Transcript) {
		tr.AbsorbBytes(nil)
	})
	c6 := challengeOf(t, p, RelationRegistration, fields, nil)
	if c5.Equal(c6) {
		t.Fatal("empty AbsorbBytes collides with no absorb")
	}
}

// TestINV_ZK_3_ChallengeDerivation: the challenge is the 48-byte squeeze of
// the sponge seeded with DeriveSessionID(tag), reduced little-endian modulo
// the group order. The expected value is computed here by hand from the
// sponge package.
func TestINV_ZK_3_ChallengeDerivation(t *testing.T) {
	p := testParams(t, 7)
	ctx := []byte("invite-42")
	cvEnc := mustHex(t, gHex)
	pt := mustPointTB(t, gHex)
	sc := testScalar(t, 3)
	scope := []byte("channel-1")

	tag, err := Tag(p, RelationRegistration, ctx, cvEnc)
	if err != nil {
		t.Fatal(err)
	}
	sid := sponge.DeriveSessionID([]byte(tag))
	s, err := sponge.New(sid[:])
	if err != nil {
		t.Fatal(err)
	}
	pe, err := pt.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	s.Absorb(pe[:])
	sb := sc.Bytes()
	s.Absorb(sb[:])
	var l [4]byte
	binary.LittleEndian.PutUint32(l[:], uint32(len(scope)))
	s.Absorb(l[:])
	s.Absorb(scope)
	want, err := group.ScalarFromUniformLE(s.Squeeze(challengeBytes))
	if err != nil {
		t.Fatal(err)
	}

	got := challengeOf(t, p, RelationRegistration, [][]byte{ctx, cvEnc}, func(tr *Transcript) {
		tr.AbsorbPoint(pt)
		tr.AbsorbScalar(sc)
		tr.AbsorbBytes(scope)
	})
	if !got.Equal(want) {
		t.Fatalf("Challenge = %x, want %x", got.Bytes(), want.Bytes())
	}
}

// TestTag_RefusesInvalidInput: zero Params, unknown relation, wrong field
// count, and the identity point (INV-ZK-8) are refused.
func TestTag_RefusesInvalidInput(t *testing.T) {
	p := testParams(t, 0)
	f := mustHex(t, gHex)
	if _, err := Tag(new(params.Params), RelationRegistration, []byte("c"), f); err == nil {
		t.Fatal("zero Params accepted")
	}
	if _, err := Tag(p, Relation("other"), f); err == nil {
		t.Fatal("unknown relation accepted")
	}
	if _, err := Tag(p, RelationRegistration, []byte("c")); err == nil {
		t.Fatal("missing field accepted")
	}
	if _, err := Tag(p, RelationRegistration, []byte("c"), f, []byte("extra")); err == nil {
		t.Fatal("extra field accepted")
	}
	if _, err := New(new(params.Params), RelationRegistration, []byte("c"), f); err == nil {
		t.Fatal("New accepted zero Params")
	}
	tr, err := New(p, RelationRegistration, []byte("c"), f)
	if err != nil {
		t.Fatal(err)
	}
	if err := tr.AbsorbPoint(group.Identity()); err == nil {
		t.Fatal("identity point absorbed")
	}
}

// FuzzTag: Tag never panics, every accepted tag has the fixed length and is
// printable US-ASCII, and New always reaches a challenge.
func FuzzTag(f *testing.F) {
	p, err := params.Generate(0, mustPointTB(f, gHex), mustPointTB(f, negGHex))
	if err != nil {
		f.Fatal(err)
	}
	wantLen := len(ProtocolID) + 1 + len(version) + 1 + 4 + 1 + len(flavorAndSuite) + 1 + 64 + 1 + 64
	f.Add([]byte("ctx"), []byte{0x02, 0x03})
	f.Fuzz(func(t *testing.T, a, b []byte) {
		tag, err := Tag(p, RelationRegistration, a, b)
		if err != nil {
			return // only a field over 4 GiB can be refused
		}
		if len(tag) != wantLen {
			t.Fatalf("tag length %d, want %d", len(tag), wantLen)
		}
		for i := 0; i < len(tag); i++ {
			if tag[i] < 0x21 || tag[i] > 0x7e {
				t.Fatalf("tag byte %d = %#x is not printable US-ASCII", i, tag[i])
			}
		}
		tr, err := New(p, RelationRegistration, a, b)
		if err != nil {
			t.Fatalf("New after Tag: %v", err)
		}
		defer tr.Wipe()
		if _, err := tr.Challenge(); err != nil {
			t.Fatalf("Challenge: %v", err)
		}
	})
}
