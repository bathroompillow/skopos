// File: internal/group/group_test.go
package group

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"math/rand"
	"os"
	"strings"
	"testing"

	"github.com/bathroompillow/anoncreds/internal/h2c"
)

const (
	opsFile = "../../testdata/vectors/p256_ops.txt"
	rfcFile = "../../testdata/vectors/rfc9380_p256.txt"

	nHex = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"
	pHex = "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"
	gHex = "036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
)

func bigHex(s string) *big.Int { n, _ := new(big.Int).SetString(s, 16); return n }

var (
	order = bigHex(nHex)
	prime = bigHex(pHex)
)

func be32(n *big.Int) []byte { return n.FillBytes(make([]byte, 32)) }

func mustHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

type vector map[string][]string

func (v vector) one(k string) string {
	if s := v[k]; len(s) == 1 {
		return s[0]
	}
	return ""
}

// readVectors parses the shared vector files (see their headers).
func readVectors(t *testing.T, path string) []vector {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("cannot read %s: %v", path, err)
	}
	var out []vector
	cur := vector{}
	flush := func() {
		if len(cur) > 0 {
			out = append(out, cur)
			cur = vector{}
		}
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		key, value, ok := strings.Cut(line, " = ")
		if !ok {
			key, value = strings.TrimSuffix(strings.TrimSpace(line), " ="), ""
		}
		k := strings.TrimSpace(key)
		cur[k] = append(cur[k], strings.TrimSpace(value))
	}
	flush()
	return out
}

// ---------------------------------------------------------------- scalars

// INV-ENC-3: one accepted encoding per scalar: exactly 32 bytes, below n.
func TestINV_ENC_3_ScalarFromBytesStrict(t *testing.T) {
	bad := map[string][]byte{
		"nil":            nil,
		"empty":          {},
		"31 bytes":       make([]byte, 31),
		"33 bytes":       make([]byte, 33),
		"n":              be32(order),
		"n+1":            be32(new(big.Int).Add(order, big.NewInt(1))),
		"2^256-1":        bytes.Repeat([]byte{0xff}, 32),
		"n with 1 extra": append(be32(new(big.Int).Sub(order, big.NewInt(1))), 0),
		// The same scalar with leading zero bytes must not be a second encoding.
		"33 bytes, leading zero":  append([]byte{0}, be32(big.NewInt(5))...),
		"64 bytes, leading zeros": append(make([]byte, 32), be32(big.NewInt(5))...),
		"40 bytes, leading zeros": append(make([]byte, 8), be32(big.NewInt(1))...),
	}
	for name, b := range bad {
		if _, err := ScalarFromBytes(b); !errors.Is(err, ErrScalarEncoding) {
			t.Errorf("%s: got %v, want ErrScalarEncoding", name, err)
		}
	}
	for name, v := range map[string]*big.Int{
		"0": big.NewInt(0), "1": big.NewInt(1), "n-1": new(big.Int).Sub(order, big.NewInt(1)),
	} {
		s, err := ScalarFromBytes(be32(v))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got := s.Bytes(); !bytes.Equal(got[:], be32(v)) {
			t.Errorf("%s: round trip changed the value", name)
		}
	}
}

// Scalar arithmetic is compared with math/big on edge values and on seeded
// random values.
func TestScalarArithmeticDifferential(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	vals := []*big.Int{
		big.NewInt(0), big.NewInt(1), big.NewInt(2),
		new(big.Int).Sub(order, big.NewInt(2)), new(big.Int).Sub(order, big.NewInt(1)),
	}
	for i := 0; i < 400; i++ {
		b := make([]byte, 32)
		rng.Read(b)
		vals = append(vals, new(big.Int).Mod(new(big.Int).SetBytes(b), order))
	}
	mk := func(n *big.Int) Scalar {
		s, err := ScalarFromBytes(be32(n))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	check := func(name string, got Scalar, want *big.Int) {
		t.Helper()
		want = new(big.Int).Mod(want, order)
		if g := got.Bytes(); !bytes.Equal(g[:], be32(want)) {
			t.Fatalf("%s: got %x, want %x", name, g, be32(want))
		}
	}
	for i, a := range vals {
		b := vals[(i*7+3)%len(vals)]
		sa, sb := mk(a), mk(b)
		check("add", sa.Add(sb), new(big.Int).Add(a, b))
		check("sub", sa.Sub(sb), new(big.Int).Sub(a, b))
		check("mul", sa.Mul(sb), new(big.Int).Mul(a, b))
		check("neg", sa.Neg(), new(big.Int).Neg(a))
		if sa.IsZero() != (a.Sign() == 0) {
			t.Fatalf("IsZero wrong for %x", a)
		}
		if sa.Equal(sb) != (a.Cmp(b) == 0) {
			t.Fatalf("Equal wrong for %x %x", a, b)
		}
	}
}

// INV-RNG-1, INV-RNG-4: scalars come from at least 48 bytes reduced mod n.
// The 48-byte value 0xf860... is the DecodeUint vector of
// draft-irtf-cfrg-fiat-shamir-04 appendix C.3 (little-endian, mod the order).
func TestINV_RNG_4_ScalarFromUniformLE(t *testing.T) {
	buf := mustHex(t, "7124d02b7cdfec99c4033dfd05624cfe2ff3af2c0e71656f770e676bd36de622"+
		"8f85fcb39f34f7bfc24c9f54ab35ddba")
	s, err := ScalarFromUniformLE(buf)
	if err != nil {
		t.Fatal(err)
	}
	want := bigHex("f860997c65f8dabecbcc3459a7b89bf69301b19fa1a0e036eb0d132724436d4f")
	if got := s.Bytes(); !bytes.Equal(got[:], be32(want)) {
		t.Errorf("FS-04 C.3 vector: got %x", got)
	}

	rng := rand.New(rand.NewSource(2))
	for _, n := range []int{48, 49, 56, 63, 64} {
		for i := 0; i < 60; i++ {
			b := make([]byte, n)
			rng.Read(b)
			if i == 0 {
				for j := range b {
					b[j] = 0xff
				}
			}
			if i == 1 {
				for j := range b {
					b[j] = 0
				}
			}
			le := make([]byte, n) // reverse to big-endian for math/big
			for j := range b {
				le[n-1-j] = b[j]
			}
			want := new(big.Int).Mod(new(big.Int).SetBytes(le), order)
			got, err := ScalarFromUniformLE(b)
			if err != nil {
				t.Fatalf("len %d: %v", n, err)
			}
			if g := got.Bytes(); !bytes.Equal(g[:], be32(want)) {
				t.Fatalf("len %d: got %x, want %x", n, g, be32(want))
			}
		}
	}
	for _, n := range []int{0, 1, 32, 47, 65, 100} {
		if _, err := ScalarFromUniformLE(make([]byte, n)); !errors.Is(err, ErrWideLength) {
			t.Errorf("length %d: got %v, want ErrWideLength", n, err)
		}
	}
}

type fixedReader struct{ b []byte }

func (r *fixedReader) Read(p []byte) (int, error) {
	n := copy(p, r.b)
	r.b = r.b[n:]
	if n == 0 && len(p) > 0 {
		return 0, errors.New("exhausted")
	}
	return n, nil
}

type failReader struct{}

func (failReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

// INV-RNG-2: a failing or short source is an error, never a value.
func TestINV_RNG_2_RandomFailuresAreErrors(t *testing.T) {
	if _, err := RandomScalar(failReader{}); !errors.Is(err, ErrRandom) {
		t.Errorf("RandomScalar with a failing reader: %v", err)
	}
	if _, err := RandomNonzeroScalar(failReader{}); !errors.Is(err, ErrRandom) {
		t.Errorf("RandomNonzeroScalar with a failing reader: %v", err)
	}
	if _, err := RandomScalar(&fixedReader{make([]byte, 10)}); !errors.Is(err, ErrRandom) {
		t.Errorf("RandomScalar with a short reader: %v", err)
	}
	if _, err := RandomNonzeroScalar(&fixedReader{make([]byte, 47)}); !errors.Is(err, ErrRandom) {
		t.Errorf("RandomNonzeroScalar with a short reader: %v", err)
	}
}

// The nonzero sampler maps 48 uniform bytes to (x mod (n-1)) + 1, which is
// uniform on [1, n-1] with negligible bias and needs no retry.
func TestINV_KEY_1_RandomNonzeroScalar(t *testing.T) {
	zero, err := RandomNonzeroScalar(&fixedReader{make([]byte, 48)})
	if err != nil {
		t.Fatal(err)
	}
	if g := zero.Bytes(); !bytes.Equal(g[:], be32(big.NewInt(1))) {
		t.Errorf("all-zero input: got %x, want 1", g)
	}
	ones := bytes.Repeat([]byte{0xff}, 48)
	s, err := RandomNonzeroScalar(&fixedReader{ones})
	if err != nil {
		t.Fatal(err)
	}
	x := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 384), big.NewInt(1))
	nm1 := new(big.Int).Sub(order, big.NewInt(1))
	want := new(big.Int).Add(new(big.Int).Mod(x, nm1), big.NewInt(1))
	if g := s.Bytes(); !bytes.Equal(g[:], be32(want)) {
		t.Errorf("all-ones input: got %x, want %x", g, be32(want))
	}
	rng := rand.New(rand.NewSource(3))
	for i := 0; i < 200; i++ {
		b := make([]byte, 48)
		rng.Read(b)
		s, err := RandomNonzeroScalar(&fixedReader{b})
		if err != nil || s.IsZero() {
			t.Fatalf("nonzero sampler returned zero or an error: %v", err)
		}
		le := make([]byte, 48)
		for j := range b {
			le[47-j] = b[j]
		}
		_ = le
	}
	z, err := RandomScalar(&fixedReader{make([]byte, 48)})
	if err != nil || !z.IsZero() {
		t.Errorf("RandomScalar on zero input must be zero: %v", err)
	}
}

// INV-SEC-1: secret-bearing types print as redacted in every format.
func TestINV_SEC_1_ScalarIsRedacted(t *testing.T) {
	s, _ := ScalarFromBytes(be32(bigHex("deadbeefcafebabe0123456789abcdef0123456789abcdef0123456789abcdef")))
	for _, f := range []string{"%v", "%+v", "%#v", "%s", "%x", "%X", "%d", "%q"} {
		out := fmt.Sprintf(f, s)
		if !strings.Contains(out, "redacted") {
			t.Errorf("%s printed %q", f, out)
		}
		if strings.Contains(strings.ToLower(out), "deadbeef") {
			t.Errorf("%s leaked the value: %q", f, out)
		}
	}
	if strings.Contains(fmt.Sprint(struct{ S Scalar }{s}), "deadbeef") {
		t.Error("a struct holding a scalar leaked it")
	}
}

// INV-SEC-3 (best effort): Wipe clears the value.
func TestINV_SEC_3_ScalarWipe(t *testing.T) {
	s, _ := ScalarFromBytes(be32(big.NewInt(12345)))
	s.Wipe()
	if !s.IsZero() {
		t.Error("Wipe did not clear the scalar")
	}
}

// ----------------------------------------------------------------- points

// INV-ENC-1, INV-ENC-2, INV-ENC-3, INV-ENC-8: compressed points only, valid,
// not the identity, one encoding each.
func TestINV_ENC_8_PointFromBytesStrict(t *testing.T) {
	g := mustHex(t, gHex)
	x := g[1:]
	uncompressed := append([]byte{0x04}, mustHex(t,
		"6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"+
			"4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")...)
	with := func(prefix byte, rest []byte) []byte { return append([]byte{prefix}, rest...) }
	bad := map[string][]byte{
		"nil": nil, "empty": {}, "one zero byte (SEC 1 identity)": {0x00},
		"33 zero bytes": make([]byte, 33), "32 bytes": g[:32], "34 bytes": append(append([]byte{}, g...), 0),
		"65-byte uncompressed generator": uncompressed,
		"prefix 04 on 33 bytes":          with(0x04, x), "prefix 05": with(0x05, x),
		"prefix 06 (hybrid)": with(0x06, x), "prefix 07 (hybrid)": with(0x07, x),
		"prefix 00 with x": with(0x00, x), "prefix 01": with(0x01, x), "prefix ff": with(0xff, x),
		"x = p":                       with(0x02, be32(prime)),
		"x = p + 5":                   with(0x02, be32(new(big.Int).Add(prime, big.NewInt(5)))),
		"x = 2^256-1":                 with(0x03, bytes.Repeat([]byte{0xff}, 32)),
		"x = 2 (no point), prefix 02": with(0x02, be32(big.NewInt(2))),
		"x = 2 (no point), prefix 03": with(0x03, be32(big.NewInt(2))),
	}
	for name, b := range bad {
		if _, err := PointFromBytes(b); !errors.Is(err, ErrPointEncoding) {
			t.Errorf("%s: got %v, want ErrPointEncoding", name, err)
		}
	}
	for _, enc := range [][]byte{g, with(0x02, x)} { // G and -G
		p, err := PointFromBytes(enc)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := p.Bytes(); err != nil || !bytes.Equal(got[:], enc) {
			t.Errorf("round trip of %x failed: %x %v", enc, got, err)
		}
	}
}

func parsePoint(t *testing.T, s string) Point {
	t.Helper()
	if s == "identity" {
		return Identity()
	}
	p, err := PointFromBytes(mustHex(t, s))
	if err != nil {
		t.Fatalf("vector point %s: %v", s, err)
	}
	return p
}

func encodePoint(t *testing.T, p Point) string {
	t.Helper()
	if p.IsIdentity() {
		if _, err := p.Bytes(); !errors.Is(err, ErrIdentity) {
			t.Fatalf("Bytes of the identity: got %v, want ErrIdentity", err)
		}
		return "identity"
	}
	b, err := p.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b[:])
}

// Scalar multiplication, addition and negation against the independent Python
// reference, including the identity and the exceptional cases.
func TestPointOperationVectors(t *testing.T) {
	ran := 0
	for _, v := range readVectors(t, opsFile) {
		id := v.one("Id")
		var got Point
		switch v.one("Function") {
		case "ScalarMult":
			k, err := ScalarFromBytes(mustHex(t, v.one("K")))
			if err != nil {
				t.Fatalf("%s: %v", id, err)
			}
			got = parsePoint(t, v.one("P")).ScalarMult(k)
		case "Add":
			got = parsePoint(t, v.one("P")).Add(parsePoint(t, v.one("Q")))
		case "Neg":
			got = parsePoint(t, v.one("P")).Neg()
		default:
			t.Fatalf("%s: unknown function", id)
		}
		if enc := encodePoint(t, got); enc != v.one("R") {
			t.Errorf("%s: got %s, want %s", id, enc, v.one("R"))
		}
		ran++
	}
	if ran < 70 {
		t.Fatalf("only %d vectors ran", ran)
	}
}

func TestIdentityAndEquality(t *testing.T) {
	var zero Point // the zero value is the identity
	if !zero.IsIdentity() || !Identity().IsIdentity() || Generator().IsIdentity() {
		t.Error("identity detection wrong")
	}
	if !zero.Equal(Identity()) || Generator().Equal(Identity()) || !Generator().Equal(Generator()) {
		t.Error("Equal wrong")
	}
	g := Generator()
	if !g.Sub(g).IsIdentity() || !g.Add(g.Neg()).IsIdentity() {
		t.Error("P - P must be the identity")
	}
	two, _ := ScalarFromBytes(be32(big.NewInt(2)))
	if !g.Add(g).Equal(g.ScalarMult(two)) {
		t.Error("P + P != 2P")
	}
}

// The operations must not change their operands.
func TestPointOperationsDoNotMutate(t *testing.T) {
	g := Generator()
	three, _ := ScalarFromBytes(be32(big.NewInt(3)))
	h := g.ScalarMult(three)
	before := encodePoint(t, g) + encodePoint(t, h)
	_ = g.Add(h)
	_ = g.Sub(h)
	_ = g.Neg()
	_ = g.ScalarMult(three)
	if after := encodePoint(t, g) + encodePoint(t, h); after != before {
		t.Error("an operation changed an operand")
	}
}

// A hash-to-curve result enters the group only through the validating decoder.
func TestPointFromH2C(t *testing.T) {
	ran := 0
	for _, v := range readVectors(t, rfcFile) {
		if v.one("Function") != "HashToCurve" {
			continue
		}
		pt, err := h2c.HashToCurveP256(mustHex(t, v.one("Msg")), []byte(v.one("Dst")))
		if err != nil {
			t.Fatal(err)
		}
		p, err := PointFromH2C(pt)
		if err != nil {
			t.Fatalf("%s: %v", v.one("Id"), err)
		}
		y := bigHex(v.one("Py"))
		want := append([]byte{byte(2 + y.Bit(0))}, be32(bigHex(v.one("Px")))...)
		if got, _ := p.Bytes(); !bytes.Equal(got[:], want) {
			t.Errorf("%s: got %x, want %x", v.one("Id"), got, want)
		}
		ran++
	}
	if ran != 5 {
		t.Fatalf("ran %d vectors, want 5", ran)
	}
	var off h2c.Point // all zero: not a point of the curve
	if _, err := PointFromH2C(off); !errors.Is(err, ErrPointEncoding) {
		t.Errorf("an off-curve h2c point was accepted: %v", err)
	}
}

// ------------------------------------------------------------------ fuzz

// Whatever PointFromBytes accepts re-encodes to the same bytes, is not the
// identity, and nothing panics.
func FuzzPointFromBytes(f *testing.F) {
	f.Add(mustHex(f, gHex))
	f.Add([]byte{0x00})
	f.Add(make([]byte, 33))
	f.Add(append([]byte{0x04}, make([]byte, 64)...))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := PointFromBytes(b)
		if err != nil {
			return
		}
		if p.IsIdentity() {
			t.Fatal("accepted the identity")
		}
		enc, err := p.Bytes()
		if err != nil || !bytes.Equal(enc[:], b) {
			t.Fatalf("round trip changed %x to %x (%v)", b, enc, err)
		}
	})
}

// Whatever ScalarFromBytes accepts is canonical and below n.
func FuzzScalarFromBytes(f *testing.F) {
	f.Add(be32(big.NewInt(1)))
	f.Add(be32(order))
	f.Add(append([]byte{0}, be32(big.NewInt(1))...))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := ScalarFromBytes(b)
		if err != nil {
			return
		}
		enc := s.Bytes()
		if !bytes.Equal(enc[:], b) || new(big.Int).SetBytes(b).Cmp(order) >= 0 {
			t.Fatalf("accepted a non-canonical scalar %x", b)
		}
	})
}

// Differential fuzzing of the arithmetic against math/big.
func FuzzScalarArithmetic(f *testing.F) {
	f.Add(make([]byte, 48), make([]byte, 48))
	f.Add(bytes.Repeat([]byte{0xff}, 48), bytes.Repeat([]byte{0x01}, 48))
	f.Fuzz(func(t *testing.T, a, b []byte) {
		sa, errA := ScalarFromUniformLE(a)
		sb, errB := ScalarFromUniformLE(b)
		if errA != nil || errB != nil {
			return
		}
		rev := func(x []byte) *big.Int {
			r := make([]byte, len(x))
			for i := range x {
				r[len(x)-1-i] = x[i]
			}
			return new(big.Int).Mod(new(big.Int).SetBytes(r), order)
		}
		x, y := rev(a), rev(b)
		for name, pair := range map[string][2]interface{}{
			"add": {sa.Add(sb), new(big.Int).Add(x, y)},
			"sub": {sa.Sub(sb), new(big.Int).Sub(x, y)},
			"mul": {sa.Mul(sb), new(big.Int).Mul(x, y)},
		} {
			got := pair[0].(Scalar).Bytes()
			want := be32(new(big.Int).Mod(pair[1].(*big.Int), order))
			if !bytes.Equal(got[:], want) {
				t.Fatalf("%s mismatch", name)
			}
		}
	})
}
