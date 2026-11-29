// File: internal/params/params_test.go

package params

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/bathroompillow/anoncreds/internal/group"
)

const (
	// G and -G as compressed points (same vectors as internal/group tests).
	gHex    = "036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
	negGHex = "026b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
)

func mustDecode(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func mustPoint(t *testing.T, h string) group.Point {
	t.Helper()
	p, err := group.PointFromBytes(mustDecode(h))
	if err != nil {
		t.Fatalf("bad test point %q: %v", h, err)
	}
	return p
}

// rawEnc assembles a 72-byte encoding from its fields. Tests use it to build
// encodings that Generate would never produce.
func rawEnc(typ, suite byte, ver, epoch uint16, x0, x1 []byte) []byte {
	enc := make([]byte, EncodedSize)
	enc[0] = typ
	enc[1] = suite
	binary.BigEndian.PutUint16(enc[2:4], ver)
	binary.BigEndian.PutUint16(enc[4:6], epoch)
	copy(enc[6:39], x0)
	copy(enc[39:72], x1)
	return enc
}

func validEncWith(t *testing.T, epoch uint16, x0Hex, x1Hex string) []byte {
	t.Helper()
	return rawEnc(TypeParams, SuiteID, Version, epoch, mustDecode(x0Hex), mustDecode(x1Hex))
}

func validEnc(t *testing.T) []byte { return validEncWith(t, 7, gHex, negGHex) }

func pinSet(t *testing.T, fps ...Fingerprint) Pins {
	t.Helper()
	p, err := NewPins(fps...)
	if err != nil {
		t.Fatalf("NewPins: %v", err)
	}
	return p
}

// TestINV_PAR_1_RoundTrip: Generate and Parse agree, accessors agree with the
// encoding, and epoch boundaries behave.
func TestINV_PAR_1_RoundTrip(t *testing.T) {
	x0 := mustPoint(t, gHex)
	x1 := mustPoint(t, negGHex)

	p, err := Generate(7, x0, x1)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if !p.Valid() {
		t.Fatal("generated Params does not report Valid")
	}
	enc := p.Bytes()
	if want := validEnc(t); !bytes.Equal(enc[:], want) {
		t.Fatalf("Bytes() = %x, want %x", enc, want)
	}
	if p.Epoch() != 7 || !p.X0().Equal(x0) || !p.X1().Equal(x1) {
		t.Fatal("accessors do not round-trip the inputs")
	}

	q, err := Parse(enc[:], pinSet(t, p.Fingerprint()))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if q.Fingerprint() != p.Fingerprint() || q.Bytes() != enc || q.Epoch() != p.Epoch() {
		t.Fatal("Parse does not reproduce the generated set")
	}
	if !q.X0().Equal(x0) || !q.X1().Equal(x1) {
		t.Fatal("parsed points differ from the generated points")
	}

	for _, e := range []uint16{0, 1, 9999} {
		if _, err := Generate(e, x0, x1); err != nil {
			t.Errorf("epoch %d refused: %v", e, err)
		}
	}
	for _, e := range []uint16{10000, 65535} {
		if p, err := Generate(e, x0, x1); p != nil || !errors.Is(err, ErrParams) {
			t.Errorf("epoch %d: got (%v, %v), want (nil, ErrParams)", e, p, err)
		}
	}
}

// TestINV_PAR_1_NonCanonicalRefused: every non-canonical or invalid encoding
// is refused with the one sentinel error. This is the PAR-1 negative table
// plus the I7 individualisation cases (type, suite, version, epoch, bad X0/X1).
func TestINV_PAR_1_NonCanonicalRefused(t *testing.T) {
	good := validEnc(t)
	pins := pinSet(t, fingerprint(good))

	prime := mustDecode("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff")
	x2 := make([]byte, 32)
	x2[31] = 2
	zeros33 := make([]byte, 33)

	with := func(i int, b byte) []byte { e := bytes.Clone(good); e[i] = b; return e }
	set := func(off int, b []byte) []byte { e := bytes.Clone(good); copy(e[off:], b); return e }

	cases := map[string][]byte{
		"nil":                         nil,
		"empty":                       {},
		"short by one":                good[:71],
		"long by one (trailing zero)": append(bytes.Clone(good), 0),
		"wrong type tag 0x00":         with(0, 0x00),
		"wrong type tag 0x11":         with(0, 0x11),
		"wrong suite 0x00":            with(1, 0x00),
		"wrong suite 0x02":            with(1, 0x02),
		"version 0":                   set(2, []byte{0, 0}),
		"version 2":                   set(2, []byte{0, 2}),
		"version 0xffff":              set(2, []byte{0xff, 0xff}),
		"epoch 10000":                 set(4, []byte{0x27, 0x10}),
		"epoch 65535":                 set(4, []byte{0xff, 0xff}),
		"X0 uncompressed prefix 04":   with(6, 0x04),
		"X0 hybrid prefix 06":         with(6, 0x06),
		"X0 zero prefix":              with(6, 0x00),
		"X0 non-canonical x = p":      set(6, append([]byte{0x02}, prime...)),
		"X0 x = 2, prefix 02":         set(6, append([]byte{0x02}, x2...)),
		"X0 x = 2, prefix 03":         set(6, append([]byte{0x03}, x2...)),
		"X1 all zero":                 set(39, zeros33),
		"X1 prefix 05":                with(39, 0x05),
		"X1 non-canonical x = p":      set(39, append([]byte{0x03}, prime...)),
		"X1 x = 2, prefix 02":         set(39, append([]byte{0x02}, x2...)),
	}
	for name, enc := range cases {
		p, err := Parse(enc, pins)
		if p != nil || !errors.Is(err, ErrParams) {
			t.Errorf("%s: got (%v, %v), want (nil, ErrParams)", name, p, err)
		}
	}
}

// TestINV_PAR_2_FingerprintFormat pins the fingerprint construction: SHAKE128
// over the fixed ASCII domain tag and the 72 bytes, first 32 bytes. The tag
// carries the protocol identifier (D14 = SEPKV) and must never change by
// accident.
func TestINV_PAR_2_FingerprintFormat(t *testing.T) {
	const tag = "SEPKV-PARAMS-V01"
	if domainTag != tag {
		t.Fatalf("domainTag = %q, want %q", domainTag, tag)
	}
	enc := validEnc(t)
	sum := sha3.SumSHAKE128(append([]byte(tag), enc...), FingerprintSize)
	var want Fingerprint
	copy(want[:], sum)
	if fingerprint(enc) != want {
		t.Fatalf("fingerprint(enc) = %x, want %x", fingerprint(enc), want)
	}
	p, err := Parse(enc, pinSet(t, want))
	if err != nil {
		t.Fatalf("Parse with the fingerprint it computed: %v", err)
	}
	if p.Fingerprint() != want {
		t.Fatal("Parse did not keep the fingerprint")
	}
}

// TestINV_PAR_2_FingerprintBitSensitivity: flipping any single bit of the 72
// bytes changes the fingerprint. (Decode may refuse the result; the hash is
// checked independently of decode.)
func TestINV_PAR_2_FingerprintBitSensitivity(t *testing.T) {
	enc := validEnc(t)
	base := fingerprint(enc)
	for i := range enc {
		for bit := 0; bit < 8; bit++ {
			mod := bytes.Clone(enc)
			mod[i] ^= 1 << bit
			if fingerprint(mod) == base {
				t.Fatalf("flip byte %d bit %d: fingerprint unchanged", i, bit)
			}
		}
	}
}

// TestINV_PAR_2_Pins: matching pin accepted, unpinned refused, empty set
// refused, two pins accepted, errors undifferentiated.
func TestINV_PAR_2_Pins(t *testing.T) {
	encA := validEncWith(t, 7, gHex, negGHex)
	encB := validEncWith(t, 8, gHex, negGHex)
	fpA, fpB := fingerprint(encA), fingerprint(encB)

	if _, err := Parse(encA, pinSet(t, fpA)); err != nil {
		t.Fatalf("Parse under its own pin: %v", err)
	}
	if p, err := Parse(encB, pinSet(t, fpA)); p != nil || !errors.Is(err, ErrParams) {
		t.Fatalf("unpinned set: got (%v, %v), want (nil, ErrParams)", p, err)
	}
	if p, err := Parse(encA, Pins{}); p != nil || !errors.Is(err, ErrParams) {
		t.Fatalf("empty pin set: got (%v, %v), want (nil, ErrParams)", p, err)
	}
	both := pinSet(t, fpA, fpB)
	if _, err := Parse(encA, both); err != nil {
		t.Fatalf("Parse under first of two pins: %v", err)
	}
	if _, err := Parse(encB, both); err != nil {
		t.Fatalf("Parse under second of two pins: %v", err)
	}
}

// TestINV_PAR_4_NoSilentSubstitution: distinct parameter sets have distinct
// fingerprints and a set is refused under another set's pin, including when
// only the epoch or only one point differs. (The proof-level half of PAR-4
// comes with the transcript builder.)
func TestINV_PAR_4_NoSilentSubstitution(t *testing.T) {
	x0 := mustPoint(t, gHex)
	x1 := mustPoint(t, negGHex)
	a, err := Generate(7, x0, x1)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Generate(8, x0, x1)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Generate(7, x1, x0)
	if err != nil {
		t.Fatal(err)
	}
	if a.Fingerprint() == b.Fingerprint() || a.Fingerprint() == c.Fingerprint() || b.Fingerprint() == c.Fingerprint() {
		t.Fatal("distinct parameter sets share a fingerprint")
	}
	aEnc := a.Bytes()
	if p, err := Parse(aEnc[:], pinSet(t, b.Fingerprint())); p != nil || !errors.Is(err, ErrParams) {
		t.Fatalf("set A accepted under pin of B: (%v, %v)", p, err)
	}
	if p, err := Parse(aEnc[:], pinSet(t, c.Fingerprint())); p != nil || !errors.Is(err, ErrParams) {
		t.Fatalf("set A accepted under pin of C: (%v, %v)", p, err)
	}
	a2, err := Generate(7, x0, x1)
	if err != nil {
		t.Fatal(err)
	}
	if a2.Fingerprint() != a.Fingerprint() {
		t.Fatal("Generate is not deterministic")
	}
}

// TestINV_PAR_5_Immutable: the input slice and copies returned by accessors
// cannot change a Params.
func TestINV_PAR_5_Immutable(t *testing.T) {
	enc := validEnc(t)
	orig := bytes.Clone(enc)
	p, err := Parse(enc, pinSet(t, fingerprint(enc)))
	if err != nil {
		t.Fatal(err)
	}
	enc[10] ^= 0xff
	if got := p.Bytes(); !bytes.Equal(got[:], orig) {
		t.Fatal("mutating the input slice changed Params")
	}
	out := p.Bytes()
	out[10] ^= 0xff
	if got := p.Bytes(); !bytes.Equal(got[:], orig) {
		t.Fatal("mutating a returned copy changed Params")
	}
}

// TestINV_PAR_6_UnknownSuiteOrVersionNotPinnedIntoExistence: an encoding with
// an unknown suite or version is refused even if its fingerprint is pinned.
// There is no path by which a pin can enable an unknown suite.
func TestINV_PAR_6_UnknownSuiteOrVersionNotPinnedIntoExistence(t *testing.T) {
	x0 := mustDecode(gHex)
	x1 := mustDecode(negGHex)
	for name, enc := range map[string][]byte{
		"suite 2":   rawEnc(TypeParams, 2, Version, 7, x0, x1),
		"version 2": rawEnc(TypeParams, SuiteID, 2, 7, x0, x1),
	} {
		if p, err := Parse(enc, pinSet(t, fingerprint(enc))); p != nil || !errors.Is(err, ErrParams) {
			t.Errorf("%s: accepted unknown set: (%v, %v)", name, p, err)
		}
	}
}

// TestINV_PAR_7_BoundedPins: at most two pins; zero refused; duplicates
// collapse.
func TestINV_PAR_7_BoundedPins(t *testing.T) {
	var f [3]Fingerprint
	for i := range f {
		f[i][0] = byte(i + 1)
	}
	if p, err := NewPins(); err != ErrParams || p != (Pins{}) {
		t.Fatalf("NewPins() = (%v, %v), want (zero, ErrParams)", p, err)
	}
	if _, err := NewPins(f[0]); err != nil {
		t.Fatalf("one pin: %v", err)
	}
	if _, err := NewPins(f[0], f[1]); err != nil {
		t.Fatalf("two pins: %v", err)
	}
	if _, err := NewPins(f[0], f[1], f[2]); !errors.Is(err, ErrParams) {
		t.Fatal("third pin accepted")
	}
	dup, err := NewPins(f[0], f[0])
	if err != nil || dup.Len() != 1 {
		t.Fatalf("duplicate pins: len %d, err %v", dup.Len(), err)
	}
}

// TestINV_PAR_8_FailClosed: no pin, a nil input, a bad epoch or an identity
// point yields nil and ErrParams, and the zero value of Params is not valid.
func TestINV_PAR_8_FailClosed(t *testing.T) {
	enc := validEnc(t)
	if p, err := Parse(enc, Pins{}); p != nil || !errors.Is(err, ErrParams) {
		t.Fatalf("empty pin set: (%v, %v)", p, err)
	}
	if p, err := Parse(nil, pinSet(t, fingerprint(enc))); p != nil || !errors.Is(err, ErrParams) {
		t.Fatalf("nil encoding: (%v, %v)", p, err)
	}
	x0 := mustPoint(t, gHex)
	x1 := mustPoint(t, negGHex)
	if p, err := Generate(10000, x0, x1); p != nil || !errors.Is(err, ErrParams) {
		t.Fatalf("epoch 10000: (%v, %v)", p, err)
	}
	if p, err := Generate(0, group.Identity(), x1); p != nil || !errors.Is(err, ErrParams) {
		t.Fatalf("identity X0: (%v, %v)", p, err)
	}
	if p, err := Generate(0, x0, group.Identity()); p != nil || !errors.Is(err, ErrParams) {
		t.Fatalf("identity X1: (%v, %v)", p, err)
	}
	var zero Params
	if zero.Valid() {
		t.Fatal("zero Params reports Valid")
	}
	var nilP *Params
	if nilP.Valid() || nilP.Epoch() != 0 || !nilP.X0().IsIdentity() || nilP.Fingerprint() != (Fingerprint{}) {
		t.Fatal("nil Params accessors do not return zero values")
	}
}

// FuzzDecode: the decoder never panics and any accepted input re-encodes
// identically (PAR-1 fuzz target).
func FuzzDecode(f *testing.F) {
	f.Add(rawEnc(TypeParams, SuiteID, Version, 0, mustDecode(gHex), mustDecode(negGHex)))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, enc []byte) {
		p, err := decode(enc)
		if err != nil {
			if p != nil {
				t.Fatal("decode returned params together with an error")
			}
			return
		}
		b := p.Bytes()
		if !bytes.Equal(b[:], enc) {
			t.Fatal("accepted input does not re-encode identically")
		}
		if p.Fingerprint() != fingerprint(enc) {
			t.Fatal("fingerprint mismatch")
		}
		pins, err := NewPins(p.Fingerprint())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Parse(enc, pins); err != nil {
			t.Fatalf("Parse refused its own fingerprint: %v", err)
		}
	})
}
