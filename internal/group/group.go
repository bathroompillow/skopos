// File: internal/group/group.go

// Package group is the P-256 group and scalar layer. Everything above it
// (parameters, proofs, credentials) handles only the validated types defined
// here, so no unvalidated point or scalar can reach the protocol code
// (INV-API-1).
//
// Points are filippo.io/nistec values (constant-time, complete arithmetic, no
// way to represent an invalid point). Scalars are values modulo the group order
// n, held in canonical 32-byte big-endian form and computed with
// filippo.io/bigmod, whose arithmetic is constant-time. math/big never touches
// a scalar, because scalars include secrets (the holder's k, nonces, the
// server's keys).
//
// Decoding is strict (INV-ENC-1, -2, -3, -8). A point is accepted only in its
// compressed SEC 1 form: exactly 33 bytes, prefix 02 or 03, canonical
// coordinate, on the curve, and not the identity. The underlying library also
// accepts the uncompressed, hybrid and identity forms, so this layer checks the
// form itself first. A scalar is accepted only as exactly 32 bytes below n.
package group

import (
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"filippo.io/bigmod"
	"filippo.io/nistec"

	"github.com/bathroompillow/anoncreds/internal/h2c"
)

const (
	// ScalarSize is the size of an encoded scalar in bytes.
	ScalarSize = 32
	// PointSize is the size of an encoded (compressed) point in bytes.
	PointSize = 33

	uniformMin = 48 // Ns + 16, so the reduction bias is below 2^-128 (INV-RNG-1)
	uniformMax = 64
)

var (
	// ErrScalarEncoding is returned for any scalar that is not exactly 32
	// bytes below the group order.
	ErrScalarEncoding = errors.New("group: invalid scalar encoding")
	// ErrPointEncoding is returned for any point that is not a valid, non-identity,
	// compressed P-256 point.
	ErrPointEncoding = errors.New("group: invalid point encoding")
	// ErrIdentity is returned when an operation needs a point other than the
	// identity, such as encoding it.
	ErrIdentity = errors.New("group: the point is the identity")
	// ErrRandom is returned when the randomness source fails or is short.
	ErrRandom = errors.New("group: randomness source failed")
	// ErrWideLength is returned for a wide value that is not 48 to 64 bytes.
	ErrWideLength = errors.New("group: wide input must be 48 to 64 bytes")
)

// Moduli. They are built once and never modified afterwards (a bigmod.Modulus
// is read-only), so they are constants in effect, not mutable state (INV-API-3).
var (
	nMod    = mustModulus(hexBytes("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"))
	nMinus1 = mustModulus(hexBytes("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550"))
	// 2^512 + 1: odd, and larger than any 64-byte value, so any such value can be
	// loaded into a Nat and then reduced with Mod (decision D15).
	wideMod = mustModulus(append(append([]byte{1}, make([]byte, 63)...), 1))
)

func hexBytes(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic("group: bad constant")
	}
	return b
}

func mustModulus(b []byte) *bigmod.Modulus {
	m, err := bigmod.NewModulus(b)
	if err != nil {
		panic("group: bad modulus")
	}
	return m
}

// Scalar is an integer modulo the group order n, in [0, n-1]. The zero value is
// the scalar 0. A Scalar prints as redacted in every format (INV-SEC-1).
type Scalar struct {
	b [ScalarSize]byte // canonical big-endian
}

// ScalarFromBytes decodes a scalar. It accepts exactly 32 bytes below n and
// nothing else, so each scalar has one encoding.
func ScalarFromBytes(b []byte) (Scalar, error) {
	if len(b) != ScalarSize {
		return Scalar{}, ErrScalarEncoding
	}
	if _, err := bigmod.NewNat().SetBytes(b, nMod); err != nil {
		return Scalar{}, ErrScalarEncoding
	}
	var s Scalar
	copy(s.b[:], b)
	return s, nil
}

// ScalarFromUniformLE reduces a little-endian integer of 48 to 64 bytes modulo
// n. With 48 or more uniform bytes the result is uniform up to a bias below
// 2^-128. This is the Fiat-Shamir DecodeField (draft-irtf-cfrg-fiat-shamir-04
// appendix A.1.2) and the way random scalars are made. It takes no branch on
// the value.
func ScalarFromUniformLE(b []byte) (Scalar, error) {
	if len(b) < uniformMin || len(b) > uniformMax {
		return Scalar{}, ErrWideLength
	}
	return reduceLE(b), nil
}

// wideNat loads a little-endian value of at most 64 bytes into a Nat sized for
// the helper modulus.
func wideNat(b []byte) *bigmod.Nat {
	be := make([]byte, len(b))
	for i := range b {
		be[len(b)-1-i] = b[i]
	}
	x, err := bigmod.NewNat().SetBytes(be, wideMod)
	clear(be)
	if err != nil {
		panic("group: internal error: wide value does not fit") // 2^512 + 1 exceeds any 64-byte value
	}
	return x
}

func reduceLE(b []byte) Scalar {
	x := wideNat(b)
	return fromNat(bigmod.NewNat().Mod(x, nMod))
}

func fromNat(x *bigmod.Nat) Scalar {
	var s Scalar
	copy(s.b[:], x.Bytes(nMod))
	return s
}

func (s Scalar) nat() *bigmod.Nat {
	x, err := bigmod.NewNat().SetBytes(s.b[:], nMod)
	if err != nil {
		panic("group: internal error: scalar is not canonical") // unreachable: constructors enforce it
	}
	return x
}

// RandomScalar returns a uniform scalar in [0, n-1] from r, which must supply
// at least 48 bytes. A short read or a read error is ErrRandom, never a value
// (INV-RNG-2).
func RandomScalar(r io.Reader) (Scalar, error) {
	var buf [uniformMin]byte
	defer clear(buf[:])
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return Scalar{}, ErrRandom
	}
	return reduceLE(buf[:]), nil
}

// RandomNonzeroScalar returns a uniform scalar in [1, n-1]. It computes
// (x mod (n-1)) + 1 from 48 bytes, so it needs no retry loop whose length would
// depend on the random input (INV-RNG-4), and the bias stays below 2^-128.
func RandomNonzeroScalar(r io.Reader) (Scalar, error) {
	var buf [uniformMin]byte
	defer clear(buf[:])
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return Scalar{}, ErrRandom
	}
	y := bigmod.NewNat().Mod(wideNat(buf[:]), nMinus1) // y < n-1
	one, err := bigmod.NewNat().SetBytes(append(make([]byte, ScalarSize-1), 1), nMod)
	if err != nil {
		panic("group: internal error: constant 1")
	}
	return fromNat(y.Add(one, nMod)), nil // y + 1 <= n-1, already reduced
}

// Bytes returns the canonical 32-byte big-endian encoding.
func (s Scalar) Bytes() [ScalarSize]byte { return s.b }

// Add returns s + t mod n.
func (s Scalar) Add(t Scalar) Scalar { return fromNat(s.nat().Add(t.nat(), nMod)) }

// Sub returns s - t mod n.
func (s Scalar) Sub(t Scalar) Scalar { return fromNat(s.nat().Sub(t.nat(), nMod)) }

// Mul returns s * t mod n.
func (s Scalar) Mul(t Scalar) Scalar { return fromNat(s.nat().Mul(t.nat(), nMod)) }

// Neg returns -s mod n.
func (s Scalar) Neg() Scalar { return Scalar{}.Sub(s) }

// IsZero reports whether s is 0, in constant time.
func (s Scalar) IsZero() bool {
	var zero [ScalarSize]byte
	return subtle.ConstantTimeCompare(s.b[:], zero[:]) == 1
}

// Equal reports whether s and t are equal, in constant time.
func (s Scalar) Equal(t Scalar) bool { return subtle.ConstantTimeCompare(s.b[:], t.b[:]) == 1 }

// Wipe overwrites the value. Go gives no guarantee about copies made elsewhere,
// so this is best effort (INV-SEC-3).
func (s *Scalar) Wipe() { clear(s.b[:]) }

// Format prints every verb as redacted, so a secret scalar cannot reach a log
// or an error message by accident (INV-SEC-1).
func (Scalar) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, "scalar(redacted)") }

// String is redacted.
func (Scalar) String() string { return "scalar(redacted)" }

// GoString is redacted.
func (Scalar) GoString() string { return "scalar(redacted)" }

// Point is a point of P-256, possibly the identity (the result of an
// operation can be). The zero value is the identity. Values reach the outside
// only through PointFromBytes and PointFromH2C, which reject the identity.
type Point struct {
	p *nistec.P256Point
}

func (P Point) raw() *nistec.P256Point {
	if P.p == nil {
		return nistec.NewP256Point()
	}
	return P.p
}

// Identity returns the point at infinity.
func Identity() Point { return Point{nistec.NewP256Point()} }

// Generator returns the standard generator G.
func Generator() Point { return Point{nistec.NewP256Point().SetGenerator()} }

// PointFromBytes decodes a compressed point. It accepts exactly 33 bytes with a
// prefix of 02 or 03, a canonical coordinate that lies on the curve, and
// nothing else: not the identity, not the uncompressed or hybrid forms, not a
// longer or shorter string. P-256 has prime order, so a valid point needs no
// subgroup check.
func PointFromBytes(b []byte) (Point, error) {
	if len(b) != PointSize || (b[0] != 0x02 && b[0] != 0x03) {
		return Point{}, ErrPointEncoding
	}
	p, err := nistec.NewP256Point().SetBytes(b)
	if err != nil || p.IsInfinity() == 1 {
		return Point{}, ErrPointEncoding
	}
	return Point{p}, nil
}

// PointFromH2C turns a hash-to-curve result into a Point through the
// validating decoder, as a second check on the output of that package.
func PointFromH2C(pt h2c.Point) (Point, error) {
	enc := pt.SEC1Uncompressed()
	p, err := nistec.NewP256Point().SetBytes(enc[:])
	if err != nil || p.IsInfinity() == 1 {
		return Point{}, ErrPointEncoding
	}
	return Point{p}, nil
}

// Bytes returns the compressed encoding, or ErrIdentity for the identity,
// which has no compressed form here.
func (P Point) Bytes() ([PointSize]byte, error) {
	var out [PointSize]byte
	if P.IsIdentity() {
		return out, ErrIdentity
	}
	copy(out[:], P.raw().BytesCompressed())
	return out, nil
}

// IsIdentity reports whether P is the point at infinity.
func (P Point) IsIdentity() bool { return P.p == nil || P.p.IsInfinity() == 1 }

// Equal reports whether P and Q are the same point.
func (P Point) Equal(Q Point) bool { return P.raw().Equal(Q.raw()) == 1 }

// Add returns P + Q. The formulas are complete: doubling, the identity and
// P + (-P) need no special handling.
func (P Point) Add(Q Point) Point {
	return Point{nistec.NewP256Point().Add(P.raw(), Q.raw())}
}

// Neg returns -P.
func (P Point) Neg() Point { return Point{nistec.NewP256Point().Negate(P.raw())} }

// Sub returns P - Q.
func (P Point) Sub(Q Point) Point { return P.Add(Q.Neg()) }

// ScalarMult returns s * P in constant time with respect to s.
func (P Point) ScalarMult(s Scalar) Point {
	r, err := nistec.NewP256Point().ScalarMult(P.raw(), s.b[:])
	if err != nil {
		panic("group: internal error: scalar rejected") // unreachable: a Scalar is canonical
	}
	return Point{r}
}
