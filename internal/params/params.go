// File: internal/params/params.go

// Package params holds the canonical, pinned parameter set of the suite.
//
// The issuer chooses only X0, X1 and the epoch. Everything else is fixed by
// the suite and derived here, so the issuer's choices form one canonical,
// hashable object that cannot carry per-holder information (INV-PAR-1..8,
// docs/PARAMETERS.txt). A holder accepts a parameter set only if the
// SHAKE128 fingerprint of its 72-byte encoding equals a configured pin; the
// comparison is constant-time and every refusal returns the same error
// (INV-PAR-2, INV-API-2). A credential records the fingerprint it was issued
// under (INV-PAR-4, in a later package).
//
// Pinning is necessary for G4 and G5 but proves neither; see docs/PARAMETERS.txt.
package params

import (
	"bytes"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/binary"
	"errors"

	"github.com/bathroompillow/anoncreds/internal/group"
)

const (
	// TypeParams is the type tag of a parameter encoding.
	TypeParams = 0x10
	// SuiteID names suite 1: P-256, SHAKE128, RFC 9380 SSWU RO.
	SuiteID = 0x01
	// Version is the current parameter encoding version.
	Version = 1
	// EpochMax is the largest epoch number.
	EpochMax = 9999
	// EncodedSize is the canonical size of a parameter encoding in bytes.
	EncodedSize = 72
	// FingerprintSize is the size of a fingerprint in bytes.
	FingerprintSize = 32
	// MaxPins is the most fingerprints a holder may pin (INV-PAR-7).
	MaxPins = 2
)

// domainTag is the fixed ASCII domain-separation tag of the fingerprint. It
// carries the protocol identifier (THREAT_MODEL D14 = SEPKV) and is never the
// repository name or an author handle. It is fixed-width (16 bytes) so the
// hashed input is unambiguous; changing it changes every pin.
const domainTag = "SEPKV-PARAMS-V01"

// ErrParams is the single, undifferentiated error for any parameter set or
// pin set that is refused (INV-PAR-2, INV-API-2). Causes are not
// distinguished for the caller.
var ErrParams = errors.New("params: invalid or unacceptable parameters")

// Fingerprint is the 32-byte hash of a canonical parameter encoding.
type Fingerprint [FingerprintSize]byte

// Pins is an immutable set of at most MaxPins fingerprints. The zero value
// is the empty set, which refuses everything (INV-PAR-8).
type Pins struct {
	n   int
	fps [MaxPins]Fingerprint
}

// NewPins builds a pin set from one or two fingerprints. Zero or more than
// MaxPins arguments are ErrParams; duplicate arguments collapse into one.
func NewPins(fps ...Fingerprint) (Pins, error) {
	if len(fps) == 0 || len(fps) > MaxPins {
		return Pins{}, ErrParams
	}
	var p Pins
	for _, fp := range fps {
		if !p.has(fp) {
			p.fps[p.n] = fp
			p.n++
		}
	}
	return p, nil
}

// Len returns the number of distinct fingerprints in the set.
func (p Pins) Len() int { return p.n }

// has reports whether fp is in the set, comparing every stored fingerprint
// in constant time (the set size is not secret).
func (p Pins) has(fp Fingerprint) bool {
	eq := 0
	for i := 0; i < p.n; i++ {
		eq |= subtle.ConstantTimeCompare(fp[:], p.fps[i][:])
	}
	return eq == 1
}

// Params is an immutable, validated parameter set. The zero value is not
// valid; use Parse or Generate.
type Params struct {
	enc   [EncodedSize]byte
	fp    Fingerprint
	epoch uint16
	x0    group.Point
	x1    group.Point
	ok    bool
}

// Valid reports whether p was produced by Parse or Generate.
func (p *Params) Valid() bool { return p != nil && p.ok }

// Bytes returns a copy of the canonical 72-byte encoding. The zero value is
// returned for an invalid Params.
func (p *Params) Bytes() [EncodedSize]byte {
	var out [EncodedSize]byte
	if p != nil && p.ok {
		out = p.enc
	}
	return out
}

// Fingerprint returns the fingerprint of the canonical encoding. The zero
// value is returned for an invalid Params.
func (p *Params) Fingerprint() Fingerprint {
	if p != nil && p.ok {
		return p.fp
	}
	return Fingerprint{}
}

// Epoch returns the epoch field.
func (p *Params) Epoch() uint16 {
	if p != nil && p.ok {
		return p.epoch
	}
	return 0
}

// X0 returns the first public element. The identity is returned for an
// invalid Params, which no caller may use as a parameter; check Valid first.
func (p *Params) X0() group.Point {
	if p != nil && p.ok {
		return p.x0
	}
	return group.Identity()
}

// X1 returns the second public element, with the same caveat as X0.
func (p *Params) X1() group.Point {
	if p != nil && p.ok {
		return p.x1
	}
	return group.Identity()
}

// fingerprint returns the first 32 bytes of SHAKE128 over the fixed domain
// tag followed by the encoding. Both parts are fixed length, so the
// concatenation is unambiguous.
func fingerprint(enc []byte) Fingerprint {
	h := make([]byte, 0, len(domainTag)+len(enc))
	h = append(h, domainTag...)
	h = append(h, enc...)
	sum := sha3.SumSHAKE128(h, FingerprintSize)
	var fp Fingerprint
	copy(fp[:], sum)
	return fp
}

// decode validates a canonical encoding and computes its fingerprint. It
// does not check pins. It is separate from Parse so the fuzz target can
// exercise the acceptance path directly.
func decode(enc []byte) (*Params, error) {
	if len(enc) != EncodedSize {
		return nil, ErrParams
	}
	if enc[0] != TypeParams || enc[1] != SuiteID {
		return nil, ErrParams
	}
	if binary.BigEndian.Uint16(enc[2:4]) != Version {
		return nil, ErrParams
	}
	epoch := binary.BigEndian.Uint16(enc[4:6])
	if epoch > EpochMax {
		return nil, ErrParams
	}
	// PointFromBytes enforces compressed form, canonical coordinate and
	// non-identity (INV-ENC-1, INV-ENC-2).
	x0, err := group.PointFromBytes(enc[6:39])
	if err != nil {
		return nil, ErrParams
	}
	x1, err := group.PointFromBytes(enc[39:72])
	if err != nil {
		return nil, ErrParams
	}
	// Belt and braces: the accepted points must re-encode to the input
	// bytes, so each field has exactly one accepted encoding (INV-ENC-3).
	b0, err := x0.Bytes()
	if err != nil {
		return nil, ErrParams
	}
	b1, err := x1.Bytes()
	if err != nil {
		return nil, ErrParams
	}
	if !bytes.Equal(b0[:], enc[6:39]) || !bytes.Equal(b1[:], enc[39:72]) {
		return nil, ErrParams
	}
	p := &Params{epoch: epoch, x0: x0, x1: x1, ok: true}
	copy(p.enc[:], enc)
	p.fp = fingerprint(p.enc[:])
	return p, nil
}

// Parse decodes and validates a canonical 72-byte parameter encoding and
// accepts it only if its fingerprint is one of pins (INV-PAR-2). An empty
// pin set refuses everything (INV-PAR-8). Every refusal is ErrParams with no
// distinction between causes.
func Parse(enc []byte, pins Pins) (*Params, error) {
	p, err := decode(enc)
	if err != nil {
		return nil, ErrParams
	}
	if pins.n == 0 || !pins.has(p.fp) {
		return nil, ErrParams
	}
	return p, nil
}

// Generate builds the canonical parameter set from the issuer's choices:
// the epoch and the two public points X0 and X1 (INV-PAR-1, INV-PAR-5). It
// validates the epoch range and that both points have a compressed encoding
// (so neither is the identity). It does not consult pins: it is the server
// side.
func Generate(epoch uint16, x0, x1 group.Point) (*Params, error) {
	if epoch > EpochMax {
		return nil, ErrParams
	}
	b0, err := x0.Bytes()
	if err != nil {
		return nil, ErrParams
	}
	b1, err := x1.Bytes()
	if err != nil {
		return nil, ErrParams
	}
	enc := make([]byte, 0, EncodedSize)
	enc = append(enc, TypeParams, SuiteID)
	enc = binary.BigEndian.AppendUint16(enc, Version)
	enc = binary.BigEndian.AppendUint16(enc, epoch)
	enc = append(enc, b0[:]...)
	enc = append(enc, b1[:]...)
	return decode(enc)
}
