// File: internal/sponge/sponge.go

// Package sponge implements the XOF duplex sponge of
// draft-irtf-cfrg-fiat-shamir-04, section 4.2, over SHAKE128, together with
// DeriveSessionID (section 5.1).
//
// It is the hash interface of the Fiat-Shamir transformation: prover messages
// are absorbed, and verifier challenges are squeezed. Nothing else in the
// library hashes for Fiat-Shamir, so every transcript goes through here.
//
// The state is the sequence of bytes absorbed so far and an offset. Squeeze
// returns the bytes at positions offset to offset+n of SHAKE128 over the
// absorbed bytes. This re-hashes the whole input on every call, which is
// quadratic in the number of rounds but identical to the draft's definition;
// our proofs squeeze once or twice, so the cost is irrelevant and the
// simplicity is the point.
package sponge

import (
	"crypto/sha3"
	"errors"
)

const (
	// Rate is the SHAKE128 rate in bytes (draft section 9, table 1).
	Rate = 168

	// SessionIDSize is the size of a session identifier in bytes.
	SessionIDSize = 32
)

// sessionIDDomain is the domain separator of DeriveSessionID. The draft
// requires exactly 32 bytes so that it can be used as a session identifier.
const sessionIDDomain = "irtf-cfrg-fiat-shamir/session-id"

// ErrSessionIDSize is returned by New for a session identifier that is not
// exactly SessionIDSize bytes.
var ErrSessionIDSize = errors.New("sponge: session identifier must be 32 bytes")

// Sponge is a duplex sponge state. The zero value is not usable; use New.
// A Sponge is not safe for concurrent use.
type Sponge struct {
	m      []byte // bytes absorbed so far, starting with the padded session identifier
	offset int    // output bytes already squeezed since m last changed
}

// New starts a sponge seeded with sessionID, padded with zeros to fill one
// rate block (draft section 4.2.1). It returns ErrSessionIDSize unless
// len(sessionID) is exactly SessionIDSize.
func New(sessionID []byte) (*Sponge, error) {
	if len(sessionID) != SessionIDSize {
		return nil, ErrSessionIDSize
	}
	m := make([]byte, Rate, Rate+256)
	copy(m, sessionID) // the remaining Rate-32 bytes stay zero
	return &Sponge{m: m}, nil
}

// Absorb appends x to the absorbed bytes. No separator is inserted, so
// Absorb(a) followed by Absorb(b) equals Absorb(a||b). Absorbing the empty
// string leaves the state, including the output offset, unchanged. A non-empty
// Absorb restarts the output stream over everything absorbed so far.
func (s *Sponge) Absorb(x []byte) {
	if len(x) == 0 {
		return
	}
	s.m = append(s.m, x...)
	s.offset = 0
}

// Squeeze returns the next n bytes of the output stream. Consecutive calls
// without an Absorb in between continue one stream. Squeeze(0) returns an
// empty slice. A negative n is a programming error and panics: lengths are
// fixed by the protocol, never taken from input.
func (s *Sponge) Squeeze(n int) []byte {
	if n < 0 {
		panic("sponge: negative squeeze length")
	}
	out := make([]byte, n)
	if n == 0 {
		return out
	}
	stream := sha3.SumSHAKE128(s.m, s.offset+n)
	copy(out, stream[s.offset:])
	clear(stream)
	s.offset += n
	return out
}

// Wipe overwrites the absorbed bytes and drops the buffer. On the server's
// verification path the absorbed bytes include a value derived from its secret
// keys, so callers should Wipe when done. Go gives no guarantee that copies
// made elsewhere are cleared; this is best effort (INV-SEC-3).
func (s *Sponge) Wipe() {
	clear(s.m)
	s.m = nil
	s.offset = 0
}

// DeriveSessionID derives the 32-byte session identifier from an
// application-chosen tag (draft section 5.1). The tag must follow the draft's
// rules: unambiguous fixed-width fields, US-ASCII, naming the protocol,
// version and suite. This function does not check them.
func DeriveSessionID(tag []byte) [SessionIDSize]byte {
	s, err := New([]byte(sessionIDDomain))
	if err != nil {
		panic("sponge: internal error: domain separator is not 32 bytes")
	}
	s.Absorb(tag)
	var id [SessionIDSize]byte
	copy(id[:], s.Squeeze(SessionIDSize))
	return id
}
