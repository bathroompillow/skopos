// File: internal/wire/wire.go

// Package wire defines the message framing shared by all top-level
// messages (SPEC 3.3, INV-ENC-4): a 4-byte header (type tag, suite ID,
// version big-endian) followed by a fixed-length payload. Decoders
// reject unknown type tags, unknown suite IDs, unknown versions, wrong
// lengths and trailing bytes before allocating or parsing
// (INV-ENC-5). One kind of message cannot be parsed as another
// (INV-ENC-4).
//
// The payload layouts are owned by the flow packages that use them
// (issuance, registration); this package checks only the header and the
// total length, then hands the payload bytes to the caller.
package wire

import (
	"errors"

	"github.com/bathroompillow/anoncreds/internal/params"
)

// SuiteID and Version are the wire-format suite and version, matching
// the parameter encoding (INV-PAR-1).
const (
	SuiteID    = params.SuiteID // 0x01
	Version    = uint16(1)      // 0x0001
	HeaderSize = 4
)

// Type tags (INV-ENC-4). ASCII letters chosen for readability: Q, S, R.
const (
	TypeIssuanceRequest  byte = 0x51 // 'Q'
	TypeIssuanceResponse byte = 0x53 // 'S'
	TypeRegistration     byte = 0x52 // 'R'
)

// Payload sizes before the header (SPEC 3.3).
const (
	PayloadIssuanceRequest  = 129 // 1 point + 96-byte proof
	PayloadIssuanceResponse = 162 // 2 points + 96-byte proof
	PayloadRegistration     = 260 // 4 points + 128-byte proof
)

// Total wire sizes.
const (
	SizeIssuanceRequest  = HeaderSize + PayloadIssuanceRequest  // 133
	SizeIssuanceResponse = HeaderSize + PayloadIssuanceResponse // 166
	SizeRegistration     = HeaderSize + PayloadRegistration     // 264
)

// ErrWire is returned by every decoder in this package for any malformed
// input: wrong length, wrong type tag, wrong suite ID, wrong version.
// One undifferentiated error, as INV-API-2 requires.
var ErrWire = errors.New("wire: invalid message")

// Frame writes header || payload into a fresh buffer. The caller must
// have built the payload of exactly the expected length for the type.
// No caller supplies the header bytes themselves, so the invariants
// (suite ID, version, type) cannot be forged by the caller.
func Frame(typ byte, payload []byte) ([]byte, error) {
	want := payloadLen(typ)
	if want < 0 || len(payload) != want {
		return nil, ErrWire
	}
	out := make([]byte, HeaderSize+want)
	out[0] = typ
	out[1] = SuiteID
	out[2] = byte(Version >> 8)
	out[3] = byte(Version)
	copy(out[HeaderSize:], payload)
	return out, nil
}

// Unframe checks the header and the total length for the given type and
// returns a slice of the payload. It does not parse the payload; that
// is the flow package's job. Length is checked first (INV-ENC-5).
func Unframe(typ byte, msg []byte) ([]byte, error) {
	if len(msg) < HeaderSize {
		return nil, ErrWire
	}
	if msg[0] != typ {
		return nil, ErrWire
	}
	if msg[1] != SuiteID {
		return nil, ErrWire
	}
	if uint16(msg[2])<<8|uint16(msg[3]) != Version {
		return nil, ErrWire
	}
	want := payloadLen(typ)
	if want < 0 || len(msg) != HeaderSize+want {
		return nil, ErrWire
	}
	return msg[HeaderSize:], nil
}

func payloadLen(typ byte) int {
	switch typ {
	case TypeIssuanceRequest:
		return PayloadIssuanceRequest
	case TypeIssuanceResponse:
		return PayloadIssuanceResponse
	case TypeRegistration:
		return PayloadRegistration
	default:
		return -1
	}
}
