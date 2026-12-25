// File: internal/transcript/transcript.go

// Package transcript builds the Fiat-Shamir tag of a proof instance (SPEC
// 3.2), derives its session identifier and absorbs the statement and prover
// messages into the XOF duplex sponge of internal/sponge (INV-ZK-1, -2, -3,
// -4, -10, -11, -12, -13).
//
// The tag is printable US-ASCII with fixed-width fields:
//
//	SEPKV-V01-EEEE-CMPT-with-sigma-proofs_Shake128_P256-F-D
//
// SEPKV is the wire protocol identifier (THREAT_MODEL D14), EEEE the epoch of
// the pinned parameters, F their fingerprint (64 hex characters) and D a
// 32-byte digest of the relation name and the per-message fields (also 64
// hex characters). No per-message byte enters the tag raw. The verifier
// builds the tag itself and never reads one from a message (INV-ZK-11).
//
// A transcript absorbs scalars and points in their fixed-width canonical
// encodings and byte strings prefixed by a 4-byte little-endian length, so
// no two different sequences of fields share an encoding (INV-ZK-2). The
// challenge is 48 squeezed bytes reduced little-endian modulo the group
// order (INV-ZK-3). Nothing here branches on a secret (INV-ZK-13).
package transcript

import (
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"

	"github.com/bathroompillow/skopos/internal/group"
	"github.com/bathroompillow/skopos/internal/params"
	"github.com/bathroompillow/skopos/internal/sponge"
)

const (
	// ProtocolID is the wire protocol identifier (THREAT_MODEL D14). It is
	// fixed ASCII, never the repository name or an author handle, and it
	// changes every proof byte: keep it in this one constant.
	ProtocolID = "SEPKV"

	// version is the tag's version field.
	version = "V01"

	// flavorAndSuite is the fixed middle field of the tag: the compact proof
	// flavor with the suite name (SPEC 3.2).
	flavorAndSuite = "CMPT-with-sigma-proofs_Shake128_P256"

	// challengeBytes is the number of squeezed bytes of a challenge.
	challengeBytes = 48
)

// ErrTranscript is returned for an invalid transcript input: an invalid
// parameter set, an unknown relation, a wrong field count or a field longer
// than 2^32-1 bytes.
var ErrTranscript = errors.New("transcript: invalid input")

// Relation names a proof type. Each proof type has its own tag because the
// relation name is the first field of the per-message digest D (INV-ZK-4).
type Relation string

const (
	// RelationIssuanceRequest is the client's proof of knowledge of (k, s)
	// for C' = k*X1 + s*G (SPEC 2.10). One field: C'.
	RelationIssuanceRequest Relation = "issuance-request"
	// RelationIssuanceResponse is the server's proof of knowledge of (x0, u)
	// for X0 = x0*H, U' = u*G and V' = x0*U' + u*C' (SPEC 2.10). Three
	// fields: U', V', C'.
	RelationIssuanceResponse Relation = "issuance-response"
	// RelationRegistration is the client's proof of knowledge of (k, r1, r')
	// for nym = k*T, C1 = k*U' + r1*G and Z = r1*X1 - r'*H (SPEC 2.10). Two
	// fields: the context and CV.
	RelationRegistration Relation = "registration"
	// RelationEqDlog is the equal-discrete-log relation: P1 = k*B1 and
	// P2 = k*B2 (SPEC 4.8). One field: the domain.
	RelationEqDlog Relation = "eq-dlog"
	// RelationSign is the scope-bound signature relation: Q = k*B.
	// One field: the message.
	RelationSign Relation = "sign"
)

// fieldCount returns the number of per-message fields of r, or -1 for an
// unknown relation.
func fieldCount(r Relation) int {
	switch r {
	case RelationIssuanceRequest:
		return 1
	case RelationIssuanceResponse:
		return 3
	case RelationRegistration:
		return 2
	case RelationEqDlog:
		return 1
	case RelationSign:
		return 1
	}
	return -1
}

// appendField appends b to dst, prefixed by its length as 4 little-endian
// bytes. A value longer than 2^32-1 bytes is refused.
const MaxFieldLen = 1 << 20 // 1 MiB

func appendField(dst, b []byte) ([]byte, error) {
	if len(b) > MaxFieldLen {
		return nil, ErrTranscript
	}
	if uint64(len(b)) > math.MaxUint32 {
		return nil, ErrTranscript
	}
	dst = binary.LittleEndian.AppendUint32(dst, uint32(len(b)))
	return append(dst, b...), nil
}

// perMessageDigest is D: the first 32 bytes of SHAKE128 over the relation
// name and every field, each preceded by its length as 4 little-endian
// bytes (SPEC 3.2, INV-ZK-11).
func perMessageDigest(r Relation, fields [][]byte) ([32]byte, error) {
	var d [32]byte
	buf := make([]byte, 0, 64)
	var err error
	if buf, err = appendField(buf, []byte(r)); err != nil {
		return d, err
	}
	for _, f := range fields {
		if buf, err = appendField(buf, f); err != nil {
			return d, err
		}
	}
	sum := sha3.SumSHAKE128(buf, 32)
	copy(d[:], sum)
	return d, nil
}

// Tag builds the US-ASCII Fiat-Shamir tag of a proof instance (SPEC 3.2):
//
//	SEPKV-V01-EEEE-CMPT-with-sigma-proofs_Shake128_P256-F-D
//
// The epoch and the fingerprint come from p; D is the digest of the relation
// name and fields. The tag has one fixed length for this protocol, version
// and suite. The verifier builds the tag itself.
func Tag(p *params.Params, r Relation, fields ...[]byte) (string, error) {
	if !p.Valid() || fieldCount(r) < 0 || len(fields) != fieldCount(r) {
		return "", ErrTranscript
	}
	d, err := perMessageDigest(r, fields)
	if err != nil {
		return "", err
	}
	fp := p.Fingerprint()
	return fmt.Sprintf("%s-%s-%04d-%s-%s-%s",
		ProtocolID, version, p.Epoch(), flavorAndSuite,
		hex.EncodeToString(fp[:]), hex.EncodeToString(d[:])), nil
}

// Transcript is a Fiat-Shamir sponge seeded with the session identifier of
// a tag. It is not safe for concurrent use.
type Transcript struct {
	s *sponge.Sponge
}

// New starts the transcript of a proof instance: it builds the tag from p, r
// and fields, derives the session identifier and initializes the sponge.
func New(p *params.Params, r Relation, fields ...[]byte) (*Transcript, error) {
	tag, err := Tag(p, r, fields...)
	if err != nil {
		return nil, err
	}
	sid := sponge.DeriveSessionID([]byte(tag))
	s, err := sponge.New(sid[:])
	if err != nil {
		return nil, ErrTranscript // unreachable: DeriveSessionID returns 32 bytes
	}
	return &Transcript{s: s}, nil
}

// AbsorbScalar absorbs a scalar in its canonical 32-byte big-endian encoding.
func (t *Transcript) AbsorbScalar(s group.Scalar) {
	b := s.Bytes()
	t.s.Absorb(b[:])
}

// AbsorbPoint absorbs a point in its 33-byte compressed encoding. The
// identity has no encoding and is refused.
func (t *Transcript) AbsorbPoint(p group.Point) error {
	b, err := p.Bytes()
	if err != nil {
		return ErrTranscript
	}
	t.s.Absorb(b[:])
	return nil
}

// AbsorbBytes absorbs a variable-length byte string, prefixed by its length
// as 4 little-endian bytes (INV-ZK-2). An empty string absorbs its zero
// length, which differs from absorbing nothing.
func (t *Transcript) AbsorbBytes(b []byte) error {
	if uint64(len(b)) > math.MaxUint32 {
		return ErrTranscript
	}
	var l [4]byte
	binary.LittleEndian.PutUint32(l[:], uint32(len(b)))
	t.s.Absorb(l[:])
	t.s.Absorb(b)
	return nil
}

// Challenge squeezes 48 bytes and reduces them little-endian modulo the
// group order (DecodeField, SPEC 3.2, INV-ZK-3).
func (t *Transcript) Challenge() (group.Scalar, error) {
	buf := t.s.Squeeze(challengeBytes)
	defer clear(buf)
	return group.ScalarFromUniformLE(buf)
}

// Wipe overwrites the sponge state. On the server's verification path the
// absorbed bytes include the instance derived from the server's secret keys,
// so callers should Wipe when done (INV-SEC-3).
func (t *Transcript) Wipe() {
	if t != nil && t.s != nil {
		t.s.Wipe()
	}
}
