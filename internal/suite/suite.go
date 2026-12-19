// File: internal/suite/suite.go

// Package suite derives the suite's fixed generators and manages the
// server's key sets.
//
// H is derived by hash-to-curve from the documented tag
// SEPKV-V01-PARAMS-H (INV-GEN-1); nobody knows log_G(H) (AS-4). A
// KeySet holds the server's two secret scalars (x0, x1) and the
// matching public points (X0 = x0*H, X1 = x1*G), generated or loaded
// and checked (INV-KEY-1, INV-KEY-2). A KeyRing bounds the server to
// one active and at most one retired key set (INV-KEY-3, INV-PAR-7).
//
// No package-level mutable state (INV-API-3): H is derived on each
// call. A caller that needs H repeatedly can hold it in a local
// variable; the derivation is one hash-to-curve plus one point decode.
package suite

import (
	"errors"
	"io"

	"github.com/bathroompillow/anoncreds/internal/group"
	"github.com/bathroompillow/anoncreds/internal/h2c"
	"github.com/bathroompillow/anoncreds/internal/params"
)

// HTag is the hash-to-curve domain-separation tag for H (INV-GEN-1).
const HTag = "SEPKV-V01-PARAMS-H"

// ErrH is returned when the derivation of H fails, which should not
// happen for the fixed tag.
var ErrH = errors.New("suite: H derivation failed")

// ErrKey is returned when a key set is malformed: a zero secret, an
// identity public point, a pairing that does not hold.
var ErrKey = errors.New("suite: invalid key set")

// ErrKeyRing is returned when a key ring operation would exceed the
// bound of one active plus at most one retired key set (INV-KEY-3).
var ErrKeyRing = errors.New("suite: key ring full")

// H derives the suite's second generator from HTag and the empty
// message (INV-GEN-1): G is the fixed generator, H is derived by
// hash-to-curve so nobody knows log_G(H) (AS-4). Deriving on each call
// keeps the package free of mutable state (INV-API-3).
func H() (group.Point, error) {
	pt, err := h2c.HashToCurveP256(nil, []byte(HTag))
	if err != nil {
		return group.Point{}, ErrH
	}
	p, err := group.PointFromH2C(pt)
	if err != nil {
		return group.Point{}, ErrH
	}
	if p.IsIdentity() {
		return group.Point{}, ErrH
	}
	return p, nil
}

// PseudonymBaseTag is the hash-to-curve tag for the pseudonym base T
// (INV-NYM-1). Distinct from HTag and from every transcript tag, so a
// scope cannot be confused with a context (INV-CTX-4).
const PseudonymBaseTag = "SEPKV-V01-NYM-SCOPE"

// ErrScope is returned for an empty scope (INV-NYM-5).
var ErrScope = errors.New("suite: empty scope")

// PseudonymBase derives the scope's pseudonym base
// T = HashToGroup(PseudonymBaseTag, scope). A client's pseudonym for
// that scope is nym = k*T with its credential-bound secret k (INV-NYM-1).
// The empty scope is refused (INV-NYM-5). Determinism and scope
// separation are tested below.
func PseudonymBase(scope []byte) (group.Point, error) {
	if len(scope) == 0 {
		return group.Point{}, ErrScope
	}
	pt, err := h2c.HashToCurveP256(scope, []byte(PseudonymBaseTag))
	if err != nil {
		return group.Point{}, ErrH
	}
	p, err := group.PointFromH2C(pt)
	if err != nil {
		return group.Point{}, ErrH
	}
	if p.IsIdentity() {
		return group.Point{}, ErrH
	}
	return p, nil
}

// KeySet holds the server's two secret scalars and the matching public
// points X0 = x0*H and X1 = x1*G. The secrets are unexported; the
// issuer package reaches them through methods added there (Issue,
// Verify), not through this type.
type KeySet struct {
	x0, x1 group.Scalar
	p0, p1 group.Point // p0 = x0*H, p1 = x1*G
}

// X0 returns the public point X0 = x0*H.
func (k *KeySet) X0() group.Point { return k.p0 }

// X1 returns the public point X1 = x1*G.
func (k *KeySet) X1() group.Point { return k.p1 }

// Wipe overwrites the secret scalars, best effort (INV-SEC-3). The
// public points are not secret and are left in place.
func (k *KeySet) Wipe() {
	k.x0.Wipe()
	k.x1.Wipe()
}

// GenerateKeySet samples x0 and x1 from r, both nonzero (INV-KEY-1),
// and computes X0 = x0*H and X1 = x1*G. r must supply at least 96
// bytes; a short read is ErrKey (INV-RNG-2). r is accepted for
// testability; a production caller passes crypto/rand.Reader.
func GenerateKeySet(r io.Reader) (*KeySet, error) {
	h, err := H()
	if err != nil {
		return nil, err
	}
	x0, err := group.RandomNonzeroScalar(r)
	if err != nil {
		return nil, ErrKey
	}
	x1, err := group.RandomNonzeroScalar(r)
	if err != nil {
		return nil, ErrKey
	}
	return &KeySet{
		x0: x0, x1: x1,
		p0: h.ScalarMult(x0),
		p1: group.Generator().ScalarMult(x1),
	}, nil
}

// LoadKeySet checks the pairing between the secrets and the public
// points: X0 must equal x0*H and X1 must equal x1*G (INV-KEY-2).
// Both secrets must be nonzero and both public points non-identity
// (INV-ENC-2). Every refusal is ErrKey.
func LoadKeySet(x0, x1 group.Scalar, X0, X1 group.Point) (*KeySet, error) {
	if x0.IsZero() || x1.IsZero() {
		return nil, ErrKey
	}
	if X0.IsIdentity() || X1.IsIdentity() {
		return nil, ErrKey
	}
	h, err := H()
	if err != nil {
		return nil, err
	}
	if !X0.Equal(h.ScalarMult(x0)) {
		return nil, ErrKey
	}
	if !X1.Equal(group.Generator().ScalarMult(x1)) {
		return nil, ErrKey
	}
	return &KeySet{x0: x0, x1: x1, p0: X0, p1: X1}, nil
}

// Params builds the canonical parameter set for one epoch from the key
// set (INV-PAR-1, INV-PAR-4). The fingerprint of the returned Params
// binds (epoch, X0, X1) into one value; a credential issued under it
// records that fingerprint.
func Params(k *KeySet, epoch uint16) (*params.Params, error) {
	if k == nil {
		return nil, ErrKey
	}
	return params.Generate(epoch, k.p0, k.p1)
}

// KeyRing bounds the server to one active and at most one retired key
// set (INV-KEY-3, INV-PAR-7). Provisional: the server package, when it
// exists, will own the ring.
type KeyRing struct {
	active  *KeySet
	retired *KeySet
}

// NewKeyRing wraps an active key set. The active set must be non-nil.
func NewKeyRing(active *KeySet) (*KeyRing, error) {
	if active == nil {
		return nil, ErrKeyRing
	}
	return &KeyRing{active: active}, nil
}

// Active returns the current active key set.
func (r *KeyRing) Active() *KeySet { return r.active }

// Retired returns the retired key set, or nil if there is none.
func (r *KeyRing) Retired() *KeySet { return r.retired }

// Rotate moves the current active key set to retired and installs
// newActive as active. It refuses if a retired set is already held
// (INV-KEY-3: at most one retired) or newActive is nil.
func (r *KeyRing) Rotate(newActive *KeySet) error {
	if newActive == nil || r.retired != nil {
		return ErrKeyRing
	}
	r.retired = r.active
	r.active = newActive
	return nil
}

// DropRetired forgets the retired key set, allowing a later Rotate.
func (r *KeyRing) DropRetired() {
	r.retired = nil
}
