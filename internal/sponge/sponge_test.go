// File: internal/sponge/sponge_test.go
package sponge

import (
	"bytes"
	"encoding/hex"
	"os"
	"strconv"
	"strings"
	"testing"
)

// vectorFile is shared with the Python reference (testdata/ref/check.py).
// Both must agree with draft-irtf-cfrg-fiat-shamir-04 appendix C.
const vectorFile = "../../testdata/vectors/fs04_shake128.txt"

type vector map[string][]string

// readVectors parses the shared vector file: blocks separated by a blank
// line, "key = value" lines, "#" comments.
func readVectors(t *testing.T) []vector {
	t.Helper()
	raw, err := os.ReadFile(vectorFile)
	if err != nil {
		t.Fatalf("cannot read the shared vector file: %v", err)
	}
	var blocks []vector
	cur := vector{}
	flush := func() {
		if len(cur) > 0 {
			blocks = append(blocks, cur)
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
		cur[strings.TrimSpace(key)] = append(cur[strings.TrimSpace(key)], strings.TrimSpace(value))
	}
	flush()
	if len(blocks) == 0 {
		t.Fatal("the vector file holds no vectors")
	}
	return blocks
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

// runOps replays a vector's "op" lines on a sponge and returns all squeezed bytes.
func runOps(t *testing.T, v vector) []byte {
	t.Helper()
	s, err := New(mustHex(t, v["SessionId"][0]))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var out []byte
	for _, op := range v["op"] {
		name, arg, _ := strings.Cut(op, " ")
		switch name {
		case "absorb":
			s.Absorb(mustHex(t, arg))
		case "absorb-repeat":
			h, count, _ := strings.Cut(arg, " ")
			n, err := strconv.Atoi(count)
			if err != nil {
				t.Fatalf("bad count in %q", op)
			}
			s.Absorb(bytes.Repeat(mustHex(t, h), n))
		case "absorb-range":
			n, err := strconv.Atoi(arg)
			if err != nil {
				t.Fatalf("bad range in %q", op)
			}
			r := make([]byte, n)
			for i := range r {
				r[i] = byte(i)
			}
			s.Absorb(r)
		case "squeeze":
			n, err := strconv.Atoi(arg)
			if err != nil {
				t.Fatalf("bad length in %q", op)
			}
			out = append(out, s.Squeeze(n)...)
		default:
			t.Fatalf("unknown op %q", op)
		}
	}
	return out
}

// INV-ZK-12: the Go sponge reproduces the draft's sponge and session-id vectors.
func TestINV_ZK_12_SpongeVectors(t *testing.T) {
	ran := 0
	for _, v := range readVectors(t) {
		id := v["Id"][0]
		switch v["Function"][0] {
		case "DuplexSponge":
			got := runOps(t, v)
			want := mustHex(t, v["Output"][0])
			if !bytes.Equal(got, want) {
				t.Errorf("%s: got %x, want %x", id, got, want)
			}
		case "DeriveSessionID":
			got := DeriveSessionID(mustHex(t, v["Tag"][0]))
			want := mustHex(t, v["SessionId"][0])
			if !bytes.Equal(got[:], want) {
				t.Errorf("%s: got %x, want %x", id, got, want)
			}
		default:
			t.Fatalf("%s: unknown function", id)
		}
		ran++
	}
	if ran < 9 {
		t.Fatalf("only %d vectors ran; the file must hold at least 9", ran)
	}
}

// The session identifier must be exactly 32 bytes (draft 4.1, 4.2.1).
func TestINV_ZK_12_NewRejectsWrongSessionIDSize(t *testing.T) {
	for _, n := range []int{0, 1, 31, 33, 64, 168} {
		if _, err := New(make([]byte, n)); err == nil {
			t.Errorf("New accepted a %d-byte session identifier", n)
		}
	}
	if _, err := New(make([]byte, 32)); err != nil {
		t.Errorf("New rejected a 32-byte session identifier: %v", err)
	}
}

// Absorbing the empty string must leave the state, and the output stream,
// unchanged (draft 4.2.2).
func TestINV_ZK_12_EmptyAbsorbKeepsStream(t *testing.T) {
	sid := DeriveSessionID([]byte("t"))
	a, _ := New(sid[:])
	b, _ := New(sid[:])
	a.Absorb([]byte("x"))
	b.Absorb([]byte("x"))
	first := a.Squeeze(16)
	a.Absorb(nil)
	a.Absorb([]byte{})
	got := append(first, a.Squeeze(16)...)
	want := b.Squeeze(32)
	if !bytes.Equal(got, want) {
		t.Errorf("empty absorb changed the stream: %x vs %x", got, want)
	}
}

// A non-empty absorb after a squeeze restarts the stream over all input
// absorbed so far (draft 4.2.2, vector "interleave").
func TestINV_ZK_12_AbsorbAfterSqueezeRestartsStream(t *testing.T) {
	sid := DeriveSessionID([]byte("t"))
	a, _ := New(sid[:])
	a.Absorb([]byte("one"))
	_ = a.Squeeze(8)
	a.Absorb([]byte("two"))
	got := a.Squeeze(8)

	b, _ := New(sid[:])
	b.Absorb([]byte("onetwo"))
	want := b.Squeeze(8)
	if !bytes.Equal(got, want) {
		t.Errorf("stream not restarted: %x vs %x", got, want)
	}
}

// Squeeze(0) is a no-op; a negative length is a programming error.
func TestINV_ZK_12_SqueezeLengths(t *testing.T) {
	sid := DeriveSessionID([]byte("t"))
	s, _ := New(sid[:])
	if got := s.Squeeze(0); len(got) != 0 {
		t.Errorf("Squeeze(0) returned %d bytes", len(got))
	}
	defer func() {
		if recover() == nil {
			t.Error("Squeeze(-1) did not panic")
		}
	}()
	s.Squeeze(-1)
}

// Wipe must clear the absorbed bytes, which on the server's verification path
// include a value derived from its secret keys (INV-SEC-3, best effort).
func TestINV_SEC_3_WipeClearsState(t *testing.T) {
	sid := DeriveSessionID([]byte("t"))
	s, _ := New(sid[:])
	s.Absorb([]byte("secret-derived"))
	inner := s.m
	s.Wipe()
	for i, b := range inner {
		if b != 0 {
			t.Fatalf("byte %d not cleared", i)
		}
	}
	if s.m != nil {
		t.Error("buffer still referenced after Wipe")
	}
}

// Fuzz: absorbing x then y equals absorbing x||y, and squeezing in pieces
// equals squeezing at once. (draft 4.1: absorb inserts no separator; 4.2.3:
// consecutive squeezes continue one stream.)
func FuzzAbsorbSplitAndSqueezeChunks(f *testing.F) {
	f.Add([]byte("tag"), []byte("ab"), []byte("c"), uint8(3))
	f.Add([]byte(""), []byte(""), []byte(""), uint8(0))
	f.Add([]byte("long"), bytes.Repeat([]byte{0xab}, 400), bytes.Repeat([]byte{1}, 300), uint8(200))
	f.Fuzz(func(t *testing.T, tag, x, y []byte, cut uint8) {
		sid := DeriveSessionID(tag)
		a, _ := New(sid[:])
		a.Absorb(x)
		a.Absorb(y)
		b, _ := New(sid[:])
		b.Absorb(append(append([]byte{}, x...), y...))
		whole := b.Squeeze(200)
		if got := a.Squeeze(200); !bytes.Equal(got, whole) {
			t.Fatalf("split absorb differs")
		}
		c, _ := New(sid[:])
		c.Absorb(x)
		c.Absorb(y)
		k := int(cut) % 201
		got := append(c.Squeeze(k), c.Squeeze(200-k)...)
		if !bytes.Equal(got, whole) {
			t.Fatalf("chunked squeeze differs at %d", k)
		}
	})
}
