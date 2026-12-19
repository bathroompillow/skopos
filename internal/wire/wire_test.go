// File: internal/wire/wire_test.go
package wire

import (
	"bytes"
	"errors"
	"testing"
)

func makePayload(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}

func TestINV_ENC_4_FrameUnframeRoundTrip(t *testing.T) {
	cases := []struct {
		name string
		typ  byte
		n    int
	}{
		{"issuance-request", TypeIssuanceRequest, PayloadIssuanceRequest},
		{"issuance-response", TypeIssuanceResponse, PayloadIssuanceResponse},
		{"registration", TypeRegistration, PayloadRegistration},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			pay := makePayload(c.n)
			msg, err := Frame(c.typ, pay)
			if err != nil {
				t.Fatalf("Frame: %v", err)
			}
			if len(msg) != HeaderSize+c.n {
				t.Fatalf("len = %d, want %d", len(msg), HeaderSize+c.n)
			}
			if msg[0] != c.typ {
				t.Fatalf("type = %#x, want %#x", msg[0], c.typ)
			}
			if msg[1] != SuiteID {
				t.Fatalf("suite = %#x, want %#x", msg[1], SuiteID)
			}
			if uint16(msg[2])<<8|uint16(msg[3]) != Version {
				t.Fatalf("version = %#x, want %#x", msg[2:4], Version)
			}
			got, err := Unframe(c.typ, msg)
			if err != nil {
				t.Fatalf("Unframe: %v", err)
			}
			if !bytes.Equal(got, pay) {
				t.Fatal("payload did not round-trip")
			}
		})
	}
}

func TestINV_ENC_4_RejectsWrongTag(t *testing.T) {
	msg, err := Frame(TypeRegistration, makePayload(PayloadRegistration))
	if err != nil {
		t.Fatal(err)
	}
	for _, typ := range []byte{TypeIssuanceRequest, TypeIssuanceResponse} {
		if _, err := Unframe(typ, msg); err == nil {
			t.Fatalf("Unframe(%#x) accepted a registration", typ)
		}
	}
}

func TestINV_ENC_4_RejectsWrongSuite(t *testing.T) {
	msg, err := Frame(TypeRegistration, makePayload(PayloadRegistration))
	if err != nil {
		t.Fatal(err)
	}
	msg[1] = 0x02
	if _, err := Unframe(TypeRegistration, msg); err == nil {
		t.Fatal("accepted suite 0x02")
	}
}

func TestINV_ENC_4_RejectsWrongVersion(t *testing.T) {
	msg, err := Frame(TypeRegistration, makePayload(PayloadRegistration))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []uint16{0, 2, 0x0100, 0xFFFF} {
		m := append([]byte(nil), msg...)
		m[2] = byte(v >> 8)
		m[3] = byte(v)
		if _, err := Unframe(TypeRegistration, m); err == nil {
			t.Fatalf("accepted version %#06x", v)
		}
	}
}

func TestINV_ENC_4_RejectsWrongLength(t *testing.T) {
	msg, err := Frame(TypeRegistration, makePayload(PayloadRegistration))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		in   []byte
	}{
		{"truncated-payload", msg[:len(msg)-1]},
		{"trailing-byte", append(append([]byte(nil), msg...), 0)},
		{"header-only", msg[:HeaderSize]},
		{"short-header", msg[:HeaderSize-1]},
		{"empty", nil},
	}
	for _, c := range cases {
		if _, err := Unframe(TypeRegistration, c.in); err == nil {
			t.Fatalf("%s accepted", c.name)
		}
	}
}

func TestINV_ENC_4_FrameRejectsWrongPayload(t *testing.T) {
	// Payload length for one type under another type's tag.
	if _, err := Frame(TypeIssuanceRequest, makePayload(PayloadIssuanceResponse)); err == nil {
		t.Fatal("Frame(request, response-length) accepted")
	}
	if _, err := Frame(TypeRegistration, makePayload(PayloadIssuanceRequest)); err == nil {
		t.Fatal("Frame(registration, request-length) accepted")
	}
	if _, err := Frame(0x99, makePayload(PayloadRegistration)); err == nil {
		t.Fatal("Frame(unknown tag) accepted")
	}
}

func TestINV_ENC_5_LargeInputRejected(t *testing.T) {
	// A valid-looking header with 1 MiB of trailing bytes must fail fast:
	// the length check happens before any payload work.
	big := make([]byte, 1<<20)
	big[0] = TypeRegistration
	big[1] = SuiteID
	big[2] = byte(Version >> 8)
	big[3] = byte(Version)
	if _, err := Unframe(TypeRegistration, big); err == nil {
		t.Fatal("accepted 1 MiB input")
	}
}

func TestINV_ENC_4_OneError(t *testing.T) {
	// INV-API-2: every refusal is ErrWire, no differentiation.
	msg, err := Frame(TypeRegistration, makePayload(PayloadRegistration))
	if err != nil {
		t.Fatal(err)
	}
	badTag := append([]byte(nil), msg...)
	badTag[0] = 0x99
	badSuite := append([]byte(nil), msg...)
	badSuite[1] = 0x02
	badVer := append([]byte(nil), msg...)
	badVer[3] = 0x02

	for _, m := range [][]byte{badTag, badSuite, badVer, msg[:10], nil} {
		_, err := Unframe(TypeRegistration, m)
		if !errors.Is(err, ErrWire) {
			t.Fatalf("error %v is not ErrWire", err)
		}
	}
}

func FuzzUnframe(f *testing.F) {
	// Seeds: one valid frame per type, a header-only frame, a bad header.
	for _, typ := range []byte{TypeIssuanceRequest, TypeIssuanceResponse, TypeRegistration} {
		if n := payloadLen(typ); n >= 0 {
			if m, err := Frame(typ, makePayload(n)); err == nil {
				f.Add(typ, m)
			}
		}
	}
	f.Add(byte(TypeRegistration), []byte{})
	f.Add(byte(TypeRegistration), []byte{0x52, 0x01, 0x00, 0x01})
	f.Add(byte(TypeRegistration), []byte{0x52, 0x01, 0x00, 0x02})

	f.Fuzz(func(t *testing.T, typ byte, msg []byte) {
		// Unknown type: never accepted, never panics.
		if payloadLen(typ) < 0 {
			if _, err := Unframe(typ, msg); err == nil {
				t.Fatal("unknown type accepted")
			}
			return
		}
		payload, err := Unframe(typ, msg)
		if err != nil {
			return
		}
		// An accepted frame re-frames to itself exactly.
		out, err := Frame(typ, payload)
		if err != nil {
			t.Fatalf("re-Frame: %v", err)
		}
		if !bytes.Equal(out, msg) {
			t.Fatal("accepted input does not re-frame to itself")
		}
	})
}
