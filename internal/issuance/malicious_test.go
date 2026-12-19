// File: internal/issuance/malicious_test.go
package issuance

import (
	"crypto/rand"
	"sync"
	"testing"

	"github.com/bathroompillow/anoncreds/internal/group"
	"github.com/bathroompillow/anoncreds/internal/wire"
)

// M8: parallel issuances. The server keeps no session state between
// request and response (INV-ISS-1), so N concurrent issuances must
// all succeed with distinct U'. This is a functional test; concurrent
// issuance security under an adaptive adversary is a proof obligation
// ([OIP] / INV-ISS-1), not something this test shows.
func TestM8_ParallelIssuances(t *testing.T) {
	k := mustKeySet(t)
	p := mustParams(t, k, 0)

	const N = 8
	msgs := make([][]byte, N)
	states := make([]*RequestState, N)
	var wg sync.WaitGroup
	wg.Add(N)
	for i := 0; i < N; i++ {
		i := i
		go func() {
			defer wg.Done()
			var err error
			msgs[i], states[i], err = ClientRequest(p, rand.Reader)
			if err != nil {
				t.Errorf("ClientRequest %d: %v", i, err)
			}
		}()
	}
	wg.Wait()

	seen := make(map[[33]byte]bool)
	for i := 0; i < N; i++ {
		resp, err := ServerResponse(k, p, msgs[i], rand.Reader)
		if err != nil {
			t.Fatalf("ServerResponse %d: %v", i, err)
		}
		payload, err := wire.Unframe(wire.TypeIssuanceResponse, resp)
		if err != nil {
			t.Fatal(err)
		}
		var up [33]byte
		copy(up[:], payload[:33])
		if seen[up] {
			t.Fatalf("duplicate U' at %d", i)
		}
		seen[up] = true
		if _, err := ClientUnblind(p, states[i], resp, rand.Reader); err != nil {
			t.Fatalf("ClientUnblind %d: %v", i, err)
		}
	}
}

// M8: malleated C' = C' + t*G with a known t. The proof was over the
// original C'. C' is in the transcript digest D = H(relation, C'), so
// the challenge changes and the proof fails at the server.
func TestM8_MalleatedCPrime(t *testing.T) {
	k := mustKeySet(t)
	p := mustParams(t, k, 0)

	msg, _, err := ClientRequest(p, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := wire.Unframe(wire.TypeIssuanceRequest, msg)
	if err != nil {
		t.Fatal(err)
	}
	cp, err := group.PointFromBytes(payload[:33])
	if err != nil {
		t.Fatal(err)
	}

	tSc, err := group.RandomNonzeroScalar(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mutated := cp.Add(group.Generator().ScalarMult(tSc))
	cpB, err := mutated.Bytes()
	if err != nil {
		t.Fatal(err)
	}

	bad := append([]byte(nil), msg...)
	copy(bad[4:37], cpB[:])
	if _, err := ServerResponse(k, p, bad, rand.Reader); err == nil {
		t.Fatal("malleated C' accepted")
	}
}
