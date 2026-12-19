// File: assumptions_test.go

package anoncreds_test

import (
	"errors"
	"os"
	"testing"
	"time"

	"github.com/bathroompillow/anoncreds"
)

func TestParseEmbeddedRegistry(t *testing.T) {
	recs, err := anoncreds.Assumptions()
	if err != nil {
		t.Fatalf("Assumptions: %v", err)
	}
	if len(recs) != 16 {
		t.Fatalf("got %d records, want 16", len(recs))
	}
	byID := map[string]anoncreds.Record{}
	for _, r := range recs {
		byID[r.ID] = r
	}
	as1, ok := byID["AS-1"]
	if !ok {
		t.Fatal("AS-1 missing")
	}
	if as1.Kind != "assumption" {
		t.Errorf("AS-1 kind %q", as1.Kind)
	}
	if as1.Classical != "holds" || as1.Quantum != "broken" {
		t.Errorf("AS-1 statuses %q/%q", as1.Classical, as1.Quantum)
	}
	if as1.ReviewBy != "2027-06-30" {
		t.Errorf("AS-1 review-by %q", as1.ReviewBy)
	}
	if as1.PolicyDeprecateAfter != "2030-12-31" {
		t.Errorf("AS-1 policy-deprecate-after %q", as1.PolicyDeprecateAfter)
	}
	as8, ok := byID["AS-8"]
	if !ok {
		t.Fatal("AS-8 missing")
	}
	if as8.Classical != "unconditional" || as8.Quantum != "unconditional" {
		t.Errorf("AS-8 statuses %q/%q", as8.Classical, as8.Quantum)
	}
	as13, ok := byID["AS-13"]
	if !ok {
		t.Fatal("AS-13 missing")
	}
	if as13.Classical != "unreviewed" || as13.Quantum != "unknown" {
		t.Errorf("AS-13 statuses %q/%q", as13.Classical, as13.Quantum)
	}
}

func TestAssumptionsMatchesFile(t *testing.T) {
	text, err := os.ReadFile("docs/ASSUMPTIONS.txt")
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	a, err := anoncreds.ParseAssumptions(text)
	if err != nil {
		t.Fatalf("ParseAssumptions: %v", err)
	}
	b, err := anoncreds.Assumptions()
	if err != nil {
		t.Fatalf("Assumptions: %v", err)
	}
	if len(a) != len(b) {
		t.Fatalf("lengths %d and %d", len(a), len(b))
	}
	for i := range a {
		if a[i] != b[i] {
			t.Errorf("record %d differs: %+v vs %+v", i, a[i], b[i])
		}
	}
}

func TestParseAssumptions_Rejects(t *testing.T) {
	valid := "id: AS-1\nname: n\nstatement: s\nkind: assumption\nclassical: holds\nquantum: holds\nif-broken: x\nbasis: x\nreview-by: 2027-01-01\n"
	cases := []struct {
		name string
		text string
	}{
		{"unknown key", valid + "bogus: y\n"},
		{"duplicate key", "id: AS-1\nname: a\nname: b\nstatement: s\nkind: assumption\nclassical: holds\nquantum: holds\nif-broken: x\nbasis: x\nreview-by: 2027-01-01\n"},
		{"reused id", valid + "\n" + valid},
		{"bad date", "id: AS-1\nname: n\nstatement: s\nkind: assumption\nclassical: holds\nquantum: holds\nif-broken: x\nbasis: x\nreview-by: 2027-13-01\n"},
		{"bad kind", "id: AS-1\nname: n\nstatement: s\nkind: nonsense\nclassical: holds\nquantum: holds\nif-broken: x\nbasis: x\nreview-by: 2027-01-01\n"},
		{"bad classical", "id: AS-1\nname: n\nstatement: s\nkind: assumption\nclassical: nonsense\nquantum: holds\nif-broken: x\nbasis: x\nreview-by: 2027-01-01\n"},
		{"bad quantum", "id: AS-1\nname: n\nstatement: s\nkind: assumption\nclassical: holds\nquantum: nonsense\nif-broken: x\nbasis: x\nreview-by: 2027-01-01\n"},
		{"missing required", "id: AS-1\nname: n\nstatement: s\nkind: assumption\n"},
		{"bad id", "id: NOT-AS-1\n"},
		{"empty id", "id: AS-\n"},
		{"uppercase key", "id: AS-1\nName: n\nstatement: s\nkind: assumption\nclassical: holds\nquantum: holds\nif-broken: x\nbasis: x\nreview-by: 2027-01-01\n"},
		{"empty value", "id: AS-1\nname: n\nstatement:\nkind: assumption\nclassical: holds\nquantum: holds\nif-broken: x\nbasis: x\nreview-by: 2027-01-01\n"},
		{"empty value with space", "id: AS-1\nname: n\nstatement: \nkind: assumption\nclassical: holds\nquantum: holds\nif-broken: x\nbasis: x\nreview-by: 2027-01-01\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := anoncreds.ParseAssumptions([]byte(c.text))
			if !errors.Is(err, anoncreds.ErrRegistry) {
				t.Fatalf("err = %v, want ErrRegistry", err)
			}
		})
	}
}

func TestParseAssumptions_Continuation(t *testing.T) {
	text := "id: AS-1\nname: n\nstatement: first part\n  second part\n  third\nkind: assumption\nclassical: holds\nquantum: holds\nif-broken: x\nbasis: x\nreview-by: 2027-01-01\n"
	recs, err := anoncreds.ParseAssumptions([]byte(text))
	if err != nil {
		t.Fatalf("ParseAssumptions: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1", len(recs))
	}
	want := "first part second part third"
	if recs[0].Statement != want {
		t.Fatalf("statement = %q, want %q", recs[0].Statement, want)
	}
}

func containsID(rs []anoncreds.Record, id string) bool {
	for _, r := range rs {
		if r.ID == id {
			return true
		}
	}
	return false
}

func TestHealth_Statuses(t *testing.T) {
	// On 2026-12-19, no review-by has passed. Health returns records
	// whose classical or quantum status is neither "holds" nor
	// "unconditional".
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	hs := anoncreds.Health(now)
	wantIn := []string{"AS-1", "AS-2", "AS-3", "AS-7", "AS-9", "AS-10",
		"AS-11", "AS-12", "AS-13", "AS-14", "AS-15", "AS-16"}
	for _, id := range wantIn {
		if !containsID(hs, id) {
			t.Errorf("Health missing %s", id)
		}
	}
	wantOut := []string{"AS-4", "AS-5", "AS-6", "AS-8"}
	for _, id := range wantOut {
		if containsID(hs, id) {
			t.Errorf("Health should not include %s", id)
		}
	}
}

func TestHealth_AfterReviewDate(t *testing.T) {
	now := time.Date(2027, 4, 1, 0, 0, 0, 0, time.UTC)
	hs := anoncreds.Health(now)
	if !containsID(hs, "AS-4") {
		t.Fatal("AS-4 not flagged the day after its review-by")
	}
	if containsID(hs, "AS-8") {
		t.Fatal("AS-8 should not yet be flagged (2027-06-30)")
	}
}

func TestHealth_Boundary(t *testing.T) {
	// AS-4 review-by is 2027-03-31: the last day it is still
	// considered reviewed. Not flagged that day, flagged the next.
	onDay := anoncreds.Health(time.Date(2027, 3, 31, 0, 0, 0, 0, time.UTC))
	nextDay := anoncreds.Health(time.Date(2027, 4, 1, 0, 0, 0, 0, time.UTC))
	if containsID(onDay, "AS-4") {
		t.Error("AS-4 flagged on its review-by day")
	}
	if !containsID(nextDay, "AS-4") {
		t.Error("AS-4 not flagged the day after its review-by")
	}
}

func TestHealth_Deterministic(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	a := anoncreds.Health(now)
	b := anoncreds.Health(now)
	if len(a) != len(b) {
		t.Fatalf("len %d vs %d", len(a), len(b))
	}
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("record %d differs", i)
		}
	}
}

func TestHealth_NeverPanics(t *testing.T) {
	anoncreds.Health(time.Time{})
	anoncreds.Health(time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC))
	anoncreds.Health(time.Date(1900, 1, 1, 0, 0, 0, 0, time.UTC))
}

func FuzzParseAssumptions(f *testing.F) {
	text, _ := os.ReadFile("docs/ASSUMPTIONS.txt")
	f.Add(text)
	f.Add([]byte("id: AS-1\n"))
	f.Add([]byte(""))
	f.Add([]byte("id: AS-1\nname: n\nstatement: s\nkind: assumption\nclassical: holds\nquantum: holds\nif-broken: x\nbasis: x\nreview-by: 2027-01-01\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		recs, err := anoncreds.ParseAssumptions(b)
		if err != nil {
			return
		}
		for _, r := range recs {
			if r.ID == "" || r.Name == "" || r.Statement == "" ||
				r.Kind == "" || r.Classical == "" || r.Quantum == "" ||
				r.IfBroken == "" || r.Basis == "" || r.ReviewBy == "" {
				t.Fatalf("accepted with missing field: %+v", r)
			}
		}
	})
}
