// File: assumptions.go

package anoncreds

import (
	_ "embed"
	"errors"
	"fmt"
	"strings"
	"time"
)

//go:embed docs/ASSUMPTIONS.txt
var assumptionsText []byte

// ErrRegistry is returned by ParseAssumptions for a text that does
// not match the grammar of docs/ASSUMPTIONS.txt section 1.
var ErrRegistry = errors.New("anoncreds: registry parse error")

// Record is one assumption registry entry. Its fields match the keys
// of docs/ASSUMPTIONS.txt section 1.
type Record struct {
	ID                   string
	Name                 string
	Statement            string
	Kind                 string
	Classical            string
	Quantum              string
	IfBroken             string
	Basis                string
	ReviewBy             string
	PolicyDeprecateAfter string
	PolicyDisallowAfter  string
	PolicySource         string
	Watch                string
}

var requiredKeys = []string{
	"id", "name", "statement", "kind", "classical", "quantum",
	"if-broken", "basis", "review-by",
}

var optionalKeys = []string{
	"policy-deprecate-after", "policy-disallow-after",
	"policy-source", "watch",
}

func isKnownKey(k string) bool {
	for _, r := range requiredKeys {
		if r == k {
			return true
		}
	}
	for _, o := range optionalKeys {
		if o == k {
			return true
		}
	}
	return false
}

var validKind = map[string]bool{
	"assumption":      true,
	"idealised-model": true,
	"conjecture":      true,
	"unconditional":   true,
	"implementation":  true,
}

var validStatus = map[string]bool{
	"holds":          true,
	"unconditional":  true,
	"conjecture":     true,
	"unreviewed":     true,
	"broken":         true,
	"unknown":        true,
	"not-applicable": true,
}

func isValidDate(s string) bool {
	if len(s) != 10 {
		return false
	}
	_, err := time.Parse("2006-01-02", s)
	return err == nil
}

func isRecordID(s string) bool {
	if !strings.HasPrefix(s, "AS-") {
		return false
	}
	rest := s[3:]
	if rest == "" {
		return false
	}
	for _, c := range rest {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// ParseAssumptions parses registry text with the strict grammar of
// docs/ASSUMPTIONS.txt section 1 (INV-AST-1). A block of "key: value"
// lines separated by blank lines is a record if it begins with an id
// line (id: AS-<digits>); anything else is prose and is skipped.
// Unknown keys, duplicate keys, a reused id, a bad enumerated value
// or a malformed date is ErrRegistry.
func ParseAssumptions(text []byte) ([]Record, error) {
	lines := strings.Split(string(text), "\n")
	var records []Record
	seenID := map[string]bool{}
	var cur map[string]string
	lastKey := ""

	flush := func() error {
		if cur == nil {
			return nil
		}
		for _, k := range requiredKeys {
			v, ok := cur[k]
			if !ok {
				return fmt.Errorf("%w: %s: missing %s", ErrRegistry, cur["id"], k)
			}
			if v == "" {
				return fmt.Errorf("%w: %s: empty %s", ErrRegistry, cur["id"], k)
			}
		}
		if seenID[cur["id"]] {
			return fmt.Errorf("%w: duplicate id %s", ErrRegistry, cur["id"])
		}
		seenID[cur["id"]] = true
		if !validKind[cur["kind"]] {
			return fmt.Errorf("%w: %s: bad kind %q", ErrRegistry, cur["id"], cur["kind"])
		}
		if !validStatus[cur["classical"]] {
			return fmt.Errorf("%w: %s: bad classical %q", ErrRegistry, cur["id"], cur["classical"])
		}
		if !validStatus[cur["quantum"]] {
			return fmt.Errorf("%w: %s: bad quantum %q", ErrRegistry, cur["id"], cur["quantum"])
		}
		for _, k := range []string{"review-by", "policy-deprecate-after", "policy-disallow-after"} {
			if v, ok := cur[k]; ok && !isValidDate(v) {
				return fmt.Errorf("%w: %s: bad %s %q", ErrRegistry, cur["id"], k, v)
			}
		}
		records = append(records, Record{
			ID:                   cur["id"],
			Name:                 cur["name"],
			Statement:            cur["statement"],
			Kind:                 cur["kind"],
			Classical:            cur["classical"],
			Quantum:              cur["quantum"],
			IfBroken:             cur["if-broken"],
			Basis:                cur["basis"],
			ReviewBy:             cur["review-by"],
			PolicyDeprecateAfter: cur["policy-deprecate-after"],
			PolicyDisallowAfter:  cur["policy-disallow-after"],
			PolicySource:         cur["policy-source"],
			Watch:                cur["watch"],
		})
		cur = nil
		lastKey = ""
		return nil
	}

	for _, raw := range lines {
		line := strings.TrimRight(raw, "\r")
		if strings.HasPrefix(line, "#") {
			continue
		}
		if strings.TrimSpace(line) == "" {
			if err := flush(); err != nil {
				return nil, err
			}
			continue
		}
		if cur == nil {
			// Is this the start of a record?
			if strings.HasPrefix(line, "id:") {
				val := strings.TrimSpace(line[3:])
				if !isRecordID(val) {
					return nil, fmt.Errorf("%w: bad id %q", ErrRegistry, val)
				}
				cur = map[string]string{"id": val}
				lastKey = "id"
			}
			// else: prose; skip
			continue
		}
		// Continuation: a line beginning with two spaces.
		if strings.HasPrefix(line, "  ") {
			if lastKey == "" {
				return nil, fmt.Errorf("%w: continuation with no key", ErrRegistry)
			}
			cur[lastKey] = cur[lastKey] + " " + strings.TrimSpace(line)
			continue
		}
		idx := strings.Index(line, ":")
		if idx <= 0 {
			return nil, fmt.Errorf("%w: malformed line %q", ErrRegistry, line)
		}
		key := strings.TrimSpace(line[:idx])
		val := strings.TrimSpace(line[idx+1:])
		if key == "" {
			return nil, fmt.Errorf("%w: empty key", ErrRegistry)
		}
		if key != strings.ToLower(key) {
			return nil, fmt.Errorf("%w: %s: key %q is not lowercase", ErrRegistry, cur["id"], key)
		}
		if _, ok := cur[key]; ok {
			return nil, fmt.Errorf("%w: %s: duplicate key %s", ErrRegistry, cur["id"], key)
		}
		if !isKnownKey(key) {
			return nil, fmt.Errorf("%w: %s: unknown key %s", ErrRegistry, cur["id"], key)
		}
		cur[key] = val
		lastKey = key
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return records, nil
}

// Assumptions returns the records parsed from the embedded registry
// (INV-AST-1).
func Assumptions() ([]Record, error) {
	return ParseAssumptions(assumptionsText)
}

// Health returns every record whose review-by or policy date has
// passed, or whose classical or quantum status is neither "holds" nor
// "unconditional" (INV-AST-3). now is its input: it reads no clock
// itself. It is deterministic and never panics.
//
// The date taken from now is now.UTC()'s date, so callers in different
// time zones see the same result for the same instant.
func Health(now time.Time) []Record {
	recs, err := ParseAssumptions(assumptionsText)
	if err != nil {
		// The embedded registry is a build-time constant; a parse
		// failure is a bug caught by the tests. Never panic
		// (INV-AST-3).
		return nil
	}
	today := now.UTC().Format("2006-01-02")
	var out []Record
	for _, r := range recs {
		if healthFlag(r, today) {
			out = append(out, r)
		}
	}
	return out
}

func healthFlag(r Record, today string) bool {
	if r.Classical != "holds" && r.Classical != "unconditional" {
		return true
	}
	if r.Quantum != "holds" && r.Quantum != "unconditional" {
		return true
	}
	if r.ReviewBy != "" && r.ReviewBy < today {
		return true
	}
	if r.PolicyDeprecateAfter != "" && r.PolicyDeprecateAfter < today {
		return true
	}
	if r.PolicyDisallowAfter != "" && r.PolicyDisallowAfter < today {
		return true
	}
	return false
}
