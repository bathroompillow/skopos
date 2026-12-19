// File: cbom_test.go
package anoncreds_test

import (
	"encoding/json"
	"os"

	"github.com/bathroompillow/anoncreds"
	"testing"
)

func TestCBOM(t *testing.T) {
	data, err := os.ReadFile("docs/CBOM.json")
	if err != nil {
		t.Fatalf("read CBOM: %v", err)
	}
	var bom struct {
		BOMFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Version     int    `json:"version"`
		Components  []struct {
			Type             string `json:"type"`
			BOMRef           string `json:"bom-ref"`
			Name             string `json:"name"`
			CryptoProperties struct {
				AssetType           string `json:"assetType"`
				AlgorithmProperties struct {
					Primitive                string `json:"primitive"`
					NISTQuantumSecurityLevel *int   `json:"nistQuantumSecurityLevel"`
				} `json:"algorithmProperties"`
			} `json:"cryptoProperties"`
			Properties []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"properties"`
		} `json:"components"`
	}
	if err := json.Unmarshal(data, &bom); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if bom.BOMFormat != "CycloneDX" {
		t.Fatalf("bomFormat %q", bom.BOMFormat)
	}
	if bom.SpecVersion != "1.6" {
		t.Fatalf("specVersion %q", bom.SpecVersion)
	}
	if bom.Version < 1 {
		t.Fatalf("version %d", bom.Version)
	}

	recs, err := anoncreds.Assumptions()
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]anoncreds.Record{}
	for _, r := range recs {
		byID[r.ID] = r
	}
	if len(bom.Components) != len(recs) {
		t.Fatalf("%d components, %d registry records",
			len(bom.Components), len(recs))
	}

	seen := map[string]bool{}
	for _, c := range bom.Components {
		if c.Type != "cryptographic-asset" {
			t.Errorf("%s: type %q", c.BOMRef, c.Type)
		}
		r, ok := byID[c.BOMRef]
		if !ok {
			t.Errorf("%s: not a registry record", c.BOMRef)
			continue
		}
		seen[c.BOMRef] = true
		if c.Name != r.Name {
			t.Errorf("%s: name %q != %q", c.BOMRef, c.Name, r.Name)
		}
		props := map[string]string{}
		for _, p := range c.Properties {
			props[p.Name] = p.Value
		}
		if props["anoncreds:quantum"] != r.Quantum {
			t.Errorf("%s: quantum %q != %q",
				c.BOMRef, props["anoncreds:quantum"], r.Quantum)
		}
		if props["anoncreds:classical"] != r.Classical {
			t.Errorf("%s: classical %q != %q",
				c.BOMRef, props["anoncreds:classical"], r.Classical)
		}
		if props["anoncreds:registry-id"] != r.ID {
			t.Errorf("%s: registry-id", c.BOMRef)
		}
		if r.Quantum == "broken" {
			lv := c.CryptoProperties.AlgorithmProperties.NISTQuantumSecurityLevel
			if lv == nil || *lv != 0 {
				t.Errorf("%s: quantum broken but nistQuantumSecurityLevel not 0",
					c.BOMRef)
			}
		}
	}
	for id := range byID {
		if !seen[id] {
			t.Errorf("%s: registry record missing from CBOM", id)
		}
	}
}
