package profile

import (
	"encoding/json"
	"github.com/YOUR_USERNAME/php-assessment/internal/scanner"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV042MappedProfile(t *testing.T) {
	p, err := Load("../../profiles/php-lab-mapped-get.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Definitions) != 3 || len(p.DiscoveryFilters) != 3 {
		t.Fatalf("bad mapping: %+v", p)
	}
	if err := p.ValidateTarget("https://external.example/mapping/", true); err == nil {
		t.Fatal("accepted external host")
	}
	if err := p.ValidateTarget("http://127.0.0.1:8080/mapping/", false); err == nil {
		t.Fatal("did not require active approval")
	}
	c := p.Coverage(scanner.Report{SkippedWorkflows: []scanner.WorkflowSkip{{ID: "mapped-id-reflection", Reason: "not_applicable: no discovered in-scope GET parameter matches profile criteria"}}})
	if len(c) != 3 {
		t.Fatal(c)
	}
	for _, entry := range c {
		if entry.ApplicabilityConfidence == "" || entry.ApplicabilityReason == "" || entry.Category == "" {
			t.Fatalf("metadata lost: %+v", entry)
		}
		if entry.WorkflowID == "mapped-id-reflection" && entry.Outcome != "not_applicable" {
			t.Fatal(entry)
		}
	}
}
func TestV042MappedInvalidConfidenceFailsClosed(t *testing.T) {
	b, err := os.ReadFile("../../profiles/php-lab-mapped-get.json")
	if err != nil {
		t.Fatal(err)
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	m.Checks[0].Discovery.Confidence = "confirmed"
	dst := filepath.Join("../../profiles", "v042-invalid-tmp.json")
	defer os.Remove(dst)
	data, _ := json.Marshal(m)
	if err := os.WriteFile(dst, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dst); err == nil || !strings.Contains(err.Error(), "confidence") {
		t.Fatalf("expected confidence error, got %v", err)
	}
}
