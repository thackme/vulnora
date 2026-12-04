package profile

import (
	"github.com/thackme/vulnora/internal/scanner"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBundledProfilePlanningAndSafeguards(t *testing.T) {
	p, err := Load(filepath.Join("..", "..", "internal", "profile", "testdata", "basic.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Definitions) != 3 {
		t.Fatalf("expected 3 checks, got %d", len(p.Definitions))
	}
	if err = p.ValidateTarget("http://127.0.0.1:8080/", false); err == nil || !strings.Contains(err.Error(), "-active") {
		t.Fatalf("expected approval error, got %v", err)
	}
	if err = p.ValidateTarget("http://example.com/", true); err == nil {
		t.Fatal("profile accepted external target")
	}
	if err = p.ValidateTarget("http://127.0.0.1:8080/", true); err != nil {
		t.Fatal(err)
	}
}
func TestMissingWorkflowFailsClosed(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "missing.json")
	if err := os.WriteFile(p, []byte(`{"id":"lab","name":"Lab","allowed_hosts":["localhost"],"checks":[{"directory":"../../examples/php-input","workflow_id":"unknown","mode":"active"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil {
		t.Fatal("missing profile workflow silently accepted")
	}
}
func TestCoverageDoesNotClaimSafe(t *testing.T) {
	p, err := Load(filepath.Join("..", "..", "internal", "profile", "testdata", "basic.json"))
	if err != nil {
		t.Fatal(err)
	}
	cov := p.Coverage(scanner.Report{})
	if len(cov) != 3 {
		t.Fatalf("unexpected coverage %+v", cov)
	}
	for _, item := range cov {
		if item.Outcome != "no_match" || !strings.Contains(item.Reason, "does not establish") {
			t.Fatalf("improper no-match classification: %+v", item)
		}
	}
}
func TestVulnerabilityProfileSelection(t *testing.T) {
	p, err := Load(filepath.Join("..", "..", "internal", "profile", "testdata", "vulnerabilities.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Definitions) != 3 {
		t.Fatalf("expected 3 vulnerability workflows, got %d", len(p.Definitions))
	}
	if err := p.ValidateTarget("http://127.0.0.1:8080/", true); err != nil {
		t.Fatal(err)
	}
}
