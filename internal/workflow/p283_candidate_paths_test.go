package workflow

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestP283CandidatePathValidationAndParsing(t *testing.T) {
	for _, tc := range []struct {
		name, paths string
		valid       bool
	}{
		{"valid", "/dvwa/vulnerabilities/sqli/", true},
		{"root", "/", true},
		{"relative", "dvwa/sqli", false},
		{"query", "/dvwa/?id=1", false},
		{"encoded", "/dvwa/%2f", false},
		{"traversal", "/dvwa/../admin", false},
		{"duplicate", "/a/,/a/", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, err := os.ReadFile(filepath.Join("..", "..", "workflows", "generic-sql-get.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			content := strings.Replace(string(b), "exclude_candidate_paths: /dvwa/vulnerabilities/sqli/,/dvwa/vulnerabilities/sqli_blind/", "candidate_paths: "+tc.paths, 1)
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "check.yaml"), []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
			defs, err := Load(dir, DefaultRegistry())
			if tc.valid && (err != nil || len(defs) != 1) {
				t.Fatalf("expected valid, got %v", err)
			}
			if !tc.valid && err == nil {
				t.Fatalf("accepted invalid %q", tc.paths)
			}
		})
	}
}

func TestP283DefaultCatalogIncludesSQLStrategies(t *testing.T) {
	definitions, err := Load(filepath.Join("..", "..", "workflows"), DefaultRegistry())
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, d := range definitions {
		found[d.ID] = true
	}
	for _, id := range []string{"generic-sql-get", "dvwa-sql-region", "dvwa-sql-blind-status"} {
		if !found[id] {
			t.Errorf("missing automatic SQL strategy %q", id)
		}
	}
}
