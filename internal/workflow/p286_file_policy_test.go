package workflow

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestP286FileParameterEndpointPolicyValidation(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "workflows", "fi-canary.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, policy string
		wantError    bool
	}{
		{"valid", "/lab/view.php", false},
		{"relative", "lab/view.php", true},
		{"encoded", "/lab/%2e%2e/view.php", true},
		{"duplicate", "/lab/view.php,/lab/view.php", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "fi-canary.yaml")
			if err := os.WriteFile(path, []byte("candidate_paths: "+tc.policy+"\n"+string(raw)), 0600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(dir, DefaultRegistry())
			if (err != nil) != tc.wantError {
				t.Fatalf("policy %q unexpected error %v", tc.policy, err)
			}
			if tc.wantError && err != nil && !strings.Contains(err.Error(), "candidate") {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}
