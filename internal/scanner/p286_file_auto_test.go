package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// P286 verifies that endpoint restrictions are applied by the automatic
// file-parameter runner, not merely by the SQL candidate runner.
func TestP286AutomaticFileWorkflowsHonorDeclarativeEndpointPolicy(t *testing.T) {
	const marker = "VULNORA_P286_CONTROLLED_FILE_MARKER_2026"
	const canary = "p286-owned.txt"
	for _, tc := range []struct {
		name, policy   string
		wantAssessment bool
	}{
		{"eligible", "/lab/view.php", true},
		{"excluded", "/other/view.php", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hits := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/lab/view.php" {
					http.NotFound(w, r)
					return
				}
				if r.URL.Query().Get("page") == canary {
					hits++
					_, _ = w.Write([]byte(marker))
					return
				}
				_, _ = w.Write([]byte("BASELINE"))
			}))
			defer server.Close()
			dir := t.TempDir()
			for _, name := range []string{"fi-canary.yaml", "generic-path-traversal.yaml"} {
				raw, err := os.ReadFile(filepath.Join("..", "..", "workflows", name))
				if err != nil {
					t.Fatal(err)
				}
				raw = append([]byte("candidate_paths: "+tc.policy+"\n"), raw...)
				if err := os.WriteFile(filepath.Join(dir, name), raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			report, err := Run(context.Background(), Config{
				Target: server.URL + "/lab/view.php?page=default", Scope: "path", Active: true, DisableAutoProbes: true,
				FICanary: canary, FIMarker: marker, MaxPages: 1, MaxRequests: 24,
				RulesDir: t.TempDir(), WorkflowsDir: dir,
			})
			if err != nil {
				t.Fatal(err)
			}
			seen := map[string]bool{}
			for _, a := range report.ParameterAssessments {
				if a.Workflow == "fi-canary" || a.Workflow == "generic-path-traversal" {
					seen[a.Workflow] = true
				}
			}
			if tc.wantAssessment {
				if !seen["fi-canary"] || !seen["generic-path-traversal"] {
					t.Fatalf("missing automatic assessments: %+v", seen)
				}
				if hits == 0 {
					t.Fatal("configured canary never requested")
				}
			} else if len(seen) != 0 || hits != 0 {
				t.Fatalf("excluded workflows were probed: assessments=%v hits=%d", seen, hits)
			}
			if report.Stats.ActiveRequests > 20 {
				t.Fatalf("shared active budget exceeded: %d", report.Stats.ActiveRequests)
			}
			if report.Stats.RequestsTotal > 24 {
				t.Fatalf("total budget exceeded: %d", report.Stats.RequestsTotal)
			}
		})
	}
}
