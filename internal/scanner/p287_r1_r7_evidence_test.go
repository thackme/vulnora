package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// P287: The catalog is loaded as-is, without workflow IDs or special operator
// registration. A controlled positive must not turn a blocked traversal into
// a positive, and controlled file reading is not unrestricted file access.
func TestP287AutomaticFileEvidencePositiveAndSecureNegative(t *testing.T) {
	const marker = "VULNORA_P287_OWNED_MARKER_2026"
	const canary = "owned-canary.txt"
	for _, vulnerable := range []bool{true, false} {
		t.Run(map[bool]string{true: "controlled_positive", false: "blocked_negative"}[vulnerable], func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/lab/view.php" {
					http.NotFound(w, r)
					return
				}
				value := r.URL.Query().Get("page")
				switch {
				case value == canary:
					if vulnerable {
						fmt.Fprint(w, marker)
					} else {
						http.Error(w, "DENIED", http.StatusForbidden)
					}
				case value == "../"+canary || value == "../../"+canary:
					// Direct file reading may be allowed while traversal is blocked.
					http.Error(w, "PARENT_PATH_DENIED", http.StatusForbidden)
				default:
					fmt.Fprint(w, "BASELINE")
				}
			}))
			defer srv.Close()
			dir := t.TempDir()
			for _, name := range []string{"fi-canary.yaml", "generic-path-traversal.yaml"} {
				data, err := os.ReadFile(filepath.Join("..", "..", "workflows", name))
				if err != nil {
					t.Fatal(err)
				}
				data = append([]byte("candidate_paths: /lab/view.php\n"), data...)
				if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			result, err := Run(context.Background(), Config{
				Target: srv.URL + "/lab/view.php?page=home", Scope: "path", Active: true,
				DisableAutoProbes: true, FICanary: canary, FIMarker: marker, MaxPages: 1,
				MaxRequests: 30, WorkflowsDir: dir, RulesDir: t.TempDir(),
			})
			if err != nil {
				t.Fatal(err)
			}
			observedFI, observedR7 := false, false
			for _, f := range result.Findings {
				if f.RuleID == "fi-canary" && f.Status == "confirmed" {
					observedFI = true
				}
			}
			for _, f := range result.Observations {
				if f.RuleID == "generic-path-traversal" {
					observedR7 = true
				}
			}
			if observedFI != vulnerable || observedR7 {
				t.Fatalf("incorrect evidence classification: fi=%v traversal=%v positive=%v assessments=%+v", observedFI, observedR7, vulnerable, result.ParameterAssessments)
			}
			if result.Stats.ActiveRequests > 20 || result.Stats.RequestsTotal > 30 {
				t.Fatalf("budgets exceeded: %+v", result.Stats)
			}
		})
	}
}
