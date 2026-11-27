package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestV094ControlledTraversalWorkflow(t *testing.T) {
	marker := "VULNORA_OWNED_MARKER_094"
	for _, tc := range []struct {
		name       string
		vulnerable bool
		direct     bool
		expected   string
	}{{"observed", true, true, "observed"}, {"secure", false, true, "not_observed"}, {"missing_canary", false, false, "inconclusive"}} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query().Get("file")
				if (tc.direct && q == "canary.txt") || (tc.vulnerable && q == "../canary.txt") {
					_, _ = w.Write([]byte(marker))
					return
				}
				_, _ = w.Write([]byte("hello world"))
			}))
			defer srv.Close()
			cfg := Config{Target: srv.URL + "/view.php?file=readme.txt", Scope: "path", Active: true, DisableAutoProbes: true, MaxPages: 1, MaxRequests: 12, RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows"), WorkflowIDs: []string{"generic-path-traversal"}, FICanary: "canary.txt", FIMarker: marker}
			report, err := Run(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if len(report.ParameterAssessments) != 1 || report.ParameterAssessments[0].Outcome != tc.expected || len(report.Observations) != map[bool]int{true: 1, false: 0}[tc.vulnerable] {
				t.Fatalf("unexpected report assessments=%+v observations=%+v skipped=%+v errs=%v", report.ParameterAssessments, report.Observations, report.SkippedWorkflows, report.Errors)
			}
			if report.ParameterAssessments[0].Reason == "" {
				t.Fatal("missing validation diagnostic reason")
			}
		})
	}
}
