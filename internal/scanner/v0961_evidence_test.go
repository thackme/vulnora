package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestV0961SecureFixtureEvidence(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(r.URL.Query().Get("input")))
	}))
	defer srv.Close()
	report, err := Run(context.Background(), Config{Target: srv.URL + "/command-secure.php", Scope: "path", Active: true, AuthorizeLab: true, DisableAutoProbes: true, MaxPages: 1, MaxRequests: 12, RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "examples", "php-command-injection-secure")})
	if err != nil {
		t.Fatal(err)
	}
	if report.Stats.WorkflowsExecuted != 1 || len(report.ParameterAssessments) != 1 || report.ParameterAssessments[0].Outcome != "not_observed" {
		t.Fatalf("missing secure fixture outcome: %+v; errors: %v", report.ParameterAssessments, report.Errors)
	}
	for _, a := range report.AssessmentResults {
		if a.SourceKind == "parameter_assessment" && a.SourceID == "php-controlled-command-secure" && a.Outcome == "not_observed" && a.Reason != "" {
			return
		}
	}
	t.Fatalf("missing normalized result: %+v", report.AssessmentResults)
}
