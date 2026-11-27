package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestV09948R8SessionEvidenceRequiresVerifiedCookieAccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html>public</html>")
	}))
	defer srv.Close()
	report, err := Run(context.Background(), Config{
		Target: srv.URL + "/", Scope: "path", DisableAutoProbes: true, MaxPages: 1, MaxRequests: 12,
		RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows"),
		WorkflowIDs: []string{"r8-session-access-evidence"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.WorkflowOutcomes) != 1 || report.WorkflowOutcomes[0].Outcome != "not_assessed" {
		t.Fatalf("missing fail-closed session outcome: %+v", report.WorkflowOutcomes)
	}
	if report.Stats.ActiveRequests != 0 || len(report.ParameterAssessments) != 0 || len(report.Findings) != 0 {
		t.Fatalf("passive session workflow initiated verification or fabricated findings: %+v", report)
	}
}

func TestV09948R8SessionEvidenceCorrelatesApprovedNegativeControl(t *testing.T) {
	requestCount := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount++
		if r.URL.Path == "/protected" && strings.Contains(r.Header.Get("Cookie"), "demo=valid") {
			fmt.Fprint(w, "authorized marker VULNORA_SESSION_PROOF")
			return
		}
		fmt.Fprint(w, "public login page")
	}))
	defer srv.Close()
	report, err := Run(context.Background(), Config{
		Target: srv.URL + "/", Scope: "path", DisableAutoProbes: true, MaxPages: 1, MaxRequests: 12,
		RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows"),
		WorkflowIDs: []string{"r8-session-access-evidence"},
		Cookie:      "demo=valid", SessionVerifyURL: srv.URL + "/protected", SessionVerifyMarker: "VULNORA_SESSION_PROOF",
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.AuthStatus != "authenticated_verified_with_cookie" {
		t.Fatalf("auth status %s", report.AuthStatus)
	}
	if len(report.WorkflowOutcomes) != 1 || report.WorkflowOutcomes[0].Outcome != "applicability_observed" {
		t.Fatalf("session correlation outcome: %+v", report.WorkflowOutcomes)
	}
	if len(report.ParameterAssessments) != 1 || report.ParameterAssessments[0].Outcome != "applicability_observed" {
		t.Fatalf("missing session assessment: %+v", report.ParameterAssessments)
	}
	if report.Stats.ActiveRequests != 0 || len(report.Findings) != 0 || len(report.Observations) != 0 {
		t.Fatalf("session evidence must not claim vulnerability or send active requests: %+v", report)
	}
	if requestCount > 4 {
		t.Fatalf("unexpected extra requests: %d", requestCount)
	}
}
