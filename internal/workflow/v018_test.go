package workflow

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"strings"
	"testing"
)

func TestV018WorkflowsValidateAndEvidence(t *testing.T) {
	defs, err := Load("../../examples/verified-authorization", DefaultRegistry())
	if err != nil || len(defs) != 2 {
		t.Fatalf("definitions=%d err=%v", len(defs), err)
	}
	ctx := context.Background()
	registry := DefaultRegistry()
	registry["http.request"] = func(s Step, _ map[string]any, _ Fetch, _ context.Context) (any, error) {
		path := s.Path
		body := "ACCESS_DENIED"
		status := 401
		if strings.HasSuffix(path, "identity-proof.php") {
			if s.AuthContext == "viewer" {
				body = "identity_marker:viewer:LAB_ONLY"
				status = 200
			}
			if s.AuthContext == "analyst" {
				body = "identity_marker:analyst:LAB_ONLY"
				status = 200
			}
		} else {
			if s.AuthContext == "analyst" || strings.HasSuffix(path, "protected-report-insecure.php") {
				body = "protected_record:LAB_2026_SAFE"
				status = 200
			} else {
				status = 403
			}
		}
		return contract.Response{URL: "http://lab/" + strings.TrimPrefix(path, "./"), AuthContext: s.AuthContext, Status: status, Method: "GET", Body: body}, nil
	}
	fetch := func(_ context.Context, _ string) (Response, error) { return Response{}, nil }
	for _, d := range defs {
		result, err := Execute(ctx, d, registry, fetch)
		if err != nil {
			t.Fatal(err)
		}
		if d.ID == "verified-policy-lab" {
			if result == nil || result.Status != "confirmed" || len(result.EvidenceRecords) < 3 {
				t.Fatalf("expected confirmed with evidence, got %+v", result)
			}
			found := false
			for _, r := range result.EvidenceRecords {
				if r.Operation == "verify.authorization_policy" && r.TestedProofStep == "viewer_proof" && r.ReferenceProofStep == "analyst_proof" {
					found = true
				}
			}
			if !found {
				t.Fatal("missing correlated policy evidence")
			}
		} else if result != nil {
			t.Fatalf("secure workflow matched: %+v", result)
		}
	}
	// Neither evidence nor result descriptions should leak cookie secrets.
	for _, d := range defs {
		if strings.Contains(d.Description, "vulnora_role=") {
			t.Fatal("credentials in workflow")
		}
	}
}

func TestV018NoArbitraryAuthConfirmation(t *testing.T) {
	d := Definition{ID: "x", Name: "X", Kind: "vulnerability", VulnerabilityID: "auth.policy_violation", Steps: []Step{
		{Use: "http.request", Method: "GET", Path: "./x", SaveAs: "r"},
		{Use: "response.body_contains", Input: "r", Value: "marker", SaveAs: "matched"},
	}, Result: Result{ConfirmedWhen: "matched", Status: "confirmed"}}
	if err := d.Validate(DefaultRegistry()); err == nil {
		t.Fatal("arbitrary authorization confirmation accepted")
	}
}
