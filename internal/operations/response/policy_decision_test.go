package response

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"testing"
)

func TestAuthorizationDecisionOutcomes(t *testing.T) {
	step := contract.Step{Input: "viewer", Baseline: "analyst", Value: "protected:SAFE", DenyMarker: "ACCESS_DENIED", ExpectedAccess: "deny"}
	reference := contract.Response{URL: "http://example.test/resource", AuthContext: "analyst", Status: 200, Body: "protected:SAFE"}
	cases := []struct {
		name           string
		status         int
		body, expected string
	}{
		{"leaked protected record", 200, "protected:SAFE", "violation_candidate"},
		{"secure denial", 403, "ACCESS_DENIED", "denied"},
		{"login page HTTP 200", 200, "ACCESS_DENIED sign in", "denied"},
		{"dynamic public HTML", 200, "public dynamic content", "inconclusive"},
		{"redirect", 302, "protected:SAFE", "inconclusive"},
		{"server failure", 500, "protected:SAFE", "inconclusive"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			viewer := contract.Response{URL: reference.URL, AuthContext: "viewer", Status: tc.status, Body: tc.body}
			v, err := AuthorizationDecision(step, map[string]any{"viewer": viewer, "analyst": reference}, nil, context.Background())
			if err != nil {
				t.Fatal(err)
			}
			decision := v.(contract.PolicyDecision)
			if decision.Outcome != tc.expected {
				t.Fatalf("outcome=%q expected=%q", decision.Outcome, tc.expected)
			}
			if len(decision.LowerBodySHA256) != 64 || len(decision.AuthorizedBodySHA256) != 64 {
				t.Fatal("missing evidence fingerprints")
			}
			match, err := PolicyOutcomeIs(contract.Step{Input: "decision", Value: tc.expected}, map[string]any{"decision": decision}, nil, context.Background())
			if err != nil || match != true {
				t.Fatalf("decision predicate %v %v", match, err)
			}
		})
	}
}

func TestAuthorizationDecisionGuardrails(t *testing.T) {
	step := contract.Step{Input: "lower", Baseline: "reference", Value: "protected:SAFE", DenyMarker: "DENIED", ExpectedAccess: "deny"}
	ref := contract.Response{URL: "http://example.test/resource", AuthContext: "analyst", Status: 200, Body: "protected:SAFE"}
	lower := contract.Response{URL: ref.URL, AuthContext: "viewer", Status: 200, Body: "protected:SAFE"}
	tests := []struct {
		name       string
		ref, lower contract.Response
		wantErr    bool
		outcome    string
	}{
		{"same context", ref, contract.Response{URL: ref.URL, AuthContext: "analyst", Status: 200, Body: lower.Body}, true, ""},
		{"different URL", ref, contract.Response{URL: "http://example.test/other", AuthContext: "viewer", Status: 200, Body: lower.Body}, true, ""},
		{"missing authorized marker", contract.Response{URL: ref.URL, AuthContext: "analyst", Status: 200, Body: "unrelated"}, lower, false, "inconclusive"},
		{"reference auth failure", contract.Response{URL: ref.URL, AuthContext: "analyst", Status: 401, Body: "DENIED"}, lower, false, "inconclusive"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v, err := AuthorizationDecision(step, map[string]any{"lower": tc.lower, "reference": tc.ref}, nil, context.Background())
			if (err != nil) != tc.wantErr {
				t.Fatalf("err=%v wantErr=%v", err, tc.wantErr)
			}
			if !tc.wantErr && v.(contract.PolicyDecision).Outcome != tc.outcome {
				t.Fatalf("outcome=%v", v)
			}
		})
	}
	step.ExpectedAccess = "allow"
	d, err := AuthorizationDecision(step, map[string]any{"lower": lower, "reference": ref}, nil, context.Background())
	if err != nil || d.(contract.PolicyDecision).Outcome != "allowed" {
		t.Fatalf("expected allowed, got %v %v", d, err)
	}
}
