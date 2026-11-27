package verification

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"testing"
)

func TestIdentityMarkerRequiresAnonymousDenialAndExclusiveMarker(t *testing.T) {
	step := contract.Step{Input: "named", Baseline: "anonymous", Value: "identity_marker:viewer:LAB_ONLY"}
	valid := contract.Response{URL: "http://lab/identity", AuthContext: "viewer", Status: 200, Body: "identity_marker:viewer:LAB_ONLY"}
	anon := contract.Response{URL: "http://lab/identity", AuthContext: "anonymous", Status: 401, Body: "ACCESS_DENIED"}
	cases := []struct {
		name        string
		named, anon contract.Response
		want        bool
	}{
		{"valid", valid, anon, true},
		{"public marker", valid, contract.Response{URL: anon.URL, AuthContext: "anonymous", Status: 200, Body: valid.Body}, false},
		{"anonymous success", valid, contract.Response{URL: anon.URL, AuthContext: "anonymous", Status: 200, Body: "public"}, false},
		{"wrong named endpoint", contract.Response{URL: "http://lab/other", AuthContext: "viewer", Status: 200, Body: valid.Body}, anon, false},
		{"named login", contract.Response{URL: valid.URL, AuthContext: "viewer", Status: 200, Body: "login"}, anon, false},
		{"wrong context", contract.Response{URL: valid.URL, AuthContext: "anonymous", Status: 200, Body: valid.Body}, anon, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := IdentityMarker(step, map[string]any{"named": tc.named, "anonymous": tc.anon}, nil, context.Background())
			if err != nil {
				t.Fatal(err)
			}
			proof := got.(contract.IdentityProof)
			if proof.Verified != tc.want {
				t.Fatalf("verified=%v want %v", proof.Verified, tc.want)
			}
		})
	}
}

func TestAuthorizationPolicyRequiresIndependentPositiveProofs(t *testing.T) {
	step := contract.Step{Input: "decision", TestedProof: "tested", ReferenceProof: "reference"}
	tested := contract.IdentityProof{Verified: true, Context: "viewer", Endpoint: "http://lab/identity"}
	reference := contract.IdentityProof{Verified: true, Context: "analyst", Endpoint: "http://lab/identity"}
	decision := contract.PolicyDecision{Outcome: "violation_candidate", ExpectedAccess: "deny", ResourceURL: "http://lab/private", LowerContext: "viewer", AuthorizedContext: "analyst", LowerStatus: 200, AuthorizedStatus: 200}
	cases := []struct {
		name              string
		decision          contract.PolicyDecision
		tested, reference contract.IdentityProof
		want              bool
	}{
		{"confirmed", decision, tested, reference, true},
		{"unverified viewer", decision, contract.IdentityProof{Context: "viewer"}, reference, false},
		{"unverified analyst", decision, tested, contract.IdentityProof{Context: "analyst"}, false},
		{"wrong role", decision, contract.IdentityProof{Verified: true, Context: "attacker"}, reference, false},
		{"secure endpoint", contract.PolicyDecision{Outcome: "denied", ExpectedAccess: "deny", ResourceURL: decision.ResourceURL, LowerContext: "viewer", AuthorizedContext: "analyst", LowerStatus: 403, AuthorizedStatus: 200}, tested, reference, false},
		{"missing resource", contract.PolicyDecision{Outcome: "violation_candidate", ExpectedAccess: "deny", LowerContext: "viewer", AuthorizedContext: "analyst", LowerStatus: 200, AuthorizedStatus: 200}, tested, reference, false},
		{"same roles", decision, tested, contract.IdentityProof{Verified: true, Context: "viewer"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := AuthorizationPolicy(step, map[string]any{"decision": tc.decision, "tested": tc.tested, "reference": tc.reference}, nil, context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("got=%v want=%v", got, tc.want)
			}
		})
	}
}
