package scanner

import (
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"strings"
	"testing"
)

func TestMutillidaeR3SecurityPolicyClassification(t *testing.T) {
	cases := []struct{ level, positive, negative, expected string }{
		{"5", "accepted_observed", "rejected_observed", "policy_controls_observed"},
		{"0", "accepted_observed", "accepted_observed", "unrestricted_extension_acceptance_observed"},
		{"5", "accepted_observed", "accepted_observed", "inconclusive"},
		{"0", "unknown", "rejected_observed", "inconclusive"},
	}
	for _, tc := range cases {
		d := contract.MutillidaeUploadDiagnostic{Requests: 3, SecurityLevel: tc.level, Positive: tc.positive, Negative: tc.negative}
		got, reason := mutillidaeR3PolicyOutcome(d)
		if got != tc.expected || reason == "" || strings.Contains(strings.ToLower(reason), "confirmed vulnerability") {
			t.Fatalf("%+v -> %s %s", tc, got, reason)
		}
	}
	d := contract.MutillidaeUploadDiagnostic{Requests: 1}
	outcome, _ := mutillidaeR3PolicyOutcome(d)
	if outcome != "not_assessed" {
		t.Fatal(outcome)
	}
}
