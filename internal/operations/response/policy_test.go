package response

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"testing"
)

func TestPolicyViolationObserved(t *testing.T) {
	step := contract.Step{Input: "lower", Baseline: "analyst", Value: "protected_record:LAB_2026_SAFE", DenyMarker: "ACCESS_DENIED"}
	analyst := contract.Response{Status: 200, AuthContext: "analyst", Body: "protected_record:LAB_2026_SAFE"}
	cases := []struct {
		name     string
		lower    contract.Response
		expected bool
	}{
		{"exposure candidate", contract.Response{Status: 200, AuthContext: "viewer", Body: "protected_record:LAB_2026_SAFE"}, true},
		{"secure deny", contract.Response{Status: 403, AuthContext: "viewer", Body: "ACCESS_DENIED"}, false},
		{"login page 200", contract.Response{Status: 200, AuthContext: "viewer", Body: "login ACCESS_DENIED protected_record:LAB_2026_SAFE"}, false},
		{"missing marker", contract.Response{Status: 200, AuthContext: "viewer", Body: "public content"}, false},
		{"same context", contract.Response{Status: 200, AuthContext: "analyst", Body: "protected_record:LAB_2026_SAFE"}, false},
		{"redirect", contract.Response{Status: 302, AuthContext: "viewer", Body: "protected_record:LAB_2026_SAFE"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, err := PolicyViolationObserved(step, map[string]any{"lower": tc.lower, "analyst": analyst}, nil, context.Background())
			if err != nil || v != tc.expected {
				t.Fatalf("got %v err=%v want %v", v, err, tc.expected)
			}
		})
	}
}
