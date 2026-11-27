package assessment

import "testing"

func TestV09913TraversalDiagnosticGuard(t *testing.T) {
	for _, tc := range []struct { name, status, outcome, reason, want string }{
		{"positive", "completed", "observed", "controlled canary marker observed", "observed"},
		{"negative", "completed", "not_observed", "bounded controls completed without marker observation", "not_observed"},
		{"missing prerequisite", "completed", "not_observed", "controlled canary prerequisite not verified", "inconclusive"},
		{"interrupted", "failed", "not_observed", "bounded controls completed without marker observation", "inconclusive"},
		{"unknown", "completed", "observed", "unrecognized diagnostic", "inconclusive"},
		{"unknown outcome", "completed", "confirmed", "controlled canary marker observed", "inconclusive"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := reviewTraversalEvidence(EvidenceEntry{Classification:tc.outcome, Endpoint:"http://localhost/view", Parameter:"file"}, tc.status, tc.reason)
			if e.Classification != tc.want || e.Exploitability != "not_established" {t.Fatalf("unexpected evidence: %+v",e)}
		})
	}
}
