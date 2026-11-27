package scanner

import (
	"github.com/YOUR_USERNAME/php-assessment/internal/workflow"
	"testing"
)

func TestNormalizedAssessmentsPreserveStatusAndScope(t *testing.T) {
	r := Report{
		Findings: []Finding{
			{RuleID: "phpinfo", Status: "potential", URL: "http://localhost/phpinfo.php"},
			{RuleID: "auth", Status: "confirmed", Verification: &workflow.VerificationScope{Scope: "configured_policy", ProductionIdentityVerified: false}},
			{RuleID: "fi", Status: "confirmed"},
		},
		Observations: []Finding{
			{RuleID: "idle", Status: "observed", EvidenceRecords: []workflow.EvidenceRecord{{Operation: "response.session_timeout_outcome", TimeoutOutcome: "inconclusive", TimeoutReason: "precondition_not_met"}}},
			{RuleID: "absolute", Status: "observed", EvidenceRecords: []workflow.EvidenceRecord{{Operation: "time.wait"}, {Operation: "response.session_timeout_outcome", TimeoutOutcome: "secure", TimeoutReason: "server_denied_after_policy_interval"}}},
			{RuleID: "policy", Status: "observed", EvidenceRecords: []workflow.EvidenceRecord{{Operation: "response.policy_outcome_is", PolicyOutcome: "violation_candidate"}}},
		},
		SkippedWorkflows: []WorkflowSkip{{ID: "dependent", Reason: "missing required capability"}},
	}
	got := normalizeAssessmentResults(r)
	if len(got) != 7 {
		t.Fatalf("got %d results: %+v", len(got), got)
	}
	wants := []string{"potential", "verified_configured_condition", "confirmed", "inconclusive", "secure", "violation_candidate", "not_assessed"}
	for i, w := range wants {
		if got[i].Outcome != w {
			t.Errorf("%d: got %s want %s", i, got[i].Outcome, w)
		}
	}
	if got[1].Reason != "production_identity_unverified" || got[1].VerificationScope != "configured_policy" {
		t.Fatal("lab identity scope lost")
	}
	if got[3].Reason != "precondition_not_met" {
		t.Fatal("inconclusive reason lost")
	}
	if len(got[4].EvidenceOperations) != 2 {
		t.Fatal("evidence operations lost")
	}
}
