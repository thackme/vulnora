package profile

import (
	"github.com/YOUR_USERNAME/php-assessment/internal/scanner"
	"strings"
	"testing"
)

func v050Fixtures() (AssessmentPlan, scanner.Report) {
	p := AssessmentPlan{ProfileID: "fixture", Target: "http://127.0.0.1:8080/verification/", Entries: []AssessmentPlanEntry{
		{WorkflowID: "fi", Decision: "eligible_for_controlled_verification", Endpoint: "http://127.0.0.1:8080/verification/fi/", Parameter: "page"},
		{WorkflowID: "sql", Decision: "needs_input_confirmation", Endpoint: "http://127.0.0.1:8080/verification/sql.php", Parameter: "item"},
	}}
	r := scanner.Report{Target: p.Target, Status: "completed", Profile: &scanner.ProfileSummary{ID: "fixture", Coverage: []scanner.CoverageEntry{
		{WorkflowID: "fi", Outcome: "confirmed"}, {WorkflowID: "sql", Outcome: "confirmed"},
	}, ParameterCoverage: []scanner.ParameterCoverageEntry{
		{WorkflowID: "fi", Outcome: "confirmed", URL: "http://127.0.0.1:8080/verification/fi/", Parameter: "page"},
		{WorkflowID: "sql", Outcome: "confirmed", URL: "http://127.0.0.1:8080/verification/sql.php", Parameter: "item"},
	}}}
	return p, r
}
func TestV050ReconcileAndDeviation(t *testing.T) {
	p, r := v050Fixtures()
	out, err := ReconcileAssessmentPlan(p, r)
	if err != nil {
		t.Fatal(err)
	}
	if out.Summary.Total != 2 || out.Summary.Confirmed != 2 || out.Summary.PlanDeviation != 1 {
		t.Fatalf("bad summary %+v", out.Summary)
	}
	if out.Entries[1].Execution != "assessed_with_plan_deviation" {
		t.Fatalf("missing deviation: %+v", out.Entries[1])
	}
}
func TestV050NoUnrelatedInputProof(t *testing.T) {
	p, r := v050Fixtures()
	r.Profile.ParameterCoverage[0].Parameter = "unrelated"
	out, err := ReconcileAssessmentPlan(p, r)
	if err != nil {
		t.Fatal(err)
	}
	if out.Summary.Confirmed != 1 || out.Summary.NotAssessed != 1 || out.Entries[0].Outcome != "not_assessed" {
		t.Fatalf("mismatched input counted as proof: %+v", out)
	}
}
func TestV050FailClosedIdentity(t *testing.T) {
	tests := []struct {
		name   string
		change func(*AssessmentPlan, *scanner.Report)
	}{
		{"target", func(_ *AssessmentPlan, r *scanner.Report) { r.Target = "http://127.0.0.1:8081/verification/" }},
		{"profile", func(_ *AssessmentPlan, r *scanner.Report) { r.Profile.ID = "other" }},
		{"extra workflow", func(_ *AssessmentPlan, r *scanner.Report) {
			r.Profile.Coverage = append(r.Profile.Coverage, scanner.CoverageEntry{WorkflowID: "extra"})
		}},
		{"duplicate workflow", func(p *AssessmentPlan, _ *scanner.Report) { p.Entries = append(p.Entries, p.Entries[0]) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pp, rr := v050Fixtures()
			tt.change(&pp, &rr)
			_, err := ReconcileAssessmentPlan(pp, rr)
			if err == nil {
				t.Fatal("unexpected success")
			}
		})
	}
}
func TestV050MissingRuntimeNotSecure(t *testing.T) {
	p, r := v050Fixtures()
	r.Profile.ParameterCoverage = nil
	r.Profile.Coverage[0].Outcome = "no_match"
	out, err := ReconcileAssessmentPlan(p, r)
	if err != nil {
		t.Fatal(err)
	}
	if out.Summary.Confirmed != 0 || out.Summary.NotAssessed != 2 || !strings.Contains(out.Note, "does not establish security") {
		t.Fatalf("unsupported positive: %+v", out)
	}
}
