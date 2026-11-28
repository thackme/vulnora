package scanner

import (
	"testing"

	"github.com/YOUR_USERNAME/php-assessment/internal/workflow"
)

func TestR9MergedPHPinfoFindingLedger(t *testing.T) {
	const url = "http://127.0.0.1:18143/phpinfo.php"
	const other = "http://127.0.0.1:18143/other.php"
	defs := []workflow.Definition{{ID: "phpinfo-workflow"}}
	cases := []struct {
		name          string
		finding       Finding
		assessment    ParameterAssessment
		wantConfirmed int
		wantOutcome   string
	}{
		{
			name:          "merged crawler and verified anonymous workflow",
			finding:       Finding{RuleID: "phpinfo-verified", DetectedBy: []string{"phpinfo-verified", "phpinfo-workflow"}, URL: url, Status: "confirmed"},
			assessment:    ParameterAssessment{Workflow: "phpinfo-workflow", URL: url, Outcome: "public_exposure_confirmed"},
			wantConfirmed: 1, wantOutcome: "result_observed",
		},
		{
			name:          "workflow primary rule with verified public outcome",
			finding:       Finding{RuleID: "phpinfo-workflow", URL: url, Status: "confirmed"},
			assessment:    ParameterAssessment{Workflow: "phpinfo-workflow", URL: url, Outcome: "public_exposure_confirmed"},
			wantConfirmed: 1, wantOutcome: "result_observed",
		},
		{
			name:          "authenticated crawler finding cannot validate denied anonymous access",
			finding:       Finding{RuleID: "phpinfo-verified", DetectedBy: []string{"phpinfo-verified", "phpinfo-workflow"}, URL: url, Status: "confirmed"},
			assessment:    ParameterAssessment{Workflow: "phpinfo-workflow", URL: url, Outcome: "not_observed"},
			wantConfirmed: 0, wantOutcome: "assessed_no_finding",
		},
		{
			name:          "different endpoint must not be attributed",
			finding:       Finding{RuleID: "phpinfo-verified", DetectedBy: []string{"phpinfo-verified", "phpinfo-workflow"}, URL: other, Status: "confirmed"},
			assessment:    ParameterAssessment{Workflow: "phpinfo-workflow", URL: url, Outcome: "public_exposure_confirmed"},
			wantConfirmed: 0, wantOutcome: "assessed_no_finding",
		},
		{
			name:          "anonymous success does not attribute unrelated finding",
			finding:       Finding{RuleID: "phpinfo-verified", DetectedBy: []string{"phpinfo-verified"}, URL: url, Status: "confirmed"},
			assessment:    ParameterAssessment{Workflow: "phpinfo-workflow", URL: url, Outcome: "public_exposure_confirmed"},
			wantConfirmed: 0, wantOutcome: "assessed_no_finding",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			report := Report{
				Findings:             []Finding{tc.finding},
				ParameterAssessments: []ParameterAssessment{tc.assessment},
			}
			result := reconcileWorkflowOutcomes(defs, report)
			if len(result) != 1 || result[0].ConfirmedFindings != tc.wantConfirmed || result[0].Outcome != tc.wantOutcome {
				t.Fatalf("got %+v, want count=%d outcome=%q", result, tc.wantConfirmed, tc.wantOutcome)
			}
		})
	}
}
