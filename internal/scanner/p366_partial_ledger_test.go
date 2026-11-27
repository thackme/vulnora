package scanner

import (
	"strings"
	"testing"

	"github.com/YOUR_USERNAME/php-assessment/internal/workflow"
)

func TestP366SkippedWorkflowDoesNotErasePartialEvidence(t *testing.T) {
	defs := []workflow.Definition{{ID: "partial"}}
	r := Report{
		SkippedWorkflows:     []WorkflowSkip{{ID: "partial", Reason: "request budget exhausted"}},
		ParameterAssessments: []ParameterAssessment{{Workflow: "partial", Outcome: "observed"}},
		Findings:             []Finding{{RuleID: "partial", Status: "confirmed"}},
	}
	row := reconcileWorkflowOutcomes(defs, r)[0]
	if row.Outcome != "result_observed" || row.ConfirmedFindings != 1 || row.ParameterAssessments != 1 || !strings.Contains(row.Reason, "request budget exhausted") {
		t.Fatalf("partial evidence erased or coverage hidden: %+v", row)
	}
}

func TestP366SkipDoesNotMaskWorkflowError(t *testing.T) {
	row := reconcileWorkflowOutcomes([]workflow.Definition{{ID: "mixed"}}, Report{
		SkippedWorkflows: []WorkflowSkip{{ID: "mixed", Reason: "budget exhausted"}},
		Errors:           []string{"workflow mixed: HTTP request error"},
	})[0]
	if row.Outcome != "inconclusive" || row.ExecutionErrors != 1 || !strings.Contains(row.Reason, "budget exhausted") {
		t.Fatalf("error masked by skip: %+v", row)
	}
}

func TestP366AllSkippedInputsNeverClaimCleanAssessment(t *testing.T) {
	row := reconcileWorkflowOutcomes([]workflow.Definition{{ID: "all-skipped"}}, Report{
		ParameterAssessments: []ParameterAssessment{{Workflow: "all-skipped", Outcome: "skipped"}},
	})[0]
	if row.Outcome != "not_assessed" || row.ParameterOutcomes["skipped"] != 1 {
		t.Fatalf("false clean assessment: %+v", row)
	}
}

func TestP366MixedNegativeAndSkippedMustBeInconclusive(t *testing.T) {
	row := reconcileWorkflowOutcomes([]workflow.Definition{{ID: "mixed"}}, Report{
		ParameterAssessments: []ParameterAssessment{{Workflow: "mixed", Outcome: "not_observed"}, {Workflow: "mixed", Outcome: "skipped"}},
	})[0]
	if row.Outcome != "inconclusive" {
		t.Fatalf("partial check overclaimed negative: %+v", row)
	}
}

func TestP366NeverEvaluatedWorkflowNotAssessed(t *testing.T) {
	row := reconcileWorkflowOutcomes([]workflow.Definition{{ID: "missing"}}, Report{})[0]
	if row.Outcome != "not_assessed" {
		t.Fatalf("non-execution mislabeled: %+v", row)
	}
}
