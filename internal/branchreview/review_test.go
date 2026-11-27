package branchreview

import (
	"github.com/YOUR_USERNAME/php-assessment/internal/inputinventory"
	"testing"
)

func fixture() (inputinventory.ReviewedWorkflow, inputinventory.WorkflowExecution) {
	plan := inputinventory.ReviewedWorkflow{Version: 1, Target: "http://127.0.0.1:8080/", MaxAssessmentRequests: 4, MaxNetworkRequests: 6, Steps: []inputinventory.ReviewedWorkflowStep{{ID: "compare", FormID: "form_one", Operation: "response.compare"}, {ID: "headers", DependsOn: "compare", FormID: "form_one", Operation: "response.header_observe"}}}
	r := inputinventory.WorkflowExecution{Target: plan.Target, Mode: "reviewed_bounded_workflow", AssessmentRequests: 4, NetworkRequests: 6, Steps: []inputinventory.WorkflowStepResult{{ID: "compare", Operation: "response.compare", Decision: "comparison_observed", Assessment: &inputinventory.GETAssessment{Target: plan.Target, FormID: "form_one", Operation: "response.compare"}}, {ID: "headers", Operation: "response.header_observe", Decision: "header_observed", Assessment: &inputinventory.GETAssessment{Target: plan.Target, FormID: "form_one", Operation: "response.header_observe"}}}}
	r.Steps[0].Assessment.Verification.Outcome = "behavior_observed"
	r.Steps[1].Assessment.Verification.Outcome = "behavior_observed"
	return plan, r
}
func TestObservedBranchAndNoVulnerabilityClaim(t *testing.T) {
	p, r := fixture()
	out, err := Evaluate(p, r)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Decisions) != 2 || out.Decisions[0].Branch != "observation_supported" || out.Decisions[1].Branch != "observation_supported" || out.Status != "review_only" {
		t.Fatalf("unexpected %+v", out)
	}
}
func TestDependencySkipWhenComparisonInconclusive(t *testing.T) {
	p, r := fixture()
	r.Steps[0].Decision = "comparison_inconclusive"
	out, err := Evaluate(p, r)
	if err != nil {
		t.Fatal(err)
	}
	if out.Decisions[0].Branch != "inconclusive" || out.Decisions[1].Branch != "skip_dependency" {
		t.Fatalf("should fail closed: %+v", out.Decisions)
	}
}
func TestBindingMismatchAndBudgetReject(t *testing.T) {
	p, r := fixture()
	r.Steps[1].Assessment.FormID = "foreign"
	if _, err := Evaluate(p, r); err == nil {
		t.Fatal("foreign binding accepted")
	}
	p, r = fixture()
	r.NetworkRequests = 7
	if _, err := Evaluate(p, r); err == nil {
		t.Fatal("over-budget result accepted")
	}
	p, r = fixture()
	p.Steps[1].FormID = "different"
	if _, err := Evaluate(p, r); err == nil {
		t.Fatal("cross-form dependency accepted")
	}
}
func TestUnexecutedBranchNotTreatedAsSuccess(t *testing.T) {
	p, r := fixture()
	r.Steps = r.Steps[:1]
	out, err := Evaluate(p, r)
	if err != nil {
		t.Fatal(err)
	}
	if out.Decisions[1].Branch != "not_executed" {
		t.Fatalf("unexpected %+v", out.Decisions)
	}
}
