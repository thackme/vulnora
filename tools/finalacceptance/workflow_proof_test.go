package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/YOUR_USERNAME/php-assessment/internal/inputinventory"
)

func makeWorkflowProofTest(t *testing.T) (string, string, string) {
	t.Helper()
	d := t.TempDir()
	selection := filepath.Join(d, "selection.json")
	yaml := filepath.Join(d, "plan.yaml")
	execPath := filepath.Join(d, "run.json")
	selected := selectionFile{Rows: []selectionRow{{FormID: "form_test", Method: "GET", Endpoint: "http://127.0.0.1:8080/get.php", Parameter: "q", Decision: "candidate_review"}, {FormID: "form_post", Method: "POST", Decision: "needs_approval"}}, Dependencies: []dependencyRow{{From: "compare", To: "headers", Status: "conditional_candidate_review"}}}
	b, _ := json.Marshal(selected)
	if e := os.WriteFile(selection, b, 0600); e != nil {
		t.Fatal(e)
	}
	plan := `version: 1
target: "http://127.0.0.1:8080/"
max_assessment_requests: 4
max_network_requests: 6
steps:
  - id: compare
    templates: "compare.json"
    form_id: form_test
    operation: response.compare
    baseline: "hello"
    changed: "world"
  - id: headers
    templates: "headers.json"
    form_id: form_test
    operation: response.header_observe
    baseline: "hello"
    depends_on: compare
    when: observed
`
	if e := os.WriteFile(yaml, []byte(plan), 0600); e != nil {
		t.Fatal(e)
	}
	assessment := &inputinventory.GETAssessment{FormID: "form_test", Endpoint: "http://127.0.0.1:8080/get.php", Parameter: "q"}
	result := inputinventory.WorkflowExecution{Target: "http://127.0.0.1:8080/", Mode: "reviewed_conditional_workflow", Decision: "completed", MaxAssessmentRequests: 4, AssessmentRequests: 4, MaxNetworkRequests: 6, NetworkRequests: 6, Steps: []inputinventory.WorkflowStepResult{{ID: "compare", Operation: "response.compare", Decision: "comparison_observed", Assessment: assessment, AssessmentRequests: 3, NetworkRequests: 4}, {ID: "headers", Operation: "response.header_observe", Decision: "header_observed", Assessment: assessment, AssessmentRequests: 1, NetworkRequests: 2}}}
	b, _ = json.Marshal(result)
	if e := os.WriteFile(execPath, b, 0600); e != nil {
		t.Fatal(e)
	}
	return selection, yaml, execPath
}
func TestReviewSelectionProofPositiveAndPlanTamper(t *testing.T) {
	sel, plan, run := makeWorkflowProofTest(t)
	p, e := reviewWorkflowSelection(sel, plan, run)
	if e != nil {
		t.Fatal(e)
	}
	if p.Status != "passed_scoped" || len(p.SourceHashes) != 3 || p.SelectedForm != "form_test" || p.Decision != "completed" {
		t.Fatalf("unexpected proof: %+v", p)
	}
	b, _ := os.ReadFile(plan)
	b = []byte(strings.ReplaceAll(string(b), "when: observed", "when: not_observed"))
	_ = os.WriteFile(plan, b, 0600)
	if _, e = reviewWorkflowSelection(sel, plan, run); e == nil {
		t.Fatal("altered conditional branch passed")
	}
}
func TestReviewSelectionProofFailsClosedOnExecutionAndApproval(t *testing.T) {
	sel, plan, run := makeWorkflowProofTest(t)
	var result inputinventory.WorkflowExecution
	if e := readJSON(run, &result); e != nil {
		t.Fatal(e)
	}
	result.NetworkRequests = 7
	b, _ := json.Marshal(result)
	_ = os.WriteFile(run, b, 0600)
	if _, e := reviewWorkflowSelection(sel, plan, run); e == nil {
		t.Fatal("overbudget execution accepted")
	}
	result.NetworkRequests = 6
	result.Steps[1].Assessment.FormID = "different_form"
	b, _ = json.Marshal(result)
	_ = os.WriteFile(run, b, 0600)
	if _, e := reviewWorkflowSelection(sel, plan, run); e == nil {
		t.Fatal("mismatched form accepted")
	}
	result.Steps[1].Assessment.FormID = "form_test"
	result.Decision = "completed_with_skips"
	b, _ = json.Marshal(result)
	_ = os.WriteFile(run, b, 0600)
	if _, e := reviewWorkflowSelection(sel, plan, run); e == nil {
		t.Fatal("wrong branch decision accepted")
	}
}
