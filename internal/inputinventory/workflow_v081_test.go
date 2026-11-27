package inputinventory

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestV081WorkflowYAMLParser(t *testing.T) {
	yaml := `version: 1
target: "http://127.0.0.1:8080/"
max_assessment_requests: 4
max_network_requests: 6
steps:
  - id: compare
    templates: compare.json
    form_id: form_test
    operation: response.compare
    baseline: hello
    changed: world
  - id: headers
    templates: headers.json
    form_id: form_test
    operation: response.header_observe
    baseline: hello
`
	got, err := ParseReviewedWorkflow([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != 1 || got.MaxNetworkRequests != 6 || len(got.Steps) != 2 || got.Steps[1].Operation != "response.header_observe" {
		t.Fatalf("unexpected parsed YAML %+v", got)
	}
	for _, bad := range []string{
		strings.Replace(yaml, "max_network_requests: 6", "max_network_requests: 6\nmax_network_requests: 7", 1),
		strings.Replace(yaml, "baseline: hello", "baseline: &alias hello", 1),
		strings.Replace(yaml, "    changed: world", "    unknown_setting: world", 1),
		strings.Replace(yaml, "    baseline: hello", "     baseline: hello", 1),
	} {
		if _, err := ParseReviewedWorkflow([]byte(bad)); err == nil {
			t.Fatalf("unexpected acceptance: %s", bad)
		}
	}
	jsonData, _ := json.Marshal(got)
	same, err := ParseReviewedWorkflow(jsonData)
	if err != nil || same.Target != got.Target {
		t.Fatalf("JSON parity: %+v %v", same, err)
	}
}
func TestV081HeaderReportOmitsComparisonFields(t *testing.T) {
	a := GETAssessment{Operation: "response.header_observe", HeaderObservation: &HeaderObservation{HTTPStatus: 200}, Reflection: ReflectionAnalysis{}}
	b, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"reflection"`, `"baseline_stable"`, `"normalized_content_changed"`} {
		if strings.Contains(string(b), field) {
			t.Fatalf("irrelevant field %s: %s", field, b)
		}
	}
	if !strings.Contains(string(b), `"header_observation"`) {
		t.Fatal("header evidence missing")
	}
}

func TestV081NetworkRequestBudgetFailClosed(t *testing.T) {
	ctx := context.WithValue(context.Background(), workflowBudgetKey{}, &workflowNetworkBudget{limit: 2})
	if err := countWorkflowRequest(ctx, "runtime"); err != nil {
		t.Fatal(err)
	}
	if err := countWorkflowRequest(ctx, "assessment"); err != nil {
		t.Fatal(err)
	}
	if err := countWorkflowRequest(ctx, "assessment"); err == nil {
		t.Fatal("budget overrun accepted")
	}
	b := ctx.Value(workflowBudgetKey{}).(*workflowNetworkBudget)
	total, runtime, active := b.counts()
	if total != 2 || runtime != 1 || active != 1 {
		t.Fatalf("wrong accounting: %d %d %d", total, runtime, active)
	}
}
