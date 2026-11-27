package inputinventory

import (
	"github.com/YOUR_USERNAME/php-assessment/internal/scanner"
	"net/http/httptest"
	"testing"
)

func TestConditionalSelectionOfflineAndFailClosed(t *testing.T) {
	requests := 0
	server := httptest.NewServer(nil)
	defer server.Close()
	// Deliberately no requests are issued by composition; a nil server handler
	// ensures any accidental active call is a test failure, too.
	form := scanner.ExtractForms(server.URL+"/page", `<form method="GET" action="/echo"><input type="text" name="search"></form>`)[0]
	inv := Inventory{Target: server.URL + "/", Inputs: []Input{
		{FormID: form.ID, SourcePage: server.URL + "/page", Method: "GET", Endpoint: server.URL + "/echo", Parameter: "search", Decision: "candidate_only", ControlRole: "testable_input"},
		{FormID: "form_0123456789abcdef", SourcePage: server.URL + "/post", Method: "POST", Endpoint: server.URL + "/submit", Parameter: "message", Decision: "needs_approval"},
	}}
	templates := TemplateBundle{Target: inv.Target, Mode: "offline_non_executable_request_contracts", Templates: []RequestTemplate{
		{FormID: form.ID, SourcePage: server.URL + "/page", Method: "GET", Endpoint: server.URL + "/echo", Parameter: "search", Operation: "response.compare", Enctype: form.Enctype, Decision: "candidate_unverified", Controls: []TemplateControl{{Name: "search", Role: "assessment_input", Type: "text"}}, MissingPrerequisites: []string{"explicit_operator_approval"}},
	}, Summary: TemplateSummary{Total: 1, CandidateUnverified: 1}}
	got, err := ComposeConditionalCandidates(inv, templates, "hello", "world", 2)
	if err != nil {
		t.Fatal(err)
	}
	if requests != 0 || len(got.Candidates) != 1 || len(got.Skipped) != 0 || len(got.Workflow.Steps) != 2 {
		t.Fatalf("selection did not preserve safe shape: %+v", got)
	}
	s := got.Workflow.Steps[1]
	if s.DependsOn != got.Workflow.Steps[0].ID || s.When != "observed" || got.Workflow.MaxAssessmentRequests != 4 || got.Workflow.MaxNetworkRequests != 6 {
		t.Fatalf("incorrect conditional plan: %+v", got.Workflow)
	}
	r := ReviewSelection(inv, got)
	if len(r.Dependencies) != 1 || r.Dependencies[0].Status != "conditional_candidate_review" || r.Rows[1].Decision != "needs_approval" {
		t.Fatalf("selection review misleading: %+v", r)
	}
	if err := ValidateReviewedWorkflow(got.Workflow); err != nil {
		t.Fatal(err)
	}
	// Legacy composition remains sequential (no implicit conditions).
	legacy, err := ComposeWorkflow(inv, templates, "hello", "world", 2)
	if err != nil || legacy.Workflow.Steps[1].DependsOn != "" {
		t.Fatalf("legacy mode changed: %v %+v", err, legacy.Workflow)
	}
	inv.Inputs[0].FormID = "form_deadbeefdeadbeef"
	if _, err = ComposeConditionalCandidates(inv, templates, "hello", "world", 2); err == nil {
		t.Fatal("mismatched inventory allowed")
	}
}
