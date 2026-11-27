package inputinventory

import (
	"context"
	"fmt"
	"github.com/YOUR_USERNAME/php-assessment/internal/scanner"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestComposeWorkflowOfflineThenExecute(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/page" {
			fmt.Fprint(w, `<form method="GET" action="/echo"><input type="text" name="search"></form>`)
			return
		}
		fmt.Fprintf(w, "<p>%s</p>", r.URL.Query().Get("search"))
	}))
	defer srv.Close()
	page := srv.URL + "/page"
	form := scanner.ExtractForms(page, `<form method="GET" action="/echo"><input type="text" name="search"></form>`)[0]
	inv := Inventory{Target: srv.URL + "/", Inputs: []Input{{FormID: form.ID, SourcePage: page, Method: "GET", Endpoint: srv.URL + "/echo", Parameter: "search", Decision: "candidate_only", ControlRole: "testable_input"}}}
	b := TemplateBundle{Target: inv.Target, Mode: "offline_non_executable_request_contracts", Templates: []RequestTemplate{{FormID: form.ID, SourcePage: page, Method: "GET", Endpoint: srv.URL + "/echo", Parameter: "search", Operation: "response.compare", Enctype: form.Enctype, Decision: "candidate_unverified", Controls: []TemplateControl{{Name: "search", Role: "assessment_input", Type: "text"}}, MissingPrerequisites: []string{"explicit_operator_approval"}}}, Summary: TemplateSummary{Total: 1, CandidateUnverified: 1}}
	composed, err := ComposeWorkflow(inv, b, "hello", "world", 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(composed.Workflow.Steps) != 2 || composed.Workflow.MaxAssessmentRequests != 4 || composed.Workflow.MaxNetworkRequests != 6 || requests != 0 {
		t.Fatalf("unexpected offline result: %+v, requests=%d", composed.Workflow, requests)
	}
	review := ReviewSelection(inv, composed)
	if len(review.Rows) != 1 || review.Rows[0].Decision != "candidate_review" || len(review.Dependencies) != 1 || review.Dependencies[0].Status != "review_only" || requests != 0 {
		t.Fatalf("unexpected offline selection review: %+v", review)
	}
	if _, err := ExecuteReviewedWorkflow(context.Background(), composed.Workflow, true, false, time.Second); err == nil || requests != 0 {
		t.Fatal("missing execution approval allowed network traffic")
	}
	got, err := ExecuteReviewedWorkflow(context.Background(), composed.Workflow, true, true, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got.Decision != "completed" || got.NetworkRequests != 6 || requests != 6 {
		t.Fatalf("unexpected execution: %+v requests=%d", got, requests)
	}
	inv.Inputs[0].FormID = "form_0000000000000000"
	if _, err := ComposeWorkflow(inv, b, "hello", "world", 2); err == nil {
		t.Fatal("inventory identity mismatch was accepted")
	}
}

func TestComposeWorkflowRejectsUnsafeOrUnsupported(t *testing.T) {
	b := TemplateBundle{Target: "http://127.0.0.1:8080/", Mode: "offline_non_executable_request_contracts", Templates: []RequestTemplate{{FormID: "form_0123456789abcdef", SourcePage: "http://127.0.0.1:8080/page", Method: "POST", Endpoint: "http://127.0.0.1:8080/echo", Parameter: "message", Decision: "needs_review", Enctype: "application/x-www-form-urlencoded", Controls: []TemplateControl{{Name: "message", Role: "assessment_input"}}, MissingPrerequisites: []string{"explicit_operator_approval"}}}, Summary: TemplateSummary{Total: 1, NeedsReview: 1}}
	inv := Inventory{Target: b.Target}
	if _, err := ComposeWorkflow(inv, b, "hello", "world", 1); err == nil {
		t.Fatal("POST candidate generated a workflow")
	}
	if _, err := ComposeWorkflow(inv, b, "hello", "hello", 1); err == nil {
		t.Fatal("same control value allowed")
	}
	if _, err := ComposeWorkflow(inv, b, "hello", "world", 5); err == nil {
		t.Fatal("unbounded forms allowed")
	}
}
