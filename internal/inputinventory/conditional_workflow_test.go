package inputinventory

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/YOUR_USERNAME/php-assessment/internal/scanner"
)

func conditionalFixture(t *testing.T, changing bool) (ReviewedWorkflow, *int, func()) {
	t.Helper()
	count := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count++
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/page" {
			fmt.Fprint(w, `<form method="GET" action="/echo"><input name="search" type="text"></form>`)
			return
		}
		if changing {
			fmt.Fprintf(w, "<p>%s</p>", r.URL.Query().Get("search"))
		} else {
			fmt.Fprint(w, "<p>fixed</p>")
		}
	}))
	page := server.URL + "/page"
	form := scanner.ExtractForms(page, `<form method="GET" action="/echo"><input name="search" type="text"></form>`)[0]
	b := TemplateBundle{Target: server.URL + "/", Mode: "offline_non_executable_request_contracts", Templates: []RequestTemplate{{FormID: form.ID, SourcePage: page, Method: "GET", Endpoint: server.URL + "/echo", Parameter: "search", Operation: "response.compare", Enctype: form.Enctype, Decision: "candidate_unverified", MissingPrerequisites: []string{"explicit_operator_approval"}, Controls: []TemplateControl{{Name: "search", Type: "text", Role: "assessment_input"}}}}, Summary: TemplateSummary{Total: 1, CandidateUnverified: 1}}
	hb, err := HeaderTemplates(b, form.ID)
	if err != nil {
		t.Fatal(err)
	}
	plan := ReviewedWorkflow{Version: 1, Target: b.Target, MaxAssessmentRequests: 5, MaxNetworkRequests: 8, Steps: []ReviewedWorkflowStep{
		{ID: "compare", Templates: "compare.json", FormID: form.ID, Operation: "response.compare", Baseline: "hello", Changed: "world", Bundle: b},
		{ID: "on_observed", DependsOn: "compare", When: "observed", Templates: "headers.json", FormID: form.ID, Operation: "response.header_observe", Baseline: "hello", Bundle: hb},
		{ID: "on_negative", DependsOn: "compare", When: "not_observed", Templates: "headers.json", FormID: form.ID, Operation: "response.header_observe", Baseline: "hello", Bundle: hb},
	}}
	return plan, &count, server.Close
}
func TestConditionalPositiveOnlyAndNoLegacyImplicitExecution(t *testing.T) {
	p, n, closeServer := conditionalFixture(t, true)
	defer closeServer()
	if err := ValidateReviewedWorkflow(p); err != nil {
		t.Fatal(err)
	}
	if _, err := ExecuteReviewedWorkflow(context.Background(), p, true, true, time.Second); err == nil {
		t.Fatal("legacy engine silently accepted conditional steps")
	}
	if *n != 0 {
		t.Fatalf("legacy execution sent %d requests", *n)
	}
	if _, err := ExecuteConditionalWorkflow(context.Background(), p, true, false, time.Second); err == nil {
		t.Fatal("missing active approval accepted")
	}
	if *n != 0 {
		t.Fatalf("unauthorized execution sent %d requests", *n)
	}
	result, err := ExecuteConditionalWorkflow(context.Background(), p, true, true, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if result.Mode != "reviewed_conditional_workflow" || len(result.Steps) != 2 || result.Steps[1].ID != "on_observed" || len(result.SkippedSteps) != 1 || result.SkippedSteps[0] != "on_negative" || result.AssessmentRequests != 4 || result.NetworkRequests != 6 || *n != 6 {
		t.Fatalf("bad positive branch %+v count=%d", result, *n)
	}
}
func TestConditionalNegativeOnly(t *testing.T) {
	p, n, closeServer := conditionalFixture(t, false)
	defer closeServer()
	result, err := ExecuteConditionalWorkflow(context.Background(), p, true, true, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Steps) != 2 || result.Steps[1].ID != "on_negative" || len(result.SkippedSteps) != 1 || result.SkippedSteps[0] != "on_observed" || result.AssessmentRequests != 4 || result.NetworkRequests != 6 || *n != 6 {
		t.Fatalf("bad negative branch %+v count=%d", result, *n)
	}
	if result.Steps[0].Assessment.Verification.Outcome != "no_difference_observed" {
		t.Fatal("expected stable negative evidence")
	}
}
func TestConditionalPreflightRejectsForeignBindingAndBudget(t *testing.T) {
	p, n, closeServer := conditionalFixture(t, true)
	defer closeServer()
	p.Steps[1].FormID = "foreign"
	if _, err := ExecuteConditionalWorkflow(context.Background(), p, true, true, time.Second); err == nil {
		t.Fatal("cross form dependency accepted")
	}
	p, n2, closeServer2 := conditionalFixture(t, true)
	defer closeServer2()
	p.MaxAssessmentRequests = 4
	if _, err := ExecuteConditionalWorkflow(context.Background(), p, true, true, time.Second); err == nil {
		t.Fatal("undersized budget accepted")
	}
	p, n3, closeServer3 := conditionalFixture(t, true)
	defer closeServer3()
	p.Steps[1].When = "definitely_vulnerable"
	if _, err := ExecuteConditionalWorkflow(context.Background(), p, true, true, time.Second); err == nil {
		t.Fatal("unreviewed predicate accepted")
	}
	if *n != 0 || *n2 != 0 || *n3 != 0 {
		t.Fatalf("preflight unexpectedly sent requests: %d %d %d", *n, *n2, *n3)
	}
}
