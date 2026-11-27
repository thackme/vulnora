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

func TestReviewedWorkflowTwoOperationsAndFailClosed(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Header().Set("Content-Type", "text/html; charset=UTF-8")
		if r.URL.Path == "/page" {
			fmt.Fprint(w, `<form method="GET" action="/echo"><input name="search" type="text"></form>`)
			return
		}
		if r.URL.Path == "/echo" {
			fmt.Fprintf(w, "<p>%s</p>", r.URL.Query().Get("search"))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	source := server.URL + "/page"
	form := scanner.ExtractForms(source, `<form method="GET" action="/echo"><input name="search" type="text"></form>`)[0]
	base := TemplateBundle{Target: server.URL + "/", Mode: "offline_non_executable_request_contracts", Templates: []RequestTemplate{{FormID: form.ID, SourcePage: source, Method: "GET", Endpoint: server.URL + "/echo", Parameter: "search", Operation: "response.compare", Enctype: form.Enctype, Decision: "candidate_unverified", MissingPrerequisites: []string{"explicit_operator_approval"}, Controls: []TemplateControl{{Name: "search", Type: "text", Role: "assessment_input"}}}}, Summary: TemplateSummary{Total: 1, CandidateUnverified: 1}}
	headers, err := HeaderTemplates(base, form.ID)
	if err != nil {
		t.Fatal(err)
	}
	plan := ReviewedWorkflow{Version: 1, Target: base.Target, MaxAssessmentRequests: 4, Steps: []ReviewedWorkflowStep{
		{ID: "compare", Templates: "compare.json", FormID: form.ID, Operation: "response.compare", Baseline: "hello", Changed: "world", Bundle: base},
		{ID: "headers", DependsOn: "compare", Templates: "headers.json", FormID: form.ID, Operation: "response.header_observe", Baseline: "hello", Bundle: headers},
	}}
	if err := ValidateReviewedWorkflow(plan); err != nil {
		t.Fatal(err)
	}
	if requests != 0 {
		t.Fatal("offline validation sent requests")
	}
	for _, dependency := range []string{"headers", "compare", "missing"} {
		invalid := plan
		invalid.Steps = append([]ReviewedWorkflowStep(nil), plan.Steps...)
		invalid.Steps[0].DependsOn = dependency
		if ValidateReviewedWorkflow(invalid) == nil {
			t.Fatalf("invalid dependency accepted: %s", dependency)
		}
	}
	if _, err := ExecuteReviewedWorkflow(context.Background(), plan, true, false, time.Second); err == nil {
		t.Fatal("missing active flag accepted")
	}
	if requests != 0 {
		t.Fatal("unauthorized workflow sent requests")
	}
	short := plan
	short.MaxAssessmentRequests = 3
	if _, err := ExecuteReviewedWorkflow(context.Background(), short, true, true, time.Second); err == nil {
		t.Fatal("insufficient budget accepted")
	}
	if requests != 0 {
		t.Fatal("insufficient budget caused requests")
	}
	wrong := plan
	wrong.Steps = append([]ReviewedWorkflowStep(nil), plan.Steps...)
	wrong.Steps[1].Operation = "response.compare"
	if _, err := ExecuteReviewedWorkflow(context.Background(), wrong, true, true, time.Second); err == nil {
		t.Fatal("unreviewed operation accepted")
	}
	if requests != 0 {
		t.Fatal("mismatched binding caused requests")
	}
	result, err := ExecuteReviewedWorkflow(context.Background(), plan, true, true, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if result.Decision != "completed" || result.AssessmentRequests != 4 || len(result.Steps) != 2 {
		t.Fatalf("unexpected report %+v", result)
	}
	if result.Steps[1].DependsOn != "compare" {
		t.Fatal("dependency provenance missing")
	}
	if len(result.Correlations) != 1 || result.Correlations[0].Outcome != "related_observations" {
		t.Fatalf("missing correlation: %+v", result.Correlations)
	}
	partial := result
	partial.Steps = result.Steps[:1]
	if got := CorrelateReviewedWorkflow(plan, partial); len(got) != 1 || got[0].Outcome != "not_assessed" {
		t.Fatalf("incorrect partial outcome: %+v", got)
	}
	partial.Steps = append([]WorkflowStepResult(nil), result.Steps...)
	changed := *partial.Steps[1].Assessment
	changed.Target = "http://127.0.0.1:1/"
	partial.Steps[1].Assessment = &changed
	if got := CorrelateReviewedWorkflow(plan, partial); len(got) != 1 || got[0].Outcome != "inconclusive" {
		t.Fatalf("cross-target correlation accepted: %+v", got)
	}
	if result.Steps[0].Assessment.Decision != "comparison_observed" || result.Steps[1].Assessment.Decision != "header_observed" {
		t.Fatalf("wrong operation results %+v", result.Steps)
	}
	if result.NetworkRequests != 6 || result.RuntimeValidationRequests != 2 || result.AssessmentRequestAttempts != 4 || result.MaxNetworkRequests != 6 {
		t.Fatalf("network accounting mismatch: %+v", result)
	}
	if requests != 6 {
		t.Fatalf("expected two runtime GETs and four assessment GETs, got %d", requests)
	}
}

func TestReviewedWorkflowStopsAtFirstInconclusive(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/page" {
			fmt.Fprint(w, `<form method="GET" action="/echo"><input name="search" type="text"></form>`)
			return
		}
		fmt.Fprint(w, "constant response")
	}))
	defer server.Close()
	page := server.URL + "/page"
	form := scanner.ExtractForms(page, `<form method="GET" action="/echo"><input name="search" type="text"></form>`)[0]
	b := TemplateBundle{Target: server.URL + "/", Mode: "offline_non_executable_request_contracts", Templates: []RequestTemplate{{FormID: form.ID, SourcePage: page, Method: "GET", Endpoint: server.URL + "/echo", Parameter: "search", Operation: "response.compare", Enctype: form.Enctype, Decision: "candidate_unverified", MissingPrerequisites: []string{"explicit_operator_approval"}, Controls: []TemplateControl{{Name: "search", Type: "text", Role: "assessment_input"}}}}, Summary: TemplateSummary{Total: 1, CandidateUnverified: 1}}
	hb, err := HeaderTemplates(b, form.ID)
	if err != nil {
		t.Fatal(err)
	}
	p := ReviewedWorkflow{Version: 1, Target: b.Target, MaxAssessmentRequests: 4, Steps: []ReviewedWorkflowStep{{ID: "first", Templates: "first.json", FormID: form.ID, Operation: "response.compare", Baseline: "hello", Changed: "world", Bundle: b}, {ID: "second", Templates: "second.json", FormID: form.ID, Operation: "response.header_observe", Baseline: "hello", Bundle: hb}}}
	r, err := ExecuteReviewedWorkflow(context.Background(), p, true, true, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if r.Decision != "stopped_inconclusive" || r.AssessmentRequests != 3 || len(r.Steps) != 1 || r.NetworkRequests != 4 || len(r.SkippedSteps) != 1 || r.SkippedSteps[0] != "second" {
		t.Fatalf("expected stop before second step: %+v", r)
	}
	if requests != 4 {
		t.Fatalf("expected 1 runtime and 3 assessment requests, got %d", requests)
	}
}
