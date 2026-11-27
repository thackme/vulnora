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

// These are independent local test applications, not public-world compatibility evidence.
func TestV083IndependentLocalApps(t *testing.T) {
	cases := []struct{ name, html, path, param string }{
		{"search-page-query", `<form method="GET" action="/lookup"><input name="q" type="text"></form>`, "/catalog?section=tools", "q"},
		{"explicit-form-action", `<main><form action="/items" method="get"><label>Filter<input type="text" name="filter"></label></form></main>`, "/inventory", "filter"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hits := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits++
				w.Header().Set("Content-Type", "text/html")
				if r.URL.Path == "/catalog" || r.URL.Path == "/inventory" {
					fmt.Fprint(w, tc.html)
					return
				}
				fmt.Fprintf(w, "<p>%s</p>", r.URL.Query().Get(tc.param))
			}))
			defer srv.Close()
			page := srv.URL + tc.path
			forms := scanner.ExtractForms(page, tc.html)
			if len(forms) != 1 {
				t.Fatalf("form count: %d", len(forms))
			}
			f := forms[0]
			inv := Inventory{Target: srv.URL + "/", Inputs: []Input{{FormID: f.ID, SourcePage: page, Method: "GET", Endpoint: f.Action, Parameter: tc.param, Decision: "candidate_only", ControlRole: "testable_input"}}}
			b := TemplateBundle{Target: inv.Target, Mode: "offline_non_executable_request_contracts", Templates: []RequestTemplate{{FormID: f.ID, SourcePage: page, Method: "GET", Endpoint: f.Action, Parameter: tc.param, Operation: "response.compare", Enctype: f.Enctype, Decision: "candidate_unverified", Controls: []TemplateControl{{Name: tc.param, Role: "assessment_input", Type: "text"}}, MissingPrerequisites: []string{"explicit_operator_approval"}}}, Summary: TemplateSummary{Total: 1, CandidateUnverified: 1}}
			comp, err := ComposeWorkflow(inv, b, "hello", "world", 2)
			if err != nil {
				t.Fatal(err)
			}
			if hits != 0 || len(comp.Workflow.Steps) != 2 {
				t.Fatalf("composer made requests or wrong steps: %d, %+v", hits, comp.Workflow)
			}
			result, err := ExecuteReviewedWorkflow(context.Background(), comp.Workflow, true, true, 3*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			if result.Decision != "completed" || result.NetworkRequests != 6 || hits != 6 {
				t.Fatalf("unexpected workflow result %+v hits=%d", result, hits)
			}
		})
	}
}

func TestV083NoEligibleFormReportsInsteadOfError(t *testing.T) {
	target := "http://127.0.0.1:8080/"
	b := TemplateBundle{Target: target, Mode: "offline_non_executable_request_contracts", Templates: []RequestTemplate{{FormID: "form_0123456789abcdef", SourcePage: target + "page", Method: "POST", Endpoint: target + "save", Parameter: "message", Decision: "needs_review", Enctype: "application/x-www-form-urlencoded", Controls: []TemplateControl{{Name: "message", Role: "assessment_input", Type: "text"}}, MissingPrerequisites: []string{"explicit_operator_approval"}}}, Summary: TemplateSummary{Total: 1, NeedsReview: 1}}
	inv := Inventory{Target: target}
	if _, err := ComposeWorkflow(inv, b, "hello", "world", 2); err == nil {
		t.Fatal("normal compose must reject empty workflow")
	}
	got, err := ComposeCompatibilityReport(inv, b, "hello", "world", 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Candidates) != 0 || len(got.Skipped) != 1 || len(got.Workflow.Steps) != 0 {
		t.Fatalf("unexpected report: %+v", got)
	}
	if err := ValidateReviewedWorkflow(got.Workflow); err == nil {
		t.Fatal("empty report unexpectedly executable")
	}
}

func TestV083AuthRedirectCannotExecuteAssessment(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++; http.Redirect(w, r, "/login", http.StatusFound) }))
	defer srv.Close()
	html := `<form method="GET" action="/echo"><input name="search" type="text"></form>`
	page := srv.URL + "/protected"
	f := scanner.ExtractForms(page, html)[0]
	b := TemplateBundle{Target: srv.URL + "/", Mode: "offline_non_executable_request_contracts", Templates: []RequestTemplate{{FormID: f.ID, SourcePage: page, Method: "GET", Endpoint: f.Action, Parameter: "search", Operation: "response.compare", Enctype: f.Enctype, Decision: "candidate_unverified", Controls: []TemplateControl{{Name: "search", Role: "assessment_input", Type: "text"}}, MissingPrerequisites: []string{"explicit_operator_approval"}}}, Summary: TemplateSummary{Total: 1, CandidateUnverified: 1}}
	report, err := RuntimeValidate(context.Background(), b, true, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if hits != 1 || len(report.Checks) != 1 || report.Checks[0].Decision == "runtime_form_matched" {
		t.Fatalf("redirect mishandled: %+v hits=%d", report, hits)
	}
}

func TestV083MultiControlFormExcluded(t *testing.T) {
	target := "http://127.0.0.1:8080/"
	html := `<form method="GET" action="/query"><input name="term"><input name="category"></form>`
	form := scanner.ExtractForms(target+"advanced", html)[0]
	b := TemplateBundle{Target: target, Mode: "offline_non_executable_request_contracts", Templates: []RequestTemplate{{FormID: form.ID, SourcePage: target + "advanced", Method: "GET", Endpoint: form.Action, Parameter: "term", Operation: "response.compare", Enctype: form.Enctype, Decision: "candidate_unverified", Controls: []TemplateControl{{Name: "term", Role: "assessment_input", Type: "text"}, {Name: "category", Role: "assessment_input", Type: "text"}}, MissingPrerequisites: []string{"explicit_operator_approval"}}}, Summary: TemplateSummary{Total: 1, CandidateUnverified: 1}}
	inv := Inventory{Target: target, Inputs: []Input{{FormID: form.ID, SourcePage: target + "advanced", Method: "GET", Endpoint: form.Action, Parameter: "term", Decision: "candidate_only", ControlRole: "testable_input"}}}
	report, err := ComposeCompatibilityReport(inv, b, "hello", "world", 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Candidates) != 0 || len(report.Skipped) != 1 {
		t.Fatalf("multi-control form was not safely excluded: %+v", report)
	}
}
