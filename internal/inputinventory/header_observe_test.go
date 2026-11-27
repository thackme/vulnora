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

func TestHeaderOperationRebindRuntimeAndApproval(t *testing.T) {
	changed := false
	assessmentGETs := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/page" {
			w.Header().Set("Content-Type", "text/html; charset=UTF-8")
			name := "search"
			if changed {
				name = "stale"
			}
			fmt.Fprintf(w, `<form method="GET" action="/echo"><input name="%s" type="text"></form>`, name)
			return
		}
		if r.URL.Path == "/echo" {
			assessmentGETs++
			w.Header().Set("Content-Security-Policy", "default-src 'self'")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "secret body must not be serialized")
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	page := server.URL + "/page"
	form := scanner.ExtractForms(page, `<form method="GET" action="/echo"><input name="search" type="text"></form>`)[0]
	base := TemplateBundle{Target: server.URL + "/", Mode: "offline_non_executable_request_contracts", Templates: []RequestTemplate{{FormID: form.ID, SourcePage: page, Method: "GET", Endpoint: server.URL + "/echo", Parameter: "search", Operation: "response.compare", Enctype: form.Enctype, Decision: "candidate_unverified", Controls: []TemplateControl{{Name: "search", Role: "assessment_input", Type: "text"}}, MissingPrerequisites: []string{"explicit_operator_approval"}}}, Summary: TemplateSummary{Total: 1, CandidateUnverified: 1}}
	header, err := HeaderTemplates(base, form.ID)
	if err != nil {
		t.Fatal(err)
	}
	if header.Templates[0].Operation != "response.header_observe" {
		t.Fatal("bad operation rebind")
	}
	req := OperationRequest{Operation: "response.header_observe", FormID: form.ID, Baseline: "hello", AuthorizeLab: true, Active: true, Timeout: 5 * time.Second}
	noApproval := req
	noApproval.Active = false
	if _, err := ExecuteRegisteredOperation(context.Background(), header, noApproval); err == nil {
		t.Fatal("missing active approval accepted")
	}
	wrongBinding := req
	if _, err := ExecuteRegisteredOperation(context.Background(), base, wrongBinding); err == nil {
		t.Fatal("unreviewed operation accepted")
	}
	if assessmentGETs != 0 {
		t.Fatal("requests before authorization")
	}
	result, err := ExecuteRegisteredOperation(context.Background(), header, req)
	if err != nil {
		t.Fatal(err)
	}
	if result.Decision != "header_observed" || result.Requests != 1 || assessmentGETs != 1 || result.HeaderObservation == nil || !result.HeaderObservation.Headers[0].Present || result.HeaderObservation.Headers[1].Present || !result.HeaderObservation.Headers[2].Present {
		t.Fatalf("bad header result: %+v", result)
	}
	changed = true
	result, err = ExecuteRegisteredOperation(context.Background(), header, req)
	if err != nil {
		t.Fatal(err)
	}
	if result.Decision != "blocked" || result.Requests != 0 || assessmentGETs != 1 {
		t.Fatalf("stale form executed: %+v", result)
	}
}

func TestHeaderOperationDisallowsArbitraryValuesAndForms(t *testing.T) {
	b := TemplateBundle{Target: "http://127.0.0.1:8080/", Mode: "offline_non_executable_request_contracts", Templates: []RequestTemplate{{FormID: "form_0123456789abcdef", SourcePage: "http://127.0.0.1:8080/page", Method: "POST", Endpoint: "http://127.0.0.1:8080/echo", Parameter: "search", Enctype: "application/x-www-form-urlencoded", Decision: "needs_review", Controls: []TemplateControl{{Name: "search", Role: "assessment_input"}}, MissingPrerequisites: []string{"explicit_operator_approval"}}}, Summary: TemplateSummary{Total: 1, NeedsReview: 1}}
	if _, err := HeaderTemplates(b, "form_0123456789abcdef"); err == nil {
		t.Fatal("POST form eligible for header observation")
	}
}
