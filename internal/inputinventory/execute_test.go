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

func TestGETCompareApprovedAndStale(t *testing.T) {
	formsChanged := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/page":
			w.Header().Set("Content-Type", "text/html")
			name := "search"
			if formsChanged {
				name = "other"
			}
			fmt.Fprintf(w, `<html><form method="GET" action="/echo"><input name="%s" type="text"></form></html>`, name)
		case "/echo":
			fmt.Fprint(w, r.URL.Query().Get("search"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	page := srv.URL + "/page"
	fs := scanner.ExtractForms(page, `<html><form method="GET" action="/echo"><input name="search" type="text"></form></html>`)
	if len(fs) != 1 || len(fs[0].Controls) != 1 {
		t.Fatalf("bad fixture: %+v", fs)
	}
	form := fs[0]
	tpl := RequestTemplate{FormID: form.ID, SourcePage: page, Method: "GET", Endpoint: srv.URL + "/echo", Parameter: "search", Operation: "response.compare", Enctype: form.Enctype, Decision: "candidate_unverified", Controls: []TemplateControl{{Name: "search", Type: "text", Role: "assessment_input"}}, MissingPrerequisites: []string{"explicit_operator_approval"}}
	bundle := TemplateBundle{Target: srv.URL + "/", Mode: "offline_non_executable_request_contracts", Templates: []RequestTemplate{tpl}, Summary: TemplateSummary{Total: 1, CandidateUnverified: 1}}
	if _, err := ExecuteGETCompare(context.Background(), bundle, form.ID, "hello", "world", true, false, 5*time.Second); err == nil {
		t.Fatal("missing active approval accepted")
	}
	result, err := ExecuteGETCompare(context.Background(), bundle, form.ID, "hello", "world", true, true, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if result.Decision != "comparison_observed" || result.Requests != 3 || !result.ContentChanged || !result.BaselineStable || !result.InputReflectedChanged {
		t.Fatalf("unexpected result: %+v", result)
	}
	formsChanged = true
	result, err = ExecuteGETCompare(context.Background(), bundle, form.ID, "hello", "world", true, true, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if result.Decision != "blocked" || result.Requests != 0 {
		t.Fatalf("stale form executed: %+v", result)
	}
}

func TestGETCompareDynamicBaselineInconclusive(t *testing.T) {
	counter := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/page" {
			fmt.Fprint(w, `<html><form method="GET" action="/echo"><input name="search" type="text"></form></html>`)
			return
		}
		if r.URL.Path == "/echo" {
			counter++
			fmt.Fprintf(w, "%s-%d", r.URL.Query().Get("search"), counter)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	page := srv.URL + "/page"
	form := scanner.ExtractForms(page, `<html><form method="GET" action="/echo"><input name="search" type="text"></form></html>`)[0]
	bundle := TemplateBundle{Target: srv.URL + "/", Mode: "offline_non_executable_request_contracts", Templates: []RequestTemplate{{FormID: form.ID, SourcePage: page, Method: "GET", Endpoint: srv.URL + "/echo", Parameter: "search", Operation: "response.compare", Enctype: form.Enctype, Decision: "candidate_unverified", Controls: []TemplateControl{{Name: "search", Type: "text", Role: "assessment_input"}}, MissingPrerequisites: []string{"explicit_operator_approval"}}}, Summary: TemplateSummary{Total: 1, CandidateUnverified: 1}}
	res, err := ExecuteGETCompare(context.Background(), bundle, form.ID, "hello", "world", true, true, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision != "inconclusive" || res.BaselineStable || res.Requests != 3 {
		t.Fatalf("dynamic response improperly verified: %+v", res)
	}
}

func TestGETCompareVerificationContractHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/page" {
			fmt.Fprint(w, `<html><form method="GET" action="/echo"><input name="search" type="text"></form></html>`)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, r.URL.Query().Get("search"))
	}))
	defer srv.Close()
	page := srv.URL + "/page"
	form := scanner.ExtractForms(page, `<html><form method="GET" action="/echo"><input name="search" type="text"></form></html>`)[0]
	b := TemplateBundle{Target: srv.URL + "/", Mode: "offline_non_executable_request_contracts", Templates: []RequestTemplate{{FormID: form.ID, SourcePage: page, Method: "GET", Endpoint: srv.URL + "/echo", Parameter: "search", Operation: "response.compare", Enctype: form.Enctype, Decision: "candidate_unverified", Controls: []TemplateControl{{Name: "search", Type: "text", Role: "assessment_input"}}, MissingPrerequisites: []string{"explicit_operator_approval"}}}, Summary: TemplateSummary{Total: 1, CandidateUnverified: 1}}
	got, err := ExecuteGETCompare(context.Background(), b, form.ID, "hello", "world", true, true, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got.Decision != "inconclusive" || got.Verification.Outcome != "inconclusive" || got.Requests != 3 {
		t.Fatalf("unexpected: %+v", got)
	}
	if got.Verification.Requirements[1].Met {
		t.Fatalf("HTTP 404 incorrectly passed success requirement: %+v", got.Verification)
	}
}

func TestGETCompareVerificationContractNoDifference(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/page" {
			fmt.Fprint(w, `<html><form method="GET" action="/echo"><input name="search" type="text"></form></html>`)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "constant")
	}))
	defer srv.Close()
	page := srv.URL + "/page"
	form := scanner.ExtractForms(page, `<html><form method="GET" action="/echo"><input name="search" type="text"></form></html>`)[0]
	b := TemplateBundle{Target: srv.URL + "/", Mode: "offline_non_executable_request_contracts", Templates: []RequestTemplate{{FormID: form.ID, SourcePage: page, Method: "GET", Endpoint: srv.URL + "/echo", Parameter: "search", Operation: "response.compare", Enctype: form.Enctype, Decision: "candidate_unverified", Controls: []TemplateControl{{Name: "search", Type: "text", Role: "assessment_input"}}, MissingPrerequisites: []string{"explicit_operator_approval"}}}, Summary: TemplateSummary{Total: 1, CandidateUnverified: 1}}
	got, err := ExecuteGETCompare(context.Background(), b, form.ID, "hello", "world", true, true, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got.Decision != "inconclusive" || got.Verification.Outcome != "no_difference_observed" {
		t.Fatalf("unexpected: %+v", got)
	}
}

func TestGETCompareHTMLReflectionContextIntegration(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/page" {
			fmt.Fprint(w, `<form method="GET" action="/echo"><input name="search" type="text"></form>`)
			return
		}
		if r.URL.Path == "/echo" {
			fmt.Fprintf(w, `<html><p>%s</p></html>`, r.URL.Query().Get("search"))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	page := srv.URL + "/page"
	form := scanner.ExtractForms(page, `<form method="GET" action="/echo"><input name="search" type="text"></form>`)[0]
	bundle := TemplateBundle{Target: srv.URL + "/", Mode: "offline_non_executable_request_contracts", Templates: []RequestTemplate{{FormID: form.ID, SourcePage: page, Method: "GET", Endpoint: srv.URL + "/echo", Parameter: "search", Operation: "response.compare", Enctype: form.Enctype, Decision: "candidate_unverified", Controls: []TemplateControl{{Name: "search", Role: "assessment_input", Type: "text"}}, MissingPrerequisites: []string{"explicit_operator_approval"}}}, Summary: TemplateSummary{Total: 1, CandidateUnverified: 1}}
	got, err := ExecuteGETCompare(context.Background(), bundle, form.ID, "hello", "world", true, true, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got.Decision != "comparison_observed" || got.Reflection.Outcome != "reflection_observed" || len(got.Reflection.Contexts) != 1 || got.Reflection.Contexts[0].Context != "html_text" {
		t.Fatalf("unexpected %+v", got)
	}
}
