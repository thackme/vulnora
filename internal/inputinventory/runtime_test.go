package inputinventory

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/YOUR_USERNAME/php-assessment/internal/scanner"
)

func TestV073RuntimeFormValidation(t *testing.T) {
	html := `<html><form action="/echo.php" method="get"><input name="search" type="text"></form></html>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(html))
	}))
	defer srv.Close()
	page := srv.URL + "/"
	form := scanner.ExtractForms(page, html)[0]
	bundle := TemplateBundle{Target: page, Mode: "offline_non_executable_request_contracts", Templates: []RequestTemplate{{FormID: form.ID, SourcePage: page, Method: "GET", Endpoint: srv.URL + "/echo.php", Parameter: "search", Operation: "response.compare", Enctype: "application/x-www-form-urlencoded", Decision: "candidate_unverified", Controls: []TemplateControl{{Name: "search", Role: "assessment_input", Type: "text"}}, MissingPrerequisites: []string{"explicit_operator_approval"}}}, Summary: TemplateSummary{Total: 1, CandidateUnverified: 1}}
	if _, err := RuntimeValidate(context.Background(), bundle, false, time.Second); err == nil {
		t.Fatal("no approval must block before GET")
	}
	result, err := RuntimeValidate(context.Background(), bundle, true, time.Second)
	if err != nil || len(result.Checks) != 1 || result.Checks[0].Decision != "runtime_form_matched" {
		t.Fatalf("expected matched form, got %+v, %v", result, err)
	}
	// ID changes if the field names or form structure change.
	html = `<html><form action="/echo.php" method="get"><input name="different" type="text"></form></html>`
	result, err = RuntimeValidate(context.Background(), bundle, true, time.Second)
	if err != nil || result.Checks[0].Decision != "blocked" {
		t.Fatalf("stale form must block: %+v, %v", result, err)
	}
}

func TestV073RejectPublicAndMissingSource(t *testing.T) {
	if privateLiteral("http://8.8.8.8/") || privateLiteral("https://example.org/") || !privateLiteral("http://127.0.0.1:8080/") {
		t.Fatal("private literal IP enforcement failed")
	}
}

// A query-bearing discovery page is valid and must be fetched as-is. The
// submitted form action (the assessment endpoint) remains separate.
func TestV073QuerySourcePageAccepted(t *testing.T) {
	html := `<html><form action="/dynamic-parameters.php" method="get"><input name="search" type="text"></form></html>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/dynamic-parameters.php" || r.URL.Query().Get("search") != "hello" {
			t.Errorf("unexpected form page request: %s", r.URL.String())
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(html))
	}))
	defer srv.Close()
	page := srv.URL + "/dynamic-parameters.php?search=hello"
	form := scanner.ExtractForms(page, html)[0]
	bundle := TemplateBundle{Target: srv.URL + "/", Mode: "offline_non_executable_request_contracts", Templates: []RequestTemplate{{FormID: form.ID, SourcePage: page, Method: "GET", Endpoint: srv.URL + "/dynamic-parameters.php", Parameter: "search", Operation: "response.compare", Enctype: "application/x-www-form-urlencoded", Decision: "candidate_unverified", Controls: []TemplateControl{{Name: "search", Role: "assessment_input", Type: "text"}}, MissingPrerequisites: []string{"explicit_operator_approval"}}}, Summary: TemplateSummary{Total: 1, CandidateUnverified: 1}}
	if err := ValidateTemplates(bundle); err != nil {
		t.Fatalf("query-bearing source page rejected: %v", err)
	}
	result, err := RuntimeValidate(context.Background(), bundle, true, time.Second)
	if err != nil || len(result.Checks) != 1 || result.Checks[0].Decision != "runtime_form_matched" {
		t.Fatalf("expected query-bearing form match, got %+v, %v", result, err)
	}
	bundle.Templates[0].SourcePage = page + "#fragment"
	if err := ValidateTemplates(bundle); err == nil {
		t.Fatal("source-page fragments must be rejected")
	}
}
