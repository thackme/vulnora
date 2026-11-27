package profile

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func v049Profile() Loaded {
	return Loaded{Manifest: Manifest{ID: "test-v049", AllowedHosts: []string{"127.0.0.1"}, Checks: []Check{
		{WorkflowID: "mapped-approved-fi-canary", Mode: "active", Discovery: &Discovery{Category: "file_path_input", PathSuffix: "/verification/fi/", Parameter: "page"}},
		{WorkflowID: "mapped-approved-sql-boolean", Mode: "active", Discovery: &Discovery{Category: "identifier_input", PathSuffix: "/verification/sql.php", Parameter: "item"}},
	}}}
}

func TestV049OfflineAndExplicitApproval(t *testing.T) {
	p := v049Profile()
	result, err := p.BuildAssessmentPlan(context.Background(), "", false, false, "", "", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if result.Mode != "offline" || result.Summary.NeedsApproval != 2 || result.Summary.Eligible != 0 {
		t.Fatalf("offline=%+v", result)
	}
	_, err = p.BuildAssessmentPlan(context.Background(), "http://127.0.0.1:1234/verification/", false, true, "", "", time.Second)
	if err == nil || !strings.Contains(err.Error(), "-active") {
		t.Fatalf("preflight approval not required: %v", err)
	}
	result, err = p.BuildAssessmentPlan(context.Background(), "", true, false, "canary.txt", "SAFE_MARKER", time.Second)
	if err != nil || result.Summary.NotPreflighted != 2 || result.Summary.Eligible != 0 {
		t.Fatalf("offline approved=%+v err=%v", result, err)
	}
}

func TestV049PreflightDecisionsAndNoPayloads(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != "GET" || r.URL.RawQuery != "" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.String())
		}
		switch r.URL.Path {
		case "/verification/":
			w.Write([]byte(`<form><input name="page"></form>`))
		case "/verification/fi/":
			w.Write([]byte("ok"))
		case "/verification/sql.php":
			w.WriteHeader(422)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	p := v049Profile()
	result, err := p.BuildAssessmentPlan(context.Background(), server.URL+"/verification/", true, true, "canary.txt", "SAFE_MARKER", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if result.Mode != "read_only_preflight" || result.Summary.Eligible != 1 || result.Summary.NeedsInputConfirmation != 1 || calls != 3 {
		t.Fatalf("result=%+v calls=%d", result, calls)
	}
	if result.Entries[0].PreflightOutcome != "reachable_input_hint" || result.Entries[1].HTTPStatus != 422 {
		t.Fatalf("entries=%+v", result.Entries)
	}
	if _, err = p.BuildAssessmentPlan(context.Background(), "http://example.com/verification/", true, true, "canary.txt", "SAFE_MARKER", time.Second); err == nil {
		t.Fatal("external target accepted")
	}
}
func TestV049NoCanaryDoesNotBecomeEligible(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`<input name="page">`)) }))
	defer server.Close()
	p := v049Profile()
	result, err := p.BuildAssessmentPlan(context.Background(), server.URL+"/verification/", true, true, "", "", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if result.Summary.NeedsCanary != 1 || result.Entries[0].Decision != "needs_canary" {
		t.Fatalf("missing prerequisite: %+v", result)
	}
}
