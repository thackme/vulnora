package profile

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestV048PreflightReadOnlyAndStatus(t *testing.T) {
	calls := map[string]int{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("unexpected request method: %s", r.Method)
		}
		if r.URL.RawQuery != "" {
			t.Errorf("unexpected query/payload: %q", r.URL.RawQuery)
		}
		calls[r.URL.Path]++
		switch r.URL.Path {
		case "/verification/":
			w.Write([]byte(`<form action="/verification/fi/"><input name="page"></form><form><input name='item'></form>`))
		case "/verification/fi/":
			w.Write([]byte("ok"))
		case "/verification/sql.php":
			w.Write([]byte("ok"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	p := Loaded{Manifest: Manifest{AllowedHosts: []string{"127.0.0.1"}, Checks: []Check{
		{WorkflowID: "mapped-approved-fi-canary", Mode: "active", Discovery: &Discovery{PathSuffix: "/verification/fi/", Parameter: "page"}},
		{WorkflowID: "mapped-approved-sql-boolean", Mode: "active", Discovery: &Discovery{PathSuffix: "/verification/sql.php", Parameter: "item"}},
	}}}
	result, err := p.Preflight(context.Background(), server.URL+"/verification/", true, "canary.txt", "MARKER", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(result) != 2 || result[0].Outcome != "reachable_input_hint" || result[1].Outcome != "reachable_input_hint" {
		t.Fatalf("unexpected preflight results: %+v", result)
	}
	if len(calls) != 3 || calls["/verification/"] != 1 || calls["/verification/fi/"] != 1 || calls["/verification/sql.php"] != 1 {
		t.Fatalf("unexpected GET requests: %+v", calls)
	}
}
func TestV048PreflightBlocksRedirectAndEscape(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/verification/" {
			w.Write([]byte("ok"))
			return
		}
		http.Redirect(w, r, "http://example.com/", http.StatusFound)
	}))
	defer server.Close()
	p := Loaded{Manifest: Manifest{AllowedHosts: []string{"127.0.0.1"}, Checks: []Check{
		{WorkflowID: "mapped-approved-sql-boolean", Mode: "active", Discovery: &Discovery{PathSuffix: "/verification/sql.php", Parameter: "item"}},
		{WorkflowID: "other", Mode: "active", Discovery: &Discovery{PathSuffix: "/other/", Parameter: "item"}},
	}}}
	result, err := p.Preflight(context.Background(), server.URL+"/verification/", true, "", "", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if result[0].Outcome != "redirect_not_followed" || result[1].Outcome != "out_of_scope" {
		t.Fatalf("bad preflight: %+v", result)
	}
	if _, err = p.Preflight(context.Background(), "http://example.com/verification/", true, "", "", time.Second); err == nil {
		t.Fatal("external target accepted")
	}
	if _, err = p.Preflight(context.Background(), server.URL+"/verification/", false, "", "", time.Second); err == nil || !strings.Contains(err.Error(), "-active") {
		t.Fatalf("active approval bypass: %v", err)
	}
}
func TestV048PreflightNoCanaryPreventsFileRequest(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++; w.Write([]byte("ok")) }))
	defer server.Close()
	p := Loaded{Manifest: Manifest{AllowedHosts: []string{"127.0.0.1"}, Checks: []Check{{WorkflowID: "mapped-approved-fi-canary", Mode: "active", Discovery: &Discovery{PathSuffix: "/verification/fi/", Parameter: "page"}}}}}
	result, err := p.Preflight(context.Background(), server.URL+"/verification/", true, "", "", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if result[0].Outcome != "needs_canary" || calls != 1 {
		t.Fatalf("unexpected result/calls: %+v %d", result, calls)
	}
}

func TestV048InputRequiredIsNotEndpointMissing(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/verification/sql.php" {
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		w.Write([]byte(`<form><input name="item"></form>`))
	}))
	defer server.Close()
	p := Loaded{Manifest: Manifest{AllowedHosts: []string{"127.0.0.1"}, Checks: []Check{{WorkflowID: "mapped-approved-sql-boolean", Mode: "active", Discovery: &Discovery{PathSuffix: "/verification/sql.php", Parameter: "item"}}}}}
	results, err := p.Preflight(context.Background(), server.URL+"/verification/", true, "", "", time.Second)
	if err != nil || len(results) != 1 || results[0].Outcome != "input_required_unverified" || results[0].HTTPStatus != 422 {
		t.Fatalf("incorrect 422 classification: %+v %v", results, err)
	}
}
