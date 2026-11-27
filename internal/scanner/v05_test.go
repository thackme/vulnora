package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestV05GETFormReflection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/app/" {
			fmt.Fprint(w, `<form action="/app/search.php" method="GET"><input name="q"></form>`)
			return
		}
		fmt.Fprintf(w, "<html><p>%s</p></html>", r.URL.Query().Get("q"))
	}))
	defer srv.Close()
	result, err := Run(context.Background(), Config{Target: srv.URL + "/app/", Scope: "path", RulesDir: t.TempDir(), MaxPages: 3, Active: true})
	if err != nil {
		t.Fatal(err)
	}
	if result.Stats.ActiveRequests != 1 {
		t.Fatalf("expected 1 GET form probe, got %+v", result.Stats)
	}
	found := false
	for _, f := range result.Findings {
		if f.RuleID == "input-reflection" && f.Status == "potential" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected potential reflection finding: %+v", result.Findings)
	}
}
func TestV05FICanaryAndNoUnapprovedPath(t *testing.T) {
	const marker = "VULNORA_CANARY_SAFE_2026_ABC"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/app/" {
			fmt.Fprint(w, `<a href="/app/fi/?page=default.php">FI</a>`)
			return
		}
		if r.URL.Path == "/app/fi/" && r.URL.Query().Get("page") == "canary.txt" {
			fmt.Fprint(w, "<div>"+marker+"</div>")
			return
		}
		fmt.Fprint(w, "<html>ordinary</html>")
	}))
	defer srv.Close()
	report, err := Run(context.Background(), Config{Target: srv.URL + "/app/", Scope: "path", RulesDir: t.TempDir(), MaxPages: 5, Active: true, FICanary: "canary.txt", FIMarker: marker})
	if err != nil {
		t.Fatal(err)
	}
	if report.Stats.FIRequests != 1 {
		t.Fatalf("expected one canary check: %+v", report.Stats)
	}
	found := false
	for _, f := range report.Findings {
		if f.RuleID == "fi-canary" && f.Status == "confirmed" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected verified test canary: %+v", report.Findings)
	}
	for _, bad := range []string{"../secret", "/etc/passwd", "php://filter", "http://example.com/", "a\\b"} {
		_, e := Run(context.Background(), Config{Target: srv.URL + "/app/", Scope: "path", RulesDir: t.TempDir(), Active: true, FICanary: bad, FIMarker: marker})
		if e == nil {
			t.Errorf("unsafe path accepted: %q", bad)
		}
	}
}
func TestV05NoStateChangingGETForms(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.RawQuery != "" {
			t.Errorf("unexpected mutation request: %s", r.URL.String())
		}
		fmt.Fprint(w, `<form method="GET" action="/app/setup.php"><input name="id"></form><form method="GET" action="/app/csrf/"><input name="password_new"></form>`)
	}))
	defer srv.Close()
	report, err := Run(context.Background(), Config{Target: srv.URL + "/app/", Scope: "path", RulesDir: t.TempDir(), MaxPages: 2, Active: true})
	if err != nil {
		t.Fatal(err)
	}
	if report.Stats.ActiveRequests != 0 {
		t.Fatal("unsafe GET form was probed")
	}
}
func TestV05CanaryMarkerNotInReport(t *testing.T) {
	const marker = "SECRET_CANARY_ONLY_IN_LAB"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html>hello</html>`)
	}))
	defer srv.Close()
	report, err := Run(context.Background(), Config{Target: srv.URL, RulesDir: t.TempDir(), Active: true, FICanary: "canary.txt", FIMarker: marker})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range report.Findings {
		if strings.Contains(f.Evidence, marker) {
			t.Fatal("marker written to report")
		}
	}
}
