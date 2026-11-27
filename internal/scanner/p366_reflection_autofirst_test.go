package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// A dynamic SQL workflow must not suppress the independent benign reflection
// triage entirely. Reflection can produce only a potential XSS indicator.
func TestP366AutoFirstRetainsReflectionTriage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<a href="/reflect.php?message=hello">reflect</a>`)
		case "/reflect.php":
			fmt.Fprintf(w, "<html>%s</html>", r.URL.Query().Get("message"))
		}
	}))
	defer srv.Close()
	r, err := Run(context.Background(), Config{
		Target: srv.URL + "/", Scope: "path", Active: true,
		MaxPages: 2, MaxRequests: 30, RulesDir: t.TempDir(),
		WorkflowsDir: filepath.Join("..", "..", "workflows"),
	})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range r.Findings {
		if f.RuleID == "input-reflection" && f.Parameter == "message" {
			found = true
			if f.Status != "potential" || strings.Contains(strings.ToLower(f.Evidence), "confirmed xss") {
				t.Fatalf("reflection must not confirm XSS: %+v", f)
			}
		}
	}
	if !found {
		t.Fatalf("automatic-first reflection triage missing: findings=%+v active=%d", r.Findings, r.Stats.ActiveRequests)
	}
	if r.Stats.ActiveRequests > 20 || r.Stats.RequestsTotal > 30 {
		t.Fatalf("budget exceeded: %+v", r.Stats)
	}
}

func TestP366AutoFirstReflectionEncodedNotFinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<a href="/reflect.php?message=hello">reflect</a>`)
		} else {
			// The marker must not be reflected literally.
			fmt.Fprint(w, "<html>static</html>")
		}
	}))
	defer srv.Close()
	r, err := Run(context.Background(), Config{
		Target: srv.URL + "/", Scope: "path", Active: true,
		MaxPages: 2, MaxRequests: 30, RulesDir: t.TempDir(),
		WorkflowsDir: filepath.Join("..", "..", "workflows"),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range r.Findings {
		if f.RuleID == "input-reflection" {
			t.Fatalf("false reflection finding: %+v", f)
		}
	}
	if r.Stats.ActiveRequests > 20 || r.Stats.RequestsTotal > 30 {
		t.Fatalf("budget exceeded: %+v", r.Stats)
	}
}
