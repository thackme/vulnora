package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// An SQL differential is not HTML-reflection verification. Automatic-first
// scans must retain the independent harmless reflection triage while sharing
// a strict active-request ceiling.
func TestP366Batch7SQLDoesNotSuppressReflection(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/lab/":
			fmt.Fprint(w, `<a href="/lab/search.php?name=hello">search</a>`)
		case "/lab/search.php":
			fmt.Fprintf(w, `<form method="GET" action="/lab/search.php"><input type="text" name="name"></form><div>%s</div>`, r.URL.Query().Get("name"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	yamlBytes, err := os.ReadFile("../../workflows/generic-sql-get.yaml")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "generic-sql-get.yaml"), yamlBytes, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Target: server.URL + "/lab/", Scope: "path", Active: true, AuthorizeLab: true,
		MaxActiveRequests: 24, MaxRequests: 80, MaxPages: 3,
		RulesDir: t.TempDir(), WorkflowsDir: dir}
	report, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	sqlAssessed := false
	reflected := false
	for _, a := range report.ParameterAssessments {
		if a.Workflow == "generic-sql-get" && a.Parameter == "name" && a.Outcome != "skipped" && a.Outcome != "not_assessed" {
			sqlAssessed = true
		}
	}
	for _, finding := range report.Findings {
		if finding.RuleID == "input-reflection" && finding.Parameter == "name" && finding.Status == "potential" {
			reflected = true
		}
		if finding.RuleID == "input-reflection" && finding.Status == "confirmed" {
			t.Fatalf("reflection alone confirmed XSS: %+v", finding)
		}
	}
	if !sqlAssessed || !reflected {
		t.Fatalf("expected distinct SQL and reflection assessments: sql=%v reflection=%v stats=%+v assessments=%+v findings=%+v", sqlAssessed, reflected, report.Stats, report.ParameterAssessments, report.Findings)
	}
	if report.Stats.ActiveRequests > 24 || report.Stats.RequestsTotal > 80 {
		t.Fatalf("request budget exceeded: %+v", report.Stats)
	}
	cfg.DisableAutoProbes = true
	noAuto, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range noAuto.Findings {
		if f.RuleID == "input-reflection" {
			t.Fatalf("disabled auto-probe performed reflection: %+v", f)
		}
	}
}
