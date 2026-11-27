package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const dynamicWorkflow = `id: dynamic-reflection-test
kind: observation
for_each: get_parameter
name: Discovered GET reflection
steps:
  - use: http.get
    path: "@candidate"
    save_as: baseline
  - use: http.parameter_replace
    input: baseline
    parameter: "@parameter"
    value: "@probe_marker"
    save_as: probe_url
  - use: http.get
    input: probe_url
    save_as: probe
  - use: response.reflection_new
    input: probe
    baseline: baseline
    value: "@probe_marker"
    save_as: observed
result:
  confirmed_when: observed
  status: observed
`

func TestV025DynamicGETWithPostSkippedAndNoActive(t *testing.T) {
	for _, reflects := range []bool{true, false} {
		t.Run(fmt.Sprintf("reflects=%v", reflects), func(t *testing.T) {
			posts := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					posts++
					http.Error(w, "unexpected post", 500)
					return
				}
				w.Header().Set("Content-Type", "text/html")
				switch r.URL.Path {
				case "/":
					fmt.Fprint(w, `<html><a href="/search.php?q=hello">Search</a></html>`)
				case "/search.php":
					fmt.Fprint(w, `<html><form method="GET" action="/search.php"><input name="q"></form><form method="POST" action="/submit.php"><input name="state"></form>`)
					if reflects {
						fmt.Fprint(w, r.URL.Query().Get("q"))
					}
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "dynamic.yaml"), []byte(dynamicWorkflow), 0600); err != nil {
				t.Fatal(err)
			}
			cfg := Config{Target: server.URL + "/", Scope: "path", MaxPages: 5, RulesDir: t.TempDir(), WorkflowsDir: dir}
			r, err := Run(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if r.Stats.WorkflowsSkipped != 1 || r.Stats.ActiveRequests != 0 || posts != 0 {
				t.Fatalf("passive scan attempted active requests: %+v", r.Stats)
			}
			cfg.Active = true
			r, err = Run(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if r.Status != "completed" || r.Stats.Errors != 0 || posts != 0 {
				t.Fatalf("unexpected scan: %+v", r)
			}
			matched := 0
			skippedPOST := 0
			for _, a := range r.ParameterAssessments {
				if a.Method == "POST" && a.Outcome == "skipped" {
					skippedPOST++
				}
				if a.Outcome == "observed" {
					matched++
				}
			}
			if skippedPOST == 0 {
				t.Fatalf("missing POST skipped record: %+v", r.ParameterAssessments)
			}
			if reflects && (matched == 0 || len(r.Observations) != 1) {
				t.Fatalf("expected deduplicated observation: %+v %+v", r.ParameterAssessments, r.Observations)
			}
			if !reflects && (matched != 0 || len(r.Observations) != 0) {
				t.Fatalf("false reflection: %+v", r.Observations)
			}
		})
	}
}

func TestV025RejectsUnboundWorkflow(t *testing.T) {
	bad := strings.Replace(dynamicWorkflow, "@parameter", "page", 1)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bad.yaml"), []byte(bad), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := Run(context.Background(), Config{Target: "http://127.0.0.1:12345/", Scope: "path", RulesDir: t.TempDir(), WorkflowsDir: dir})
	if err == nil || !strings.Contains(err.Error(), "get_parameter") {
		t.Fatalf("expected invalid dynamic workflow, got %v", err)
	}
}
