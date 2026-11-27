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

// A discovered URL and its GET form should result in just one probe, not
// duplicate requests with duplicate report entries.
func TestV026CanonicalGETProbesOnce(t *testing.T) {
	probes := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<a href="/search.php?q=hello">search</a>`)
		case "/search.php":
			if len(r.URL.Query().Get("q")) > 15 {
				probes++
			}
			fmt.Fprintf(w, `<form method="GET" action="/search.php"><input name="q"></form>%s`, r.URL.Query().Get("q"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "dynamic.yaml"), []byte(dynamicWorkflow), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := Run(context.Background(), Config{Target: srv.URL + "/", Scope: "path", Active: true, MaxPages: 5, RulesDir: t.TempDir(), WorkflowsDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if probes != 1 || r.Stats.ActiveRequests != 1 || len(r.Observations) != 1 || len(r.ParameterAssessments) != 1 {
		t.Fatalf("duplicate requests: probes=%d active=%d observations=%d assessments=%+v", probes, r.Stats.ActiveRequests, len(r.Observations), r.ParameterAssessments)
	}
}

func TestV026ExplicitPOSTRequiresActiveAndDoesNotSubmitOtherForms(t *testing.T) {
	posts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			posts++
		}
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<form method="POST" action="/danger.php"><input name="action"></form>`)
		case "/echo.php":
			if r.Method == http.MethodPost {
				fmt.Fprint(w, r.FormValue("message"))
			}
		case "/danger.php":
			fmt.Fprint(w, "safe")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	workflowDir := t.TempDir()
	data, err := os.ReadFile("../../examples/approved-post/echo.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(workflowDir, "echo.yaml"), data, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Target: srv.URL + "/", Scope: "path", MaxPages: 5, RulesDir: t.TempDir(), WorkflowsDir: workflowDir}
	r, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if posts != 0 || len(r.Observations) != 0 {
		t.Fatalf("POST sent in passive mode: %+v", r.Stats)
	}
	cfg.Active = true
	r, err = Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if posts != 2 || r.Stats.ActiveRequests != 2 || len(r.Observations) != 1 {
		t.Fatalf("unexpected POST activity: posts=%d stats=%+v obs=%+v errors=%v", posts, r.Stats, r.Observations, r.Errors)
	}
}

// v0.27 explicitly permits workflow POST while suppressing unrelated built-in probes.
func TestV027DisableAutomaticProbesPreservesWorkflowPOST(t *testing.T) {
	posts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.Method == http.MethodPost {
			posts++
			fmt.Fprint(w, r.FormValue("message"))
			return
		}
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<a href="/echo.php?search=hello">echo</a>`)
			return
		}
		if r.URL.Path == "/echo.php" {
			fmt.Fprint(w, r.URL.Query().Get("search"))
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	b, err := os.ReadFile("../../examples/approved-post/echo.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "post.yaml"), b, 0600); err != nil {
		t.Fatal(err)
	}
	r, err := Run(context.Background(), Config{Target: srv.URL + "/", Scope: "path", Active: true, DisableAutoProbes: true, MaxPages: 5, RulesDir: t.TempDir(), WorkflowsDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if posts != 2 || r.Stats.ActiveRequests != 2 || len(r.Observations) != 1 {
		t.Fatalf("unexpected results posts=%d active=%d observations=%d errors=%v", posts, r.Stats.ActiveRequests, len(r.Observations), r.Errors)
	}
	for _, f := range r.Findings {
		if f.RuleID == "input-reflection" {
			t.Fatal("automatic reflection should be disabled")
		}
	}
}
