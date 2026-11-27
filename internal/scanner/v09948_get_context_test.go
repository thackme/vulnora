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

// A discovered GET URL backed by a form with unprovided sensitive inputs
// must not trigger differential probes, even when its parameter is allowed.
func TestV09948GETCandidateMissingSensitiveContextSkipsControls(t *testing.T) {
	userRequests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<a href="/password-generator.php?username=anonymous">generator</a>`)
		case "/password-generator.php":
			if strings.Contains(r.URL.RawQuery, "AND") || strings.Contains(r.URL.RawQuery, "%27") {
				userRequests++
			}
			fmt.Fprint(w, `<form method="GET" action="/password-generator.php"><input name="username" type="text"><input name="password" type="password"></form>`)
		default:
			fmt.Fprint(w, "ok")
		}
	}))
	defer srv.Close()
	rep, err := Run(context.Background(), Config{
		Target: srv.URL + "/password-generator.php?username=anonymous", Scope: "path", Active: true, DisableAutoProbes: true,
		MaxPages: 3, MaxRequests: 30, RulesDir: t.TempDir(),
		WorkflowsDir: filepath.Join("..", "..", "workflows"), WorkflowIDs: []string{"generic-sql-get"},
	})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range rep.ParameterAssessments {
		if a.Workflow == "generic-sql-get" && a.Parameter == "username" {
			found = true
			if a.Outcome != "not_assessed" || len(a.FormContextLimitations) == 0 || a.Evidence != nil {
				t.Fatalf("incomplete form context assessed: %+v forms=%+v", a, rep.Forms)
			}
		}
	}
	if len(rep.SkippedWorkflows) != 1 || !strings.Contains(rep.SkippedWorkflows[0].Reason, "required GET form context") {
		t.Fatalf("missing workflow-level explanation: %+v", rep.SkippedWorkflows)
	}
	if !found || rep.Stats.SQLControlGets != 0 || userRequests != 0 || rep.Stats.WorkflowsExecuted != 0 {
		t.Fatalf("GET form context gate failed: found=%v probes=%d stats=%+v", found, userRequests, rep.Stats)
	}
}

func TestV09948StandaloneGETLookupRemainsEligible(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<a href="/lookup.php?id=1">lookup</a>`)
			return
		}
		fmt.Fprint(w, "ROW")
	}))
	defer srv.Close()
	rep, err := Run(context.Background(), Config{
		Target: srv.URL + "/", Scope: "path", Active: true, DisableAutoProbes: true,
		MaxPages: 3, MaxRequests: 30, RulesDir: t.TempDir(),
		WorkflowsDir: filepath.Join("..", "..", "workflows"), WorkflowIDs: []string{"generic-sql-get"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Stats.SQLControlGets == 0 || rep.Stats.WorkflowsExecuted != 1 {
		t.Fatalf("standalone GET lookup unexpectedly blocked: %+v", rep.Stats)
	}
}
