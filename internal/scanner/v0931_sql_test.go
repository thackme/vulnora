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

func TestV0931GETFormPreservesRouteAndEvidence(t *testing.T) {
	requests := []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.URL.String())
		w.Header().Set("Content-Type", "text/html")
		switch {
		case r.URL.Query().Get("page") != "user-info.php":
			http.Error(w, "missing route", http.StatusBadRequest)
		case r.URL.Query().Get("username") == "":
			fmt.Fprint(w, `<form method="GET" action="/index.php?page=user-info.php"><input name="username" type="text"><input name="password" type="password"><input name="page" type="hidden" value="user-info.php"></form>`)
		case r.URL.Query().Get("username") == "1' AND '1'='2":
			fmt.Fprint(w, "NO ROWS")
		default:
			fmt.Fprint(w, "ROW FOUND")
		}
	}))
	defer srv.Close()
	cfg := Config{Target: srv.URL + "/index.php?page=user-info.php", Scope: "path", MaxPages: 1, MaxRequests: 16, Active: true, DisableAutoProbes: true, RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows"), WorkflowIDs: []string{"generic-sql-get"}}
	rep, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	var found *ParameterAssessment
	for i := range rep.ParameterAssessments {
		if rep.ParameterAssessments[i].Parameter == "username" {
			found = &rep.ParameterAssessments[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("username assessment missing: %+v forms=%+v skips=%+v errors=%+v requests=%+v", rep.ParameterAssessments, rep.Forms, rep.SkippedWorkflows, rep.Errors, requests)
	}
	if !strings.Contains(found.URL, "page=user-info.php") {
		t.Fatalf("route missing in attribution: %s", found.URL)
	}
	if len(found.FormContextLimitations) == 0 || !strings.Contains(found.FormContextLimitations[0], "password") {
		t.Fatalf("missing sensitive form limitation: %+v", found)
	}
	if found.Outcome != "not_assessed" || found.Evidence != nil || found.Reason == "" || rep.Stats.SQLControlGets != 0 {
		t.Fatalf("incomplete form context must skip SQL controls: assessment=%+v stats=%+v", found, rep.Stats)
	}
	for _, request := range requests {
		if strings.Contains(request, "username=") && !strings.Contains(request, "page=user-info.php") {
			t.Fatalf("route lost during probe: %q", request)
		}
	}
}

func TestV0931GETNegativeEvidence(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "SAME CONTENT") }))
	defer srv.Close()
	cfg := Config{Target: srv.URL + "/index.php?id=1&page=user-info.php", Scope: "path", MaxPages: 1, MaxRequests: 8, Active: true, DisableAutoProbes: true, RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows"), WorkflowIDs: []string{"generic-sql-get"}}
	rep, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.ParameterAssessments) != 1 {
		t.Fatalf("assessments=%+v", rep.ParameterAssessments)
	}
	item := rep.ParameterAssessments[0]
	if item.Outcome != "not_observed" || item.Evidence == nil || item.Evidence.DifferentialObserved || !strings.Contains(item.Reason, "equivalent") {
		t.Fatalf("negative diagnostic: %+v", item)
	}
	if item.Evidence.BaselineSHA256 == "" || len(item.Evidence.ControlSHA256) != 5 {
		t.Fatalf("missing fingerprints: %+v", item.Evidence)
	}
}
