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

// Default catalog surfaces must be discovered without selecting individual
// workflow IDs, without POST, and without claiming a vulnerability.
func TestV09948R3R4R8DefaultReadOnlySurface(t *testing.T) {
	posts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			posts++
			http.Error(w, "not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><form method="POST" action="/upload.php" enctype="multipart/form-data"><input name="file" type="file"></form><form method="POST" action="/login.php"><input name="username" type="text"><input name="password" type="password"></form><form method="GET" action="/decode.php"><input name="serialized_object"></form></html>`)
	}))
	defer srv.Close()
	r, err := Run(context.Background(), Config{Target: srv.URL + "/", Scope: "path", Active: false, DisableAutoProbes: true, MaxPages: 1, MaxRequests: 15, RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows")})
	if err != nil {
		t.Fatal(err)
	}
	if posts != 0 {
		t.Fatalf("passive form surface sent %d POSTs", posts)
	}
	want := map[string]bool{"r3-upload-form-surface": false, "r4-serialization-input-surface": false, "r8-authentication-form-surface": false}
	for _, o := range r.WorkflowOutcomes {
		if _, ok := want[o.ID]; ok {
			if o.Outcome != "applicability_observed" {
				t.Fatalf("unexpected outcome: %+v", o)
			}
			want[o.ID] = true
		}
	}
	for id, found := range want {
		if !found {
			t.Fatalf("missing default workflow %s: %+v", id, r.WorkflowOutcomes)
		}
	}
	for _, row := range r.ParameterAssessments {
		if _, ok := want[row.Workflow]; ok && (row.Outcome != "applicability_observed" || !strings.Contains(row.Reason, "not tested")) {
			t.Fatalf("false vulnerability claim %+v", row)
		}
	}
	for _, f := range r.Findings {
		if _, ok := want[f.RuleID]; ok {
			t.Fatalf("form surface became finding: %+v", f)
		}
	}
}

func TestV09948ReadOnlySurfaceNoFormIsNotAssessed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "<html>no forms</html>") }))
	defer srv.Close()
	r, err := Run(context.Background(), Config{Target: srv.URL + "/", Scope: "path", DisableAutoProbes: true, MaxPages: 1, MaxRequests: 15, RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows")})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, o := range r.WorkflowOutcomes {
		if strings.HasSuffix(o.ID, "form-surface") || o.ID == "r4-serialization-input-surface" {
			if o.Outcome != "not_assessed" {
				t.Fatalf("missing form incorrectly assessed: %+v", o)
			}
			n++
		}
	}
	if n != 3 {
		t.Fatalf("expected 3 surface checks, got %d", n)
	}
}
