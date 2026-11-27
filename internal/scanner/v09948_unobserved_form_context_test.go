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

func TestV09948ContextRequiredGETWithoutDiscoveredFormFailsClosed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<a href="/index.php?page=password-generator.php&username=anonymous">generator</a>`)
			return
		}
		// The crawler can see the URL, but no corresponding form was discovered.
		fmt.Fprint(w, "generator")
	}))
	defer srv.Close()
	rep, err := Run(context.Background(), Config{
		Target: srv.URL + "/", Scope: "path", Active: true, DisableAutoProbes: true,
		MaxPages: 3, MaxRequests: 40, RulesDir: t.TempDir(),
		WorkflowsDir: filepath.Join("..", "..", "workflows"),
	})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range rep.ParameterAssessments {
		if a.Workflow == "generic-sql-get" && a.Parameter == "username" {
			found = true
			if a.Outcome != "not_assessed" || !strings.Contains(a.Reason, "form context") || len(a.FormContextLimitations) == 0 || a.Evidence != nil {
				t.Fatalf("unexpected probe: %+v", a)
			}
		}
	}
	if !found || rep.Stats.SQLControlGets != 0 {
		t.Fatalf("missing fail-closed outcome: found=%v controls=%d", found, rep.Stats.SQLControlGets)
	}
}
