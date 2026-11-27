package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestP366ReflectionCandidatePriority(t *testing.T) {
	inputs := map[string]map[string]bool{
		"http://localhost/aaa.php?page=file1.php": {"page": true},
		"http://localhost/form.php":               {"name": true},
		"http://localhost/other.php?query=ok":     {"query": true},
	}
	preferred := map[string]bool{"http://localhost/form.php|name": true}
	ordered := orderedReflectionCandidates(inputs, preferred)
	if len(ordered) != 3 || ordered[0].name != "name" || ordered[1].name != "query" || ordered[2].name != "page" {
		t.Fatalf("unexpected priority: %+v", ordered)
	}
}

// A low active budget is represented by multiple safe GET candidates.
// Text inputs must be triaged before file-router parameters without
// raising the request ceiling or misclassifying reflection as confirmed XSS.
func TestP366ReflectionPrioritizesTextInputsLive(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<a href="/a.php?page=file1.php">file</a><form method="GET" action="/z.php"><input name="name" type="text"></form>`)
		} else {
			if r.URL.Path == "/z.php" {
				fmt.Fprint(w, r.URL.Query().Get("name"))
			} else {
				fmt.Fprint(w, "static")
			}
		}
	}))
	defer srv.Close()
	result, err := Run(context.Background(), Config{Target: srv.URL + "/", Scope: "path", Active: true, MaxPages: 3, MaxRequests: 15, RulesDir: t.TempDir(), WorkflowsDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range result.Findings {
		if f.RuleID == "input-reflection" && f.Parameter == "name" && f.Status == "potential" {
			found = true
		}
	}
	if !found {
		t.Fatalf("text input not triaged: %+v", result.Findings)
	}
	if result.Stats.ActiveRequests > 20 || result.Stats.RequestsTotal > 15 {
		t.Fatalf("budget exceeded: %+v", result.Stats)
	}
}
