package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

// P387 regression: the standard installed YAML must automatically assess an
// observed item GET parameter, without specifying workflow IDs or modifying Go
// operator registries. The assessment remains bounded and evidence-classified.
func TestP387AutomaticSQLItemCandidateFromInstalledCatalog(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<a href="/sql-vulnerable.php?item=1">SQL fixture</a><a href="/index.php?page=home">Navigation</a>`)
		case "/sql-vulnerable.php":
			switch r.URL.Query().Get("item") {
			case "1", "1 AND 1=1":
				fmt.Fprint(w, "LAB_ROW")
			case "1 AND 1=2":
				fmt.Fprint(w, "LAB_NO_ROW")
			default:
				fmt.Fprint(w, "LAB_INVALID")
			}
		default:
			fmt.Fprint(w, "not found")
		}
	}))
	defer server.Close()
	report, err := Run(context.Background(), Config{
		Target: server.URL + "/", Scope: "host", Active: true,
		DisableAutoProbes: true, AuthorizeLab: true,
		MaxPages: 8, MaxRequests: 100, MaxActiveRequests: 20,
		RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows"),
	})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range report.ParameterAssessments {
		if a.Workflow == "generic-sql-get" && a.Parameter == "item" {
			found = true
		}
		if a.Workflow == "generic-sql-get" && a.Parameter == "page" {
			t.Fatalf("navigation input incorrectly assessed: %+v", a)
		}
	}
	if !found {
		t.Fatalf("item candidate was never evaluated by generic SQL workflow; stats=%+v, assessments=%+v", report.Stats, report.ParameterAssessments)
	}
}
