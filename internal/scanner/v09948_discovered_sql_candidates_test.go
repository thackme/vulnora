package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/YOUR_USERNAME/php-assessment/internal/workflow"
)

func TestV09948DiscoveredGETInputAutomaticallyAssessed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<a href="/lookup.php?id=1">lookup</a><a href="/?page=credits.php">credits</a><a href="/hint.php?level1HintIncludeFile=12">hint</a>`)
		case "/lookup.php":
			fmt.Fprint(w, "ROW")
		default:
			fmt.Fprint(w, "static")
		}
	}))
	defer srv.Close()
	rep, err := Run(context.Background(), Config{
		Target: srv.URL + "/", Scope: "path", Active: true,
		DisableAutoProbes: true, MaxPages: 5, MaxRequests: 40,
		RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows"),
		WorkflowIDs: []string{"generic-sql-get"},
	})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range rep.ParameterAssessments {
		if a.Parameter == "page" || a.Parameter == "level1HintIncludeFile" {
			t.Fatalf("routing/file selector passed SQL eligibility: %+v", a)
		}
		if a.Workflow == "generic-sql-get" && a.Parameter == "id" && strings.Contains(a.URL, "/lookup.php") {
			found = true
		}
	}
	if !found || rep.Stats.SQLControlGets == 0 || rep.Stats.WorkflowsExecuted != 1 {
		t.Fatalf("discovered GET input not automatically assessed: assessments=%+v stats=%+v", rep.ParameterAssessments, rep.Stats)
	}
	if rep.Stats.RequestsTotal > 40 {
		t.Fatalf("budget exceeded: %+v", rep.Stats)
	}
}

func TestV09948GETSelectionFromDefinition(t *testing.T) {
	d := workflow.Definition{ID: "custom", ForEach: "get_parameter", CandidateParameters: "reference,query"}
	for _, item := range []struct {
		name string
		want bool
	}{
		{"reference", true}, {"QUERY", true}, {"id", false}, {"page", false}, {"password", false},
	} {
		if got := eligibleGETCandidate(d, item.name); got != item.want {
			t.Fatalf("%s got %v want %v", item.name, got, item.want)
		}
	}
}
