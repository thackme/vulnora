package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/YOUR_USERNAME/php-assessment/internal/workflow"
)

// The SQL GET workflow may not enumerate a POST-only field as a GET
// candidate, nor be counted as executed when no GET controls were sent.
func TestV09948GenericSQLGETNoPOSTCandidateOrFalseExecution(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `<form method="POST" action="/login.php"><input name="username"><input name="password" type="password"></form>`)
	}))
	defer srv.Close()
	r, err := Run(context.Background(), Config{Target: srv.URL + "/", Scope: "path", Active: true, DisableAutoProbes: true, MaxPages: 1, MaxRequests: 12, RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows"), WorkflowIDs: []string{"generic-sql-get"}})
	if err != nil {
		t.Fatal(err)
	}
	if r.Stats.WorkflowsExecuted != 0 || r.Stats.WorkflowsSkipped != 1 {
		t.Fatalf("false execution: %+v", r.Stats)
	}
	if len(r.ParameterAssessments) != 0 {
		t.Fatalf("GET workflow included POST controls: %+v", r.ParameterAssessments)
	}
	if len(r.WorkflowOutcomes) != 1 || r.WorkflowOutcomes[0].ID != "generic-sql-get" || r.WorkflowOutcomes[0].Outcome != "not_assessed" {
		t.Fatalf("missing honest outcome: %+v", r.WorkflowOutcomes)
	}
}

func TestV09948OutcomeLedgerAccountsForEveryInstalledWorkflow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "PHP/8.2")
		_, _ = fmt.Fprint(w, "<html>test</html>")
	}))
	defer srv.Close()
	r, err := Run(context.Background(), Config{Target: srv.URL + "/", Scope: "path", Active: true, DisableAutoProbes: true, MaxPages: 1, MaxRequests: 16, RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows")})
	if err != nil {
		t.Fatal(err)
	}
	defs, err := workflow.Load(filepath.Join("..", "..", "workflows"), workflow.DefaultRegistry())
	if err != nil {
		t.Fatal(err)
	}
	if len(r.WorkflowOutcomes) != len(defs) {
		t.Fatalf("expected all %d installed workflow outcomes, got %+v", len(defs), r.WorkflowOutcomes)
	}
	seen := map[string]bool{}
	for _, o := range r.WorkflowOutcomes {
		if o.ID == "" || o.Outcome == "" || seen[o.ID] {
			t.Fatalf("invalid outcome row: %+v", o)
		}
		seen[o.ID] = true
	}
	if r.Stats.WorkflowsExecuted+r.Stats.WorkflowsSkipped != len(defs) {
		t.Fatalf("workflows not accounted for: %+v", r.Stats)
	}
}
