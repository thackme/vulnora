package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/YOUR_USERNAME/php-assessment/internal/workflow"
)

// A mixed workflow must retain every per-input outcome in its ledger.
// Independent rule findings never become findings attributed to this workflow.
func TestP284WorkflowLedgerPreservesMixedEvidence(t *testing.T) {
	defs := []workflow.Definition{{ID: "mixed-sql"}, {ID: "phpinfo-workflow"}}
	report := Report{
		ParameterAssessments: []ParameterAssessment{
			{Workflow: "mixed-sql", Outcome: "not_observed"},
			{Workflow: "mixed-sql", Outcome: "inconclusive"},
			{Workflow: "mixed-sql", Outcome: "skipped"},
			{Workflow: "phpinfo-workflow", Outcome: "not_observed"},
		},
		Findings: []Finding{{RuleID: "phpinfo-exposed", Status: "confirmed"}},
		Errors:   []string{"workflow mixed-sql: bounded request rejected"},
	}
	rows := reconcileWorkflowOutcomes(defs, report)
	if len(rows) != 2 || rows[0].Outcome != "inconclusive" || rows[0].ExecutionErrors != 1 {
		t.Fatalf("mixed ledger lost failure: %+v", rows)
	}
	for _, state := range []string{"not_observed", "inconclusive", "skipped"} {
		if rows[0].ParameterOutcomes[state] != 1 {
			t.Fatalf("missing %s counter: %+v", state, rows[0])
		}
	}
	if rows[1].Findings != 0 || rows[1].Outcome != "assessed_no_finding" ||
		!strings.Contains(rows[1].Reason, "workflow-specific") {
		t.Fatalf("independent phpinfo rule misattributed: %+v", rows[1])
	}
	encoded, err := json.Marshal(rows)
	if err != nil || !strings.Contains(string(encoded), `"parameter_outcomes"`) ||
		!strings.Contains(string(encoded), `"execution_errors":1`) {
		t.Fatalf("ledger not serialized correctly: %v %s", err, encoded)
	}
}

// Known routing-only lab endpoints are explicitly excluded by the YAML
// catalog; no payload request should be sent to that endpoint.
func TestP284GenericSQLSkipsConfiguredRedirectEndpoint(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dvwa/":
			fmt.Fprint(w, `<a href="/dvwa/vulnerabilities/open_redirect/source/info.php?id=1">Redirect metadata</a>`)
		case "/dvwa/vulnerabilities/open_redirect/source/info.php":
			requests++
			fmt.Fprint(w, "<html>routing metadata</html>")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	report, err := Run(context.Background(), Config{
		Target: srv.URL + "/dvwa/", Scope: "path", Active: true,
		DisableAutoProbes: true, MaxPages: 5, MaxRequests: 35,
		RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows"),
		WorkflowIDs: []string{"generic-sql-get"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if requests > 1 || report.Stats.SQLControlGets != 0 {
		t.Fatalf("unnecessary SQL probes to routing endpoint: requests=%d stats=%+v", requests, report.Stats)
	}
	if len(report.WorkflowOutcomes) != 1 || report.WorkflowOutcomes[0].Outcome != "not_assessed" {
		t.Fatalf("missing honest nonexecution ledger: %+v", report.WorkflowOutcomes)
	}
	for _, a := range report.ParameterAssessments {
		if a.Workflow == "generic-sql-get" && strings.Contains(a.URL, "/open_redirect/") {
			t.Fatalf("routing-only endpoint assessed for SQL: %+v", a)
		}
	}
}
