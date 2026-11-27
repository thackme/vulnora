package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Installing a new bounded SQL workflow under a new name must change the
// default automatic scan without -workflow-ids or a core registry edit.
func TestV09948NewSQLWorkflowAutoDiscoveryByOperation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<a href="/lookup.php?reference=1">lookup</a>`)
			return
		}
		fmt.Fprint(w, "STATIC_RESULT")
	}))
	defer srv.Close()
	dir := t.TempDir()
	nested := filepath.Join(dir, "php", "sql")
	if err := os.MkdirAll(nested, 0700); err != nil {
		t.Fatal(err)
	}
	definition := `id: custom-safe-sql-lookup
kind: observation
for_each: get_parameter
candidate_parameters: reference
name: Custom bounded SQL observation
severity: medium
description: Bounded observation only
remediation: Use parameterized queries
steps:
  - use: http.get
    path: "@candidate"
    save_as: baseline
  - use: verify.sql_boolean_get
    input: baseline
    parameter: "@parameter"
    save_as: sql_observed
result:
  confirmed_when: sql_observed
  status: observed
`
	if err := os.WriteFile(filepath.Join(nested, "new.yaml"), []byte(definition), 0600); err != nil {
		t.Fatal(err)
	}
	rep, err := Run(context.Background(), Config{Target: srv.URL + "/", Scope: "path", Active: true, DisableAutoProbes: true, MaxPages: 3, MaxRequests: 25, RulesDir: t.TempDir(), WorkflowsDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	assessed := false
	for _, a := range rep.ParameterAssessments {
		if a.Workflow == "custom-safe-sql-lookup" && a.Parameter == "reference" && strings.Contains(a.URL, "/lookup.php") {
			assessed = true
		}
	}
	if !assessed || rep.Stats.SQLControlGets == 0 || rep.Stats.RequestsTotal > 25 {
		t.Fatalf("automatic custom SQL check did not run within budget: assessments=%+v stats=%+v", rep.ParameterAssessments, rep.Stats)
	}
	if len(rep.WorkflowOutcomes) != 1 || rep.WorkflowOutcomes[0].ID != "custom-safe-sql-lookup" {
		t.Fatalf("custom definition not in workflow outcome ledger: %+v", rep.WorkflowOutcomes)
	}
}
