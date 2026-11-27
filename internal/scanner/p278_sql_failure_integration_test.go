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

func TestP278AutomaticSQLFailureDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		name      string
		status    int
		wantClass string
	}{
		{"redirect", http.StatusFound, "redirect"},
		{"forbidden", http.StatusForbidden, "http_status"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/app/":
					fmt.Fprint(w, `<a href="/app/lookup.php?id=1">Lookup</a>`)
				case "/app/lookup.php":
					if r.URL.Query().Get("id") == "1' AND '1'='2" {
						if tc.status == http.StatusFound {
							http.Redirect(w, r, "/app/login.php", http.StatusFound)
						} else {
							w.WriteHeader(tc.status)
						}
						return
					}
					fmt.Fprint(w, `<pre>ID: 1<br/>First name: admin</pre>`)
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			workflowDir := t.TempDir()
			definition := `id: p278-sql-failure
kind: observation
for_each: get_parameter
candidate_parameters: id
name: SQL GET failure classification
severity: medium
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
			if err := os.WriteFile(filepath.Join(workflowDir, "p278.yaml"), []byte(definition), 0600); err != nil {
				t.Fatal(err)
			}
			report, err := Run(context.Background(), Config{
				Target: server.URL + "/app/", Scope: "path", Active: true,
				MaxPages: 8, MaxRequests: 60, DisableAutoProbes: true,
				RulesDir: t.TempDir(), WorkflowsDir: workflowDir,
			})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, a := range report.ParameterAssessments {
				if a.Workflow != "p278-sql-failure" || a.Parameter != "id" {
					continue
				}
				found = true
				if a.Outcome != "inconclusive" || a.Evidence == nil || a.Evidence.Outcome != "inconclusive" || a.Evidence.FailureStage != "false_first" || a.Evidence.FailureClass != tc.wantClass || a.Evidence.FailureHTTPStatus != tc.status || a.Evidence.RequestsAttempted != 3 || a.Evidence.DifferentialObserved {
					t.Fatalf("unexpected failure outcome: %+v", a)
				}
				if strings.Contains(a.Reason, "http://") || strings.Contains(a.Reason, "cookie") {
					t.Fatalf("unsafe diagnostic: %q", a.Reason)
				}
			}
			if !found {
				t.Fatalf("missing automatic assessment: %+v", report.ParameterAssessments)
			}
			if report.Stats.SQLControlGets != 3 {
				t.Fatalf("unexpected request count: %+v", report.Stats)
			}
		})
	}
}
