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

func TestP280AutoConfiguredFalseHTTP404(t *testing.T) {
	for _, tc := range []struct {
		name        string
		falseStatus int
		want        string
	}{
		{"stable-404", 404, "observed"},
		{"server-error-500", 500, "inconclusive"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/app/":
					fmt.Fprint(w, `<html><a href="/app/query?id=1">Lookup</a></html>`)
				case "/app/query":
					switch r.URL.Query().Get("id") {
					case "1", "1' AND '1'='1":
						fmt.Fprint(w, `<html>same app result</html>`)
					case "1' AND '1'='2":
						w.WriteHeader(tc.falseStatus)
						fmt.Fprint(w, `<html>no matching rows</html>`)
					default:
						http.Error(w, "unexpected", 400)
					}
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			dir := t.TempDir()
			rules := t.TempDir()
			yaml := `id: p280-404-status
kind: observation
for_each: get_parameter
candidate_parameters: id
name: Configured status differential
severity: medium
steps:
  - use: http.get
    path: "@candidate"
    save_as: baseline
  - use: verify.sql_boolean_get
    input: baseline
    parameter: "@parameter"
    false_http_status: 404
    save_as: result
result:
  confirmed_when: result
  status: observed
`
			if err := os.WriteFile(filepath.Join(dir, "p280.yaml"), []byte(yaml), 0600); err != nil {
				t.Fatal(err)
			}
			cfg := Config{Target: srv.URL + "/app/", Scope: "path", Active: true, MaxPages: 8, MaxRequests: 60, DisableAutoProbes: true, RulesDir: rules, WorkflowsDir: dir}
			report, err := Run(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, v := range report.ParameterAssessments {
				if v.Workflow != "p280-404-status" || v.Parameter != "id" || !strings.Contains(v.URL, "/app/query") {
					continue
				}
				found = true
				if v.Outcome != tc.want {
					t.Fatalf("got %s want %s reason %s errors %v", v.Outcome, tc.want, v.Reason, report.Errors)
				}
				if v.Evidence == nil {
					t.Fatal("missing evidence")
				}
				if v.Evidence.DifferentialObserved != (tc.want == "observed") {
					t.Fatalf("incorrect differential: %+v", v.Evidence)
				}
			}
			if !found {
				t.Fatalf("missing automatic workflow: %+v errors %v", report.ParameterAssessments, report.Errors)
			}
			if report.Stats.RequestsTotal > cfg.MaxRequests {
				t.Fatal("request budget exceeded")
			}
		})
	}
}
