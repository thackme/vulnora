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

	"github.com/YOUR_USERNAME/php-assessment/internal/workflow"
)

// P283 proves target-only discovery and scoped strategy selection, without a
// workflow-ID filter or any hardcoded endpoint check in Go.
func TestP283AutoFirstSQLStrategyRouting(t *testing.T) {
	for _, tc := range []struct {
		name       string
		vulnerable bool
	}{
		{"differential", true}, {"secure", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			counts := map[string]int{}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/dvwa/":
					fmt.Fprint(w, `<a href="/dvwa/vulnerabilities/sqli/?id=1">SQL</a><a href="/dvwa/vulnerabilities/sqli_blind/?id=1">Blind</a><a href="/dvwa/vulnerabilities/open_redirect/source/info.php?id=1">Other</a>`)
				case "/dvwa/vulnerabilities/sqli/", "/dvwa/vulnerabilities/sqli_blind/":
					v := r.URL.Query().Get("id")
					counts[r.URL.Path+"|"+v]++
					if tc.vulnerable && strings.Contains(v, "'1'='2") {
						if strings.HasSuffix(r.URL.Path, "sqli_blind/") {
							w.WriteHeader(404)
							fmt.Fprint(w, "no matching records")
						} else {
							fmt.Fprint(w, "<html><div>no records</div></html>")
						}
						return
					}
					if strings.HasSuffix(r.URL.Path, "sqli_blind/") {
						fmt.Fprint(w, "<html><p>Record found</p></html>")
					} else {
						fmt.Fprintf(w, "<html><pre>ID: %s<br/>First name: admin</pre></html>", v)
					}
				case "/dvwa/vulnerabilities/open_redirect/source/info.php":
					fmt.Fprint(w, "<html><p>Unrelated input</p></html>")
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			catalog := t.TempDir()
			for _, file := range []string{"generic-sql-get.yaml", "dvwa-sql-region.yaml", "dvwa-sql-blind-status.yaml"} {
				b, err := os.ReadFile(filepath.Join("..", "..", "workflows", file))
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(catalog, file), b, 0600); err != nil {
					t.Fatal(err)
				}
			}
			definitions, err := workflow.Load(catalog, workflow.DefaultRegistry())
			if err != nil {
				t.Fatal(err)
			}
			if len(definitions) != 3 {
				t.Fatalf("definitions=%d", len(definitions))
			}
			report, err := Run(context.Background(), Config{Target: srv.URL + "/dvwa/", Scope: "path", Active: true, DisableAutoProbes: true, MaxPages: 15, MaxRequests: 80, RulesDir: t.TempDir(), WorkflowsDir: catalog})
			if err != nil {
				t.Fatal(err)
			}
			outcomes := map[string]string{}
			for _, a := range report.ParameterAssessments {
				if strings.HasPrefix(a.Workflow, "dvwa-sql-") {
					outcomes[a.Workflow] = a.Outcome
				}
				if a.Workflow == "generic-sql-get" && (strings.Contains(a.URL, "/sqli/") || strings.Contains(a.URL, "/sqli_blind/")) {
					t.Fatalf("generic overlap: %+v", a)
				}
			}
			want := "not_observed"
			if tc.vulnerable {
				want = "observed"
			}
			for _, id := range []string{"dvwa-sql-region", "dvwa-sql-blind-status"} {
				expected := want
				if !tc.vulnerable && id == "dvwa-sql-blind-status" {
					expected = "inconclusive"
				}
				if outcomes[id] != expected {
					t.Errorf("%s=%q want %q; errors=%v; assessments=%+v", id, outcomes[id], expected, report.Errors, report.ParameterAssessments)
				}
			}
			for _, path := range []string{"/dvwa/vulnerabilities/sqli/", "/dvwa/vulnerabilities/sqli_blind/"} {
				if counts[path+"|1' AND '1'='1"] != 2 || counts[path+"|1' AND '1'='2"] != 2 {
					t.Errorf("five controls absent on %s: %+v", path, counts)
				}
			}
			if len(report.WorkflowOutcomes) != 3 {
				t.Errorf("ledger has %d entries", len(report.WorkflowOutcomes))
			}
			if report.Stats.RequestsTotal > 80 {
				t.Fatal("request budget exceeded")
			}
		})
	}
}

func TestP283CandidatePathExactOnly(t *testing.T) {
	d := workflow.Definition{CandidatePaths: "/dvwa/vulnerabilities/sqli/", ExcludeCandidatePaths: "/dvwa/vulnerabilities/sqli_blind/"}
	for _, tc := range []struct {
		path    string
		allowed bool
	}{
		{"http://127.0.0.1/dvwa/vulnerabilities/sqli/?id=1", true},
		{"http://127.0.0.1/dvwa/vulnerabilities/sqli/extra?id=1", false},
		{"http://127.0.0.1/dvwa/vulnerabilities/sqli_blind/?id=1", false},
		{"http://127.0.0.1/app/sqli/?id=1", false},
	} {
		if actual := candidatePathAllowed(d, tc.path); actual != tc.allowed {
			t.Errorf("%s allowed=%v, want %v", tc.path, actual, tc.allowed)
		}
	}
}
