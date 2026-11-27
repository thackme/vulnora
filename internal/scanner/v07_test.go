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

const fiWorkflowV07 = `id: fi-canary
name: Controlled file inclusion
severity: medium
for_each: file_parameter
steps:
  - use: http.get
    path: "@candidate"
    save_as: baseline
  - use: http.parameter_replace
    input: baseline
    parameter: "@parameter"
    value: "@fi_canary"
    save_as: candidate_url
  - use: http.get
    input: candidate_url
    save_as: probe
  - use: verify.canary
    input: probe
    baseline: baseline
    value: "@fi_marker"
    save_as: verified
result:
  confirmed_when: verified
  status: confirmed
`

func TestV07WorkflowFileInclusionPositiveAndNegative(t *testing.T) {
	for _, vulnerable := range []bool{true, false} {
		t.Run(fmt.Sprintf("vulnerable=%v", vulnerable), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				switch r.URL.Path {
				case "/fi/":
					if r.URL.Query().Get("page") == "canary.txt" && vulnerable {
						fmt.Fprint(w, "VULNORA_CANARY_SAFE_2026_ABC")
						return
					}
					fmt.Fprint(w, `<a href="/fi/?page=default.php">Default</a><form method="GET" action="/fi/"><input name="page"></form>`)
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "fi.yaml"), []byte(fiWorkflowV07), 0600); err != nil {
				t.Fatal(err)
			}
			rules := t.TempDir()
			report, err := Run(context.Background(), Config{Target: server.URL + "/fi/", Scope: "path", RulesDir: rules, WorkflowsDir: dir, Active: true, FICanary: "canary.txt", FIMarker: "VULNORA_CANARY_SAFE_2026_ABC", MaxPages: 10})
			if err != nil {
				t.Fatal(err)
			}
			if report.Status != "completed" || report.Stats.FIRequests == 0 {
				t.Fatalf("bad status/count %+v", report)
			}
			found := 0
			for _, f := range report.Findings {
				if f.RuleID == "fi-canary" {
					found++
				}
			}
			if vulnerable && found != 1 {
				t.Fatalf("expected one confirmed FI finding, got %d: %+v", found, report.Findings)
			}
			if !vulnerable && found != 0 {
				t.Fatalf("unexpected FI finding %+v", report.Findings)
			}
			if report.Stats.RequestsTotal < report.Stats.FIRequests {
				t.Fatal("request accounting inconsistent")
			}
			for _, errorText := range report.Errors {
				if strings.Contains(errorText, "outside") {
					t.Fatal(errorText)
				}
			}
		})
	}
}
