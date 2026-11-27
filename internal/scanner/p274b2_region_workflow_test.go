package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

func TestP274B2AutomaticRegionWorkflow(t *testing.T) {
	cases := []struct {
		name        string
		vulnerable  bool
		wantOutcome string
	}{
		{
			name:        "vulnerable-result-region",
			vulnerable:  true,
			wantOutcome: "observed",
		},
		{
			name:        "secure-equivalent-result-region",
			vulnerable:  false,
			wantOutcome: "not_observed",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			baselineRequests := 0
			trueRequests := 0
			falseRequests := 0

			srv := httptest.NewServer(http.HandlerFunc(
				func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "text/html")

					switch r.URL.Path {
					case "/app/":
						fmt.Fprint(w, `<html>
                            <a href="/app/lookup.php?id=1">Lookup</a>
                            </html>`)
						return

					case "/app/lookup.php":
						value := r.URL.Query().Get("id")

						result := "First name: admin"

						switch value {
						case "1":
							baselineRequests++
						case "1' AND '1'='1":
							trueRequests++
						case "1' AND '1'='2":
							falseRequests++
							if tc.vulnerable {
								fmt.Fprint(w,
									`<html><div>No matching records</div></html>`)
								return
							}
						default:
							http.Error(w, "unexpected input", http.StatusBadRequest)
							return
						}

						fmt.Fprint(w,
							`<html><pre>ID: `+
								value+
								`<br/>`+
								result+
								`</pre></html>`,
						)
						return

					default:
						http.NotFound(w, r)
					}
				},
			))
			defer srv.Close()

			workflowDir := t.TempDir()
			rulesDir := t.TempDir()

			definition := `
id: p274-region-sql-get
kind: observation
for_each: get_parameter
candidate_parameters: id
name: Configured SQL result-region differential
severity: medium
description: Repeatable bounded SQL boolean result-region comparison.
remediation: Use parameterized database queries.
steps:
  - use: http.get
    path: "@candidate"
    save_as: baseline
  - use: verify.sql_boolean_get
    input: baseline
    parameter: "@parameter"
    region_tag: pre
    reflection_prefix: 'ID:\s*.*?<br\s*/?>'
    save_as: sql_observed
result:
  confirmed_when: sql_observed
  status: observed
`

			workflowPath := filepath.Join(
				workflowDir,
				"p274-region-sql-get.yaml",
			)

			if err := os.WriteFile(
				workflowPath,
				[]byte(definition),
				0600,
			); err != nil {
				t.Fatal(err)
			}

			cfg := Config{
				Target:            srv.URL + "/app/",
				Scope:             "path",
				Active:            true,
				MaxPages:          8,
				MaxRequests:       60,
				DisableAutoProbes: true,
				RulesDir:          rulesDir,
				WorkflowsDir:      workflowDir,
				// No WorkflowIDs filter:
				// the installed YAML must be discovered automatically.
			}

			report, err := Run(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}

			found := false

			for _, assessment := range report.ParameterAssessments {
				if assessment.Workflow != "p274-region-sql-get" {
					continue
				}

				parsed, err := url.Parse(assessment.URL)
				if err != nil {
					t.Fatal(err)
				}

				if parsed.Path != "/app/lookup.php" ||
					assessment.Parameter != "id" {
					continue
				}

				found = true

				if assessment.Outcome != tc.wantOutcome {
					t.Fatalf(
						"outcome=%q want=%q; reason=%q; errors=%v",
						assessment.Outcome,
						tc.wantOutcome,
						assessment.Reason,
						report.Errors,
					)
				}

				if assessment.Evidence == nil {
					t.Fatal("SQL diagnostic evidence missing")
				}

				evidence := assessment.Evidence

				if !evidence.BaselineStable ||
					!evidence.TrueControlsRepeatable ||
					!evidence.FalseControlsRepeatable {
					t.Fatalf("unstable evidence: %+v", evidence)
				}

				wantObserved := tc.wantOutcome == "observed"

				if evidence.DifferentialObserved != wantObserved {
					t.Fatalf("incorrect observation: %+v", evidence)
				}

				if evidence.Outcome != tc.wantOutcome {
					t.Fatalf(
						"evidence outcome=%q want=%q",
						evidence.Outcome,
						tc.wantOutcome,
					)
				}
			}

			if !found {
				t.Fatalf(
					"automatic YAML workflow was not assessed; errors=%v; assessments=%+v",
					report.Errors,
					report.ParameterAssessments,
				)
			}

			if baselineRequests < 2 ||
				trueRequests != 2 ||
				falseRequests != 2 {
				t.Fatalf(
					"unexpected SQL controls: baseline=%d true=%d false=%d",
					baselineRequests,
					trueRequests,
					falseRequests,
				)
			}

			if report.Stats.SQLControlGets != 5 {
				t.Fatalf(
					"expected five bounded SQL control GETs, got %d",
					report.Stats.SQLControlGets,
				)
			}

			if report.Stats.RequestsTotal > cfg.MaxRequests {
				t.Fatalf(
					"request budget exceeded: %d > %d",
					report.Stats.RequestsTotal,
					cfg.MaxRequests,
				)
			}
		})
	}
}
