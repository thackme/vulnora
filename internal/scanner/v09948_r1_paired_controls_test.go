package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestV09948R1PairedControls(t *testing.T) {
	const marker = "VULNORA_R1_PAIRED_CANARY_2026_65"
	const canary = "r1-fi-canary.txt"

	cases := []struct {
		name        string
		vulnerable  bool
		wantOutcome string
		wantFinding bool
	}{
		{"positive", true, "confirmed", true},
		{"secure", false, "not_observed", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var canaryRequests atomic.Int32

			server := httptest.NewServer(http.HandlerFunc(
				func(w http.ResponseWriter, r *http.Request) {
					if r.Method != http.MethodGet {
						w.WriteHeader(http.StatusMethodNotAllowed)
						return
					}

					w.Header().Set("Content-Type", "text/plain")

					page := r.URL.Query().Get("page")

					if page == "" || page == "default" {
						_, _ = w.Write([]byte("VULNORA_R1_BASELINE"))
						return
					}

					if page == canary {
						canaryRequests.Add(1)

						if tc.vulnerable {
							_, _ = w.Write([]byte(marker))
							return
						}
					}

					w.WriteHeader(http.StatusForbidden)
					_, _ = w.Write([]byte("PATH_NOT_ALLOWED"))
				},
			))
			defer server.Close()

			workflows := t.TempDir()

			source := filepath.Join(
				"..", "..", "workflows", "fi-canary.yaml",
			)

			definition, err := os.ReadFile(source)
			if err != nil {
				t.Fatal(err)
			}

			if err := os.WriteFile(
				filepath.Join(workflows, "fi-canary.yaml"),
				definition,
				0600,
			); err != nil {
				t.Fatal(err)
			}

			report, err := Run(context.Background(), Config{
				Target: server.URL + "/r1.php?page=default",

				Scope:             "path",
				Active:            true,
				DisableAutoProbes: true,

				FICanary: canary,
				FIMarker: marker,

				MaxPages:    1,
				MaxRequests: 20,

				RulesDir:     t.TempDir(),
				WorkflowsDir: workflows,
			})
			if err != nil {
				t.Fatal(err)
			}

			assessments := 0

			for _, item := range report.ParameterAssessments {
				if item.Workflow != "fi-canary" {
					continue
				}

				assessments++

				if item.Outcome != tc.wantOutcome {
					t.Fatalf(
						"R1 outcome: got %q, want %q",
						item.Outcome,
						tc.wantOutcome,
					)
				}
			}

			if assessments != 1 {
				t.Fatalf(
					"expected one R1 parameter assessment, got %d",
					assessments,
				)
			}

			confirmed := 0

			for _, finding := range report.Findings {
				if finding.RuleID == "fi-canary" &&
					finding.Status == "confirmed" {
					confirmed++
				}
			}

			if tc.wantFinding && confirmed != 1 {
				t.Fatalf(
					"expected one confirmed R1 finding, got %d",
					confirmed,
				)
			}

			if !tc.wantFinding && confirmed != 0 {
				t.Fatalf(
					"secure control produced %d R1 findings",
					confirmed,
				)
			}

			if canaryRequests.Load() == 0 {
				t.Fatal("R1 canary request was not executed")
			}

			if report.Stats.FIRequests == 0 {
				t.Fatal("R1 FI request accounting missing")
			}

			if report.Stats.Errors != 0 {
				t.Fatalf(
					"unexpected scanner errors: %d",
					report.Stats.Errors,
				)
			}
		})
	}
}
