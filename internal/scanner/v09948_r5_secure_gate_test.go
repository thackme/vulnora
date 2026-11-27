package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestV09948R5SecureWorkflowAuthorizationGate(t *testing.T) {
	cases := []struct {
		name       string
		active     bool
		authorized bool
		path       string
		wantProbes int32
		wantResult string
	}{
		{"authorized", true, true, "/command-secure.php", 3, "not_observed"},
		{"missing_authorization", true, false, "/command-secure.php", 0, "skipped"},
		{"inactive", false, true, "/command-secure.php", 0, "skipped"},
		{"unrelated_endpoint", true, true, "/unrelated.php", 0, "skipped"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var probes atomic.Int32

			server := httptest.NewServer(http.HandlerFunc(
				func(w http.ResponseWriter, r *http.Request) {
					input := r.URL.Query().Get("input")

					if r.URL.Query().Has("input") {
						probes.Add(1)
					}

					w.Header().Set("Content-Type", "text/plain")
					_, _ = w.Write([]byte(input))
				},
			))
			defer server.Close()

			dir := t.TempDir()
			source := filepath.Join(
				"..", "..", "workflows",
				"php-controlled-command-secure.json",
			)

			data, err := os.ReadFile(source)
			if err != nil {
				t.Fatal(err)
			}

			if err := os.WriteFile(
				filepath.Join(dir, "command.json"),
				data,
				0600,
			); err != nil {
				t.Fatal(err)
			}

			report, err := Run(context.Background(), Config{
				Target:            server.URL + tc.path,
				Scope:             "path",
				Active:            tc.active,
				AuthorizeLab:      tc.authorized,
				DisableAutoProbes: true,
				MaxPages:          1,
				MaxRequests:       20,
				RulesDir:          t.TempDir(),
				WorkflowsDir:      dir,
			})
			if err != nil {
				t.Fatal(err)
			}

			if got := probes.Load(); got != tc.wantProbes {
				t.Fatalf(
					"command-control request count: got %d, want %d",
					got, tc.wantProbes,
				)
			}

			if tc.wantResult == "skipped" {
				found := false
				for _, skip := range report.SkippedWorkflows {
					if skip.ID == "php-controlled-command-secure" {
						found = true
						if !strings.HasPrefix(skip.Reason, "not_applicable:") {
							t.Fatalf("unexpected skip category")
						}
					}
				}
				if !found {
					t.Fatal("R5 skip record missing")
				}
				return
			}

			found := false
			for _, item := range report.ParameterAssessments {
				if item.Workflow == "php-controlled-command-secure" {
					found = true
					if item.Outcome != tc.wantResult {
						t.Fatalf(
							"R5 outcome: got %q, want %q",
							item.Outcome, tc.wantResult,
						)
					}
				}
			}
			if !found {
				t.Fatal("R5 assessment result missing")
			}

			for _, finding := range report.Findings {
				if finding.RuleID == "php-controlled-command-secure" {
					t.Fatal("secure R5 endpoint produced a finding")
				}
			}
		})
	}
}
