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

const v030Traversal = `id: controlled-parent-directory-read
vulnerability_id: php.path_traversal
name: Parent controlled canary
severity: medium
provides: controlled_parent_file_read
for_each: file_parameter
steps:
  - use: http.get
    path: "@candidate"
    save_as: baseline
  - use: http.parameter_replace
    input: baseline
    parameter: "@parameter"
    value: "@traversal_canary"
    save_as: mutated
  - use: http.get
    input: mutated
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

func TestV030ControlledTraversalPositiveNegativeAndPassive(t *testing.T) {
	for _, vulnerable := range []bool{true, false} {
		t.Run(fmt.Sprintf("vulnerable=%v", vulnerable), func(t *testing.T) {
			requestPaths := []string{}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requestPaths = append(requestPaths, r.URL.String())
				if r.URL.Path != "/fi/" {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "text/html")
				if vulnerable && r.URL.Query().Get("page") == "../../canary.txt" {
					fmt.Fprint(w, "VULNORA_CANARY_SAFE_2026_ABC")
					return
				}
				fmt.Fprint(w, `<html><a href="/fi/?page=default.php">Default</a><form method="GET" action="/fi/"><input name="page"></form></html>`)
			}))
			defer server.Close()
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "traversal.yaml"), []byte(v030Traversal), 0600); err != nil {
				t.Fatal(err)
			}
			cfg := Config{Target: server.URL + "/fi/", Scope: "path", RulesDir: t.TempDir(), WorkflowsDir: dir, Active: true, DisableAutoProbes: true, FICanary: "canary.txt", FIMarker: "VULNORA_CANARY_SAFE_2026_ABC", MaxPages: 10}
			report, err := Run(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if report.Stats.Errors != 0 {
				t.Fatalf("unexpected errors: %v", report.Errors)
			}
			count := 0
			for _, finding := range report.Findings {
				if finding.RuleID == "controlled-parent-directory-read" {
					count++
					if finding.Status != "confirmed" || len(finding.Provides) != 1 {
						t.Fatalf("bad proof: %+v", finding)
					}
				}
			}
			if count != 0 && !vulnerable || count != 1 && vulnerable {
				t.Fatalf("vulnerable %v findings %+v", vulnerable, report.Findings)
			}
			for _, path := range requestPaths {
				if strings.Contains(path, "/etc/passwd") {
					t.Fatal("unsafe request", path)
				}
			}
			requestPaths = nil
			cfg.Active = false
			cfg.FICanary = ""
			cfg.FIMarker = ""
			report, err = Run(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if report.Stats.WorkflowsSkipped != 1 || report.Stats.ActiveRequests != 0 {
				t.Fatalf("passive check failed: %+v", report.Stats)
			}
			for _, path := range requestPaths {
				if strings.Contains(path, "canary.txt") {
					t.Fatal("passive canary request", path)
				}
			}
		})
	}
}

func TestV030RejectPathInCanaryArgument(t *testing.T) {
	_, err := Run(context.Background(), Config{Target: "http://127.0.0.1/fi/", Active: true, FICanary: "../private.txt", FIMarker: "VULNORA_CANARY_SAFE_2026_ABC"})
	if err == nil {
		t.Fatal("traversal path supplied as arbitrary CLI canary must be rejected")
	}
}

func TestV030ConsolidateTwoVerifiedCapabilities(t *testing.T) {
	findings := consolidateFindings([]Finding{
		{VulnerabilityID: "php.file_path_control", RuleID: "fi-canary", URL: "http://lab.test/fi/", Parameter: "page", Status: "confirmed", Provides: []string{"controlled_file_read"}},
		{VulnerabilityID: "php.file_path_control", RuleID: "controlled-parent-directory-read", URL: "http://lab.test/fi/", Parameter: "page", Status: "confirmed", Provides: []string{"controlled_parent_file_read"}},
	})
	if len(findings) != 1 || len(findings[0].Provides) != 2 || len(findings[0].DetectedBy) != 2 {
		t.Fatalf("expected one merged verified weakness with two capabilities: %+v", findings)
	}
}
