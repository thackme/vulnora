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

const dependentWorkflow = `id: a-dependent
name: Dependent observation
severity: info
requires: controlled_file_read
description: Demonstrates prerequisite enforcement without another exploit.
steps:
  - use: http.get
    path: ./
    save_as: page
  - use: response.body_contains
    input: page
    value: APP_RUNNING
    save_as: observed
result:
  confirmed_when: observed
  status: potential
`

func TestV09CapabilityDependencies(t *testing.T) {
	for _, vulnerable := range []bool{true, false} {
		t.Run(fmt.Sprint(vulnerable), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/fi/" {
					http.NotFound(w, r)
					return
				}
				if vulnerable && r.URL.Query().Get("page") == "canary.txt" {
					fmt.Fprint(w, "VULNORA_CANARY_SAFE_2026_ABC")
					return
				}
				fmt.Fprint(w, `<a href="/fi/?page=default.php">APP_RUNNING</a><form method="GET" action="/fi/"><input name="page"></form>`)
			}))
			defer server.Close()
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "a-dependent.yaml"), []byte(dependentWorkflow), 0600); err != nil {
				t.Fatal(err)
			}
			producer := strings.Replace(fiWorkflowV07, "severity: medium", "severity: medium\nprovides: controlled_file_read", 1)
			if err := os.WriteFile(filepath.Join(dir, "z-producer.yaml"), []byte(producer), 0600); err != nil {
				t.Fatal(err)
			}
			report, err := Run(context.Background(), Config{Target: server.URL + "/fi/", Scope: "path", RulesDir: t.TempDir(), WorkflowsDir: dir, Active: true, FICanary: "canary.txt", FIMarker: "VULNORA_CANARY_SAFE_2026_ABC"})
			if err != nil {
				t.Fatal(err)
			}
			if vulnerable {
				if len(report.VerifiedCapabilities) != 1 || report.VerifiedCapabilities[0].Name != "controlled_file_read" {
					t.Fatalf("capability missing: %+v full report: %+v", report.VerifiedCapabilities, report)
				}
				foundDependent := false
				for _, f := range report.Findings {
					if f.RuleID == "a-dependent" {
						foundDependent = true
					}
				}
				if !foundDependent {
					t.Fatalf("dependent workflow not run: %+v", report)
				}
			} else {
				if len(report.VerifiedCapabilities) != 0 {
					t.Fatalf("unverified capability: %+v", report.VerifiedCapabilities)
				}
				foundSkip := false
				for _, skipped := range report.SkippedWorkflows {
					if skipped.ID == "a-dependent" && strings.Contains(skipped.Reason, "missing verified capability") {
						foundSkip = true
					}
				}
				if !foundSkip {
					t.Fatalf("missing dependency not skipped: %+v", report)
				}
			}
		})
	}
}
