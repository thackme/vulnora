package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestV092AdvisoryWorkflowOfflineExecution(t *testing.T) {
	for _, test := range []struct {
		name, header  string
		expected      int
		versionStatus string
	}{
		{"affected", "PHP/8.2.12", 2, "upstream_affected_range"},
		{"fixed", "PHP/8.2.35", 0, "upstream_fixed_range"},
		{"unknown", "", 0, "unknown"},
	} {
		t.Run(test.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if test.header != "" {
					w.Header().Set("X-Powered-By", test.header)
				}
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte("<html>lab</html>"))
			}))
			defer srv.Close()
			cfg := Config{Target: srv.URL + "/", Scope: "path", MaxPages: 1, MaxRequests: 3,
				RulesDir: t.TempDir(), WorkflowsDir: filepath.Join("..", "..", "workflows"),
				WorkflowIDs:       []string{"php2shell-memory-advisory", "php2shell-stale-state-advisory"},
				AdvisoriesFile:    filepath.Join("..", "..", "intelligence", "php-advisories.json"),
				DisableAutoProbes: true}
			report, err := Run(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if report.Status != "completed" {
				t.Fatalf("status=%q errors=%v", report.Status, report.Errors)
			}
			if len(report.Observations) != test.expected {
				t.Fatalf("observations=%d expected=%d; %+v", len(report.Observations), test.expected, report.Observations)
			}
			curated := 0
			for _, a := range report.AdvisoryAssessments {
				if a.Category == "php_advisory_review" {
					// NVD ranges may place a discovered CVE in or out of range, but never beyond "potential".
					if !((a.VersionStatus == "unknown" && a.ExposureStatus == "not_assessed") || (a.VersionStatus == "outside_nvd_affected_range" && a.ExposureStatus == "not_demonstrated") || (a.VersionStatus == "upstream_affected_range" && a.ExposureStatus == "potential" && len(a.ConditionsUnverified) > 0)) {
						t.Fatalf("discovery incorrectly promoted: %+v", a)
					}
					continue
				}
				curated++
				if a.ID == "CVE-2026-129481" {
					if a.VersionStatus != "unknown" || a.ExposureStatus != "not_assessed" {
						t.Fatalf("CVE-2026-129481 must not apply to PHP 8.2: %+v", a)
					}
					continue
				}
				if a.VersionStatus != test.versionStatus {
					t.Fatalf("status=%s", a.VersionStatus)
				}
			}
			if curated != 3 {
				t.Fatalf("expected 3 curated records, got %d", curated)
			}
			for _, ob := range report.Observations {
				if ob.Status != "observed" || ob.Kind != "observation" {
					t.Fatalf("unsafe advisory outcome: %+v", ob)
				}
			}
			if report.Stats.RequestsTotal != 1 {
				t.Fatalf("advisory workflows must not send requests; got %d", report.Stats.RequestsTotal)
			}
			if report.Stats.WorkflowsExecuted != 2 {
				t.Fatalf("executed=%d", report.Stats.WorkflowsExecuted)
			}
		})
	}
}

func TestV092AdvisoryWorkflowWithoutDatabaseSkips(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("hello")) }))
	defer srv.Close()
	cfg := Config{Target: srv.URL + "/", Scope: "path", MaxPages: 1, MaxRequests: 2, RulesDir: t.TempDir(),
		WorkflowsDir: filepath.Join("..", "..", "workflows"), WorkflowIDs: []string{"php2shell-memory-advisory"}}
	report, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Observations) != 0 || report.Stats.WorkflowsSkipped != 1 {
		t.Fatalf("unexpected workflow without advisory source: %+v", report.Stats)
	}
}
