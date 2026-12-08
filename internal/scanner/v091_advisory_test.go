package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestV091AdvisoryCorrelationUsesObservedVersionOnly(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "PHP/8.2.12")
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<html><body>Vulnora lab</body></html>"))
	}))
	defer server.Close()
	cfg := Config{Target: server.URL + "/", Scope: "path", MaxPages: 1, MaxRequests: 4, RulesDir: t.TempDir(), WorkflowsDir: t.TempDir(), AdvisoriesFile: filepath.Join("..", "..", "intelligence", "php-advisories.json"), DisableAutoProbes: true}
	report, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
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
				t.Fatalf("8.2 incorrectly affected by 8.3+ issue: %+v", a)
			}
			continue
		}
		if a.ExposureStatus != "potential" || a.VersionStatus != "upstream_affected_range" {
			t.Fatalf("unexpected %+v", a)
		}
	}
	if curated != 3 {
		t.Fatalf("expected 3 curated records, got %d", curated)
	}
	for _, f := range report.Findings {
		if f.Status == "confirmed" {
			t.Fatalf("advisory correlation cannot confirm exploitation: %+v", f)
		}
	}
	if report.Stats.RequestsTotal > 4 {
		t.Fatalf("request budget exceeded: %+v", report.Stats)
	}
}
func TestV091UnknownPHPVersionNotAssessed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("<html>hello</html>")) }))
	defer server.Close()
	cfg := Config{Target: server.URL + "/", Scope: "path", MaxPages: 1, MaxRequests: 3, RulesDir: t.TempDir(), WorkflowsDir: t.TempDir(), AdvisoriesFile: filepath.Join("..", "..", "intelligence", "php-advisories.json")}
	report, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range report.AdvisoryAssessments {
		if a.ExposureStatus != "not_assessed" {
			t.Fatalf("unknown version asserted exposure: %+v", a)
		}
	}
}
