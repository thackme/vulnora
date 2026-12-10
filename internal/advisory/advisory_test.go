package advisory

import (
	"os"
	"path/filepath"
	"testing"
)

func fixture() Database {
	return Database{SchemaVersion: 1, UpdatedAt: "2026-11-11", Advisories: []Record{{ID: "CVE-2026-109618", Title: "test", Category: "php_runtime_memory_state", Severity: "critical", Summary: "test", FixedVersions: map[string]string{"8.2": "8.2.35", "8.3": "8.3.36"}, SupportedBranches: []string{"8.2", "8.3"}, Prerequisites: []string{"runtime condition"}, References: []string{"https://www.php.net/"}, Remediation: "patch"}}}
}
func TestVersionStatus(t *testing.T) {
	db := fixture()
	tests := []struct{ version, versionStatus, exposure string }{
		{"PHP/8.2.12", "upstream_affected_range", "potential"},
		{"8.2.34", "upstream_affected_range", "potential"},
		{"8.2.35", "upstream_fixed_range", "not_demonstrated"},
		{"8.2.36", "upstream_fixed_range", "not_demonstrated"},
		{"8.3.35", "upstream_affected_range", "potential"},
		{"8.3.36", "upstream_fixed_range", "not_demonstrated"},
		{"8.1.34", "unknown", "not_assessed"},
		{"PHP/8.2", "unknown", "not_assessed"},
		{"", "unknown", "not_assessed"},
		{"8.2.35-dev", "unknown", "not_assessed"},
	}
	for _, tt := range tests {
		got := Evaluate(db, tt.version, "test")[0]
		if got.VersionStatus != tt.versionStatus || got.ExposureStatus != tt.exposure {
			t.Errorf("%q got %#v", tt.version, got)
		}
		if got.ExposureStatus == "potential" && len(got.ConditionsUnverified) == 0 {
			t.Error("missing unknown prerequisites")
		}
	}
}
func TestMalformedDatabaseFailsClosed(t *testing.T) {
	tmp := t.TempDir()
	for _, body := range []string{`{}`, `{"schema_version":1,"updated_at":"2026-11-11","advisories":[]}`, `not-json`} {
		p := filepath.Join(tmp, "db.json")
		if err := os.WriteFile(p, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(p); err == nil {
			t.Fatalf("accepted %q", body)
		}
	}
}
func TestCuratedDatabaseLoads(t *testing.T) {
	db, err := Load("../../intelligence/php-advisories.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(db.Advisories) < 4 {
		t.Fatalf("expected at least 4 curated CVEs, got %d", len(db.Advisories))
	}
	for _, a := range Evaluate(db, "8.2.12", "HTTP header") {
		if a.Category == "php_advisory_review" {
			// NVD ranges may place a discovered CVE in or out of range, but never beyond "potential".
			if !((a.VersionStatus == "unknown" && a.ExposureStatus == "not_assessed") || (a.VersionStatus == "outside_nvd_affected_range" && a.ExposureStatus == "not_demonstrated") || (a.VersionStatus == "upstream_affected_range" && a.ExposureStatus == "potential" && len(a.ConditionsUnverified) > 0)) {
				t.Fatalf("discovered advisory incorrectly promoted: %+v", a)
			}
			continue
		}
		if a.ID == "CVE-2026-129481" {
			if a.ExposureStatus != "not_assessed" || a.VersionStatus != "unknown" {
				t.Fatalf("PHP 8.2 must not be marked affected for CVE-2026-129481: %+v", a)
			}
			continue
		}
		if a.ExposureStatus != "potential" {
			t.Fatalf("unexpected %+v", a)
		}
	}
}
