package advisory

import "testing"

// CVE-2024-4577 is a curated, version-only advisory: it must carry its
// published weakness labels and never claim more than "potential".
func TestCVE20244577VersionApplicability(t *testing.T) {
	db, err := Load("../../intelligence/php-advisories.json")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		version, status, exposure string
	}{
		{"8.1.28", "upstream_affected_range", "potential"},
		{"8.1.29", "upstream_fixed_range", "not_demonstrated"},
		{"8.2.19", "upstream_affected_range", "potential"},
		{"8.2.20", "upstream_fixed_range", "not_demonstrated"},
		{"8.3.7", "upstream_affected_range", "potential"},
		{"8.3.8", "upstream_fixed_range", "not_demonstrated"},
		{"8.4.1", "unknown", "not_assessed"},
		{"8.0.30", "unknown", "not_assessed"}, // EOL: no upstream fix rule
	}
	for _, c := range cases {
		found := false
		for _, a := range Evaluate(db, c.version, "test") {
			if a.ID != "CVE-2024-4577" {
				continue
			}
			found = true
			if a.VersionStatus != c.status || a.ExposureStatus != c.exposure {
				t.Fatalf("%s: got %s/%s, want %s/%s", c.version, a.VersionStatus, a.ExposureStatus, c.status, c.exposure)
			}
			if a.CWE != "CWE-78" || a.OWASP != "A05:2025 Injection" || a.Severity != "critical" {
				t.Fatalf("%s: weakness labels lost: %+v", c.version, a)
			}
			if a.CVSS == nil || a.CVSS.Score != 9.8 {
				t.Fatalf("%s: published CVSS missing: %+v", c.version, a.CVSS)
			}
			if a.ExposureStatus == "potential" && len(a.ConditionsUnverified) < 4 {
				t.Fatalf("%s: Windows/CGI/code-page prerequisites must stay unverified: %+v", c.version, a.ConditionsUnverified)
			}
		}
		if !found {
			t.Fatalf("%s: CVE-2024-4577 not evaluated", c.version)
		}
	}
}
