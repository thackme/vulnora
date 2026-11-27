package advisory

import (
	"testing"
)

func TestV09948R2CuratedCVEBoundaries(t *testing.T) {
	db, err := Load("../../intelligence/php-advisories.json")
	if err != nil {
		t.Fatal(err)
	}

	cves := map[string]bool{
		"CVE-2026-109618": true,
		"CVE-2026-109619": true,
	}

	cases := []struct {
		name, version, status, exposure string
	}{
		{"php82_affected", "8.2.34", "upstream_affected_range", "potential"},
		{"php82_fixed", "8.2.35", "upstream_fixed_range", "not_demonstrated"},
		{"php82_cgi", "8.2.36", "upstream_fixed_range", "not_demonstrated"},

		{"php83_affected", "8.3.35", "upstream_affected_range", "potential"},
		{"php83_fixed", "8.3.36", "upstream_fixed_range", "not_demonstrated"},
		{"php83_fpm", "8.3.37", "upstream_fixed_range", "not_demonstrated"},

		{"php84_affected", "8.4.26", "upstream_affected_range", "potential"},
		{"php84_fixed", "8.4.27", "upstream_fixed_range", "not_demonstrated"},

		{"php85_affected", "8.5.11", "upstream_affected_range", "potential"},
		{"php85_fixed", "8.5.12", "upstream_fixed_range", "not_demonstrated"},

		{"unsupported", "8.1.34", "unknown", "not_assessed"},
		{"missing", "", "unknown", "not_assessed"},
		{"partial", "PHP/8.3", "unknown", "not_assessed"},
		{"prerelease", "8.3.36-dev", "unknown", "not_assessed"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			results := Evaluate(db, tc.version, "controlled test")

			checked := 0

			for _, result := range results {
				if !cves[result.ID] {
					continue
				}

				checked++

				if result.VersionStatus != tc.status {
					t.Errorf(
						"%s: version status %q, want %q",
						result.ID, result.VersionStatus, tc.status,
					)
				}

				if result.ExposureStatus != tc.exposure {
					t.Errorf(
						"%s: exposure %q, want %q",
						result.ID, result.ExposureStatus, tc.exposure,
					)
				}

				if result.ExposureStatus == "potential" &&
					len(result.ConditionsUnverified) == 0 {
					t.Errorf("%s: missing prerequisite uncertainty", result.ID)
				}

				if result.ExposureStatus == "confirmed" {
					t.Errorf("%s: version-only assessment confirmed a CVE", result.ID)
				}
			}

			if checked != 2 {
				t.Fatalf("evaluated %d curated CVEs, want 2", checked)
			}
		})
	}
}

func TestV09948R2CGIConfigurationDoesNotOverrideVersion(t *testing.T) {
	db, err := Load("../../intelligence/php-advisories.json")
	if err != nil {
		t.Fatal(err)
	}

	sources := []string{
		"php-cgi fixture",
		"php-cgi fixture; cgi.force_redirect=0",
		"php-fpm fixture",
		"php-cli fixture",
	}

	for _, source := range sources {
		for _, result := range Evaluate(db, "8.2.36", source) {
			if result.ID != "CVE-2026-109618" &&
				result.ID != "CVE-2026-109619" {
				continue
			}

			if result.VersionStatus != "upstream_fixed_range" {
				t.Errorf(
					"%s with source %q: incorrect version status %q",
					result.ID, source, result.VersionStatus,
				)
			}

			if result.ExposureStatus != "not_demonstrated" {
				t.Errorf(
					"%s with source %q: unexpected exposure %q",
					result.ID, source, result.ExposureStatus,
				)
			}
		}
	}
}

func TestV09948R2UnknownVersionRemainsUnassessed(t *testing.T) {
	db, err := Load("../../intelligence/php-advisories.json")
	if err != nil {
		t.Fatal(err)
	}

	for _, version := range []string{
		"",
		"unknown",
		"PHP/8.3",
		"8.3.36-dev",
		"8.6.0",
	} {
		for _, result := range Evaluate(db, version, "unverified vendor") {
			if result.ID != "CVE-2026-109618" &&
				result.ID != "CVE-2026-109619" {
				continue
			}

			if result.VersionStatus != "unknown" ||
				result.ExposureStatus != "not_assessed" {
				t.Errorf(
					"%s version %q: incorrectly assessed: %+v",
					result.ID, version, result,
				)
			}
		}
	}
}
