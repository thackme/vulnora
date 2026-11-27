package advisory

import (
	"strings"
	"testing"
)

func TestV09948DeploymentProvenanceDoesNotPromoteCVEs(t *testing.T) {
	db, err := Load("../../intelligence/php-advisories.json")
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name, runtime, version, status, exposure string
	}{
		{"cgi_fixed", "cgi", "8.2.36", "upstream_fixed_range", "not_demonstrated"},
		{"fpm_fixed", "fpm", "8.3.37", "upstream_fixed_range", "not_demonstrated"},
		{"apache_fixed", "apache", "8.3.37", "upstream_fixed_range", "not_demonstrated"},
		{"cli_affected", "cli", "8.2.34", "upstream_affected_range", "potential"},
	}

	hash := strings.Repeat("a", 64)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			results, err := EvaluateDeployment(db, DeploymentIdentity{
				Runtime:      tc.runtime,
				PHPVersion:   tc.version,
				BinaryPath:   "/usr/local/bin/php",
				BinarySHA256: hash,
				ImageID:      "sha256:" + strings.Repeat("b", 64),
			})
			if err != nil {
				t.Fatal(err)
			}

			checked := 0

			for _, result := range results {
				if result.ID != "CVE-2026-109618" &&
					result.ID != "CVE-2026-109619" {
					continue
				}

				checked++

				if result.VersionStatus != tc.status ||
					result.ExposureStatus != tc.exposure {
					t.Errorf("unexpected CVE assessment: %+v", result)
				}

				if result.VendorPatchStatus != "unverified" ||
					result.Exploitability != "not_established" ||
					result.BinaryIdentity != "sha256_recorded" {
					t.Errorf("unsafe provenance promotion: %+v", result)
				}
			}

			if checked != 2 {
				t.Fatalf("checked %d CVEs, want 2", checked)
			}
		})
	}
}

func TestV09948DeploymentRejectsInvalidIdentity(t *testing.T) {
	db := fixture()
	hash := strings.Repeat("a", 64)

	cases := []DeploymentIdentity{
		{Runtime: "unknown", PHPVersion: "8.2.36", BinaryPath: "/php", BinarySHA256: hash},
		{Runtime: "cgi", PHPVersion: "8.2", BinaryPath: "/php", BinarySHA256: hash},
		{Runtime: "cgi", PHPVersion: "8.2.36", BinaryPath: "php", BinarySHA256: hash},
		{Runtime: "cgi", PHPVersion: "8.2.36", BinaryPath: "/php", BinarySHA256: "not-a-hash"},
		{Runtime: "cgi", PHPVersion: "8.2.36", BinaryPath: "/php", BinarySHA256: hash, ImageID: "sha256:invalid"},
	}

	for i, identity := range cases {
		if _, err := EvaluateDeployment(db, identity); err == nil {
			t.Errorf("case %d: invalid deployment accepted", i)
		}
	}
}
