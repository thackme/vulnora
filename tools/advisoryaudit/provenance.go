package main

import (
	"fmt"
	"sort"

	"github.com/thackme/vulnora/internal/advisory"
)

// UpstreamFixReview is a narrowly scoped reconciliation of the PHP project's
// published release notes against curated catalog boundaries. It does not
// authenticate a local package, a vendor backport, or exploitation.
type UpstreamFixReview struct {
	CVE               string            `json:"cve"`
	Status            string            `json:"status"`
	FixedVersions     map[string]string `json:"fixed_versions"`
	Sources           []string          `json:"official_sources"`
	VendorBackports   string            `json:"vendor_backports"`
	RuntimeExposure   string            `json:"runtime_exposure"`
	CVEExploitability string            `json:"cve_exploitability"`
}

type fixedBoundary struct {
	fixes   map[string]string
	sources []string
}

// Upstream PHP releases checked against php.net release notices and PHP
// maintainer security advisories on 2026-11-27. No third-party patch claim.
var phpUpstreamBoundaries = map[string]fixedBoundary{
	"CVE-2026-109618": {
		fixes:   map[string]string{"8.2": "8.2.35", "8.3": "8.3.36", "8.4": "8.4.27", "8.5": "8.5.12"},
		sources: []string{"https://www.php.net/archive/2026.php#2026-10-21-5", "https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w"},
	},
	"CVE-2026-109619": {
		fixes:   map[string]string{"8.2": "8.2.35", "8.3": "8.3.36", "8.4": "8.4.27", "8.5": "8.5.12"},
		sources: []string{"https://www.php.net/archive/2026.php#2026-10-21-5", "https://github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp"},
	},
	"CVE-2024-4577": {
		fixes:   map[string]string{"8.1": "8.1.29", "8.2": "8.2.20", "8.3": "8.3.8"},
		sources: []string{"https://www.php.net/ChangeLog-8.php#8.3.8", "https://github.com/advisories/GHSA-vxpp-6299-mxw3", "https://nvd.nist.gov/vuln/detail/CVE-2024-4577"},
	},
	"CVE-2026-129481": {
		fixes:   map[string]string{"8.3": "8.3.37", "8.4": "8.4.28", "8.5": "8.5.13"},
		sources: []string{"https://www.php.net/ChangeLog-8.php#8.3.37", "https://github.com/php/php-src/security/advisories/GHSA-g3vh-838c-65v7", "https://github.com/php/php-src/commit/e5f75febc8e5e843e298c254be11ba85d5109efe"},
	},
}

// reviewUpstreamReleases fails closed if a published fixed release is missing
// or has changed in the curated catalog. An unlisted CVE is not silently approved.
func reviewUpstreamReleases(db advisory.Database) ([]UpstreamFixReview, error) {
	byID := map[string]advisory.Record{}
	for _, rec := range db.Advisories {
		byID[rec.ID] = rec
	}
	keys := make([]string, 0, len(phpUpstreamBoundaries))
	for id := range phpUpstreamBoundaries {
		keys = append(keys, id)
	}
	sort.Strings(keys)
	if len(db.Advisories) != len(keys) {
		return nil, fmt.Errorf("upstream provenance not reconciled: curated records=%d, reviewed=%d", len(db.Advisories), len(keys))
	}
	rows := make([]UpstreamFixReview, 0, len(keys))
	for _, id := range keys {
		expected := phpUpstreamBoundaries[id]
		actual, ok := byID[id]
		if !ok {
			return nil, fmt.Errorf("missing curated advisory %s", id)
		}
		if len(actual.FixedVersions) != len(expected.fixes) || len(actual.SupportedBranches) != len(expected.fixes) {
			return nil, fmt.Errorf("%s has an unreconciled fixed-version branch", id)
		}
		for branch, version := range expected.fixes {
			if actual.FixedVersions[branch] != version {
				return nil, fmt.Errorf("%s branch %s: catalog fix %q differs from reviewed upstream release %q", id, branch, actual.FixedVersions[branch], version)
			}
		}
		rows = append(rows, UpstreamFixReview{CVE: id, Status: "php_upstream_release_boundary_reconciled", FixedVersions: expected.fixes, Sources: expected.sources, VendorBackports: "unverified", RuntimeExposure: "not_established", CVEExploitability: "not_established"})
	}
	return rows, nil
}
