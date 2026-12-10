package advisory

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
)

// ComponentReview describes local dependency inventory evidence only.
// A lockfile is not proof of installation, web reachability or execution.
type ComponentReview struct {
	Correlation string `json:"correlation,omitempty"`
	InventorySHA256 string `json:"inventory_sha256,omitempty"`
	InventoryKind string `json:"inventory_kind,omitempty"`
	Component string `json:"component"`
	CVE string `json:"cve"`
	Version string `json:"version,omitempty"`
	InventorySection string `json:"inventory_section,omitempty"`
	VersionStatus string `json:"version_status"`
	Exploitability string `json:"exploitability"`
	PublishedCVSS CVSSRating `json:"published_cvss"`
	Limitations string `json:"limitations"`
	Remediation string `json:"remediation"`
}

var composerExactVersion = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+$`)

func ReviewComposerLock(path string) ([]ComponentReview, error) {
	f, err := os.Open(path)
	if err != nil { return nil, err }
	defer f.Close()
	const limit = 16 << 20
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil { return nil, err }
	if len(b) > limit { return nil, fmt.Errorf("composer inventory exceeds size limit") }
	type pkg struct { Name string `json:"name"`; Version string `json:"version"` }
	var inventory struct { Packages []pkg `json:"packages"`; Dev []pkg `json:"packages-dev"` }
	if err := json.Unmarshal(b, &inventory); err != nil { return nil, err }
	if inventory.Packages == nil || inventory.Dev == nil { return nil, fmt.Errorf("expected Composer lockfile package arrays") }
	var rows []ComponentReview
	for _, group := range []struct{ name string; packages []pkg }{{"packages", inventory.Packages}, {"packages-dev", inventory.Dev}} {
		for _, p := range group.packages {
			if p.Name != "phpunit/phpunit" { continue }
			row := reviewComposerPackage(p.Name, p.Version, group.name, "composer_lock", b)
			rows = append(rows,row)
		}
	}
	return rows,nil
}

func reviewComposerPackage(name, version, section, kind string, b []byte) ComponentReview {
	row := ComponentReview{InventorySHA256:fmt.Sprintf("%x", sha256.Sum256(b)), InventoryKind:kind, Component:name, CVE:"CVE-2017-9841", Version:version, InventorySection:section, VersionStatus:"unknown", Exploitability:"not_established", PublishedCVSS:CVSSRating{Version:"3.1",Vector:"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",Score:9.8,Source:"https://nvd.nist.gov/vuln/detail/CVE-2017-9841"}, Limitations:"Local lockfile metadata only; actual installed version, deployment exposure and execution are unverified.", Remediation:"Upgrade PHPUnit to a supported release and exclude development dependencies from production web roots."}
	if composerExactVersion.MatchString(version) {
		v, e := ParseVersion(strings.TrimPrefix(version,"v"))
		if e == nil {
			row.VersionStatus = "outside_documented_affected_range"
			if (compare(v,[3]int{4,8,19}) >= 0 && compare(v,[3]int{4,8,28}) < 0) || (v[0]==5 && compare(v,[3]int{5,6,3}) < 0) {
				row.VersionStatus = "upstream_affected_range"
			}
		}
	}
	if kind == "composer_installed" {
		row.Limitations = "Local installation metadata only; actual package files, target association, web exposure and execution remain unverified."
	}
	return row
}
