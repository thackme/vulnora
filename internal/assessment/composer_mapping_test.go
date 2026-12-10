package assessment

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestComposerAdvisoryMappingAndProvenance(t *testing.T) {
	digest := strings.Repeat("a", 64)
	path := filepath.Join(t.TempDir(), "scan.json")
	body := `{"target":"http://127.0.0.1:8080/","status":"completed","findings":[],"component_reviews":[{"component":"phpunit/phpunit","cve":"CVE-2017-9841","version":"5.6.2","inventory_section":"packages-dev","version_status":"upstream_affected_range","inventory_kind":"composer_lock","inventory_sha256":"` + digest + `","published_cvss":{"version":"3.1","vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","score":9.8,"source":"https://nvd.nist.gov/vuln/detail/CVE-2017-9841"}}]}`
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	report, err := BuildUnifiedReportWithOptions([]string{path}, "", UnifiedReportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range report.Potential {
		if !strings.Contains(e.Category, "CVE-2017-9841") {
			continue
		}
		if e.CWE != "CWE-94" || e.OWASP != "A05:2025 Injection" || e.Exploitability != "not_established" || e.EvidenceOrigin != "operator_supplied_local_inventory" || !strings.Contains(e.Evidence, digest) || e.CVSS == nil || e.CVSS.Score != 9.8 {
			t.Fatalf("unexpected evidence: %+v", e)
		}
		return
	}
	t.Fatal("missing component advisory evidence")
}
