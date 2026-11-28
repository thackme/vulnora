package assessment

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestDVWAFIControlsStaySeparateFromSingularFinding(t *testing.T) {
	const target = "http://127.0.0.1:8181/dvwa/"
	endpoint := target + "vulnerabilities/fi/"
	src := map[string]any{
		"target": target, "status": "completed", "auth_status": "login-page-observed-with-cookie",
		"findings": []map[string]any{{"rule_id": "dvwa-automatic-r1-r7", "name": "Controlled directory-traversal file inclusion in authorized DVWA Low lab", "status": "confirmed", "severity": "medium", "url": endpoint, "parameter": "page", "verified_effect": "Fixed public CSS include proved", "cvss_not_scored_reason": "Unverified impact"}},
		"parameter_assessments": []map[string]any{
			{"workflow": "dvwa-automatic-r1-file-inclusion", "method": "GET", "url": endpoint, "parameter": "page", "outcome": "controlled_file_inclusion_verified", "reason": "Fixed file selections"},
			{"workflow": "dvwa-automatic-r7-traversal", "method": "GET", "url": endpoint, "parameter": "page", "outcome": "controlled_path_traversal_verified", "reason": "Fixed CSS traversal"},
		},
	}
	b, e := json.Marshal(src)
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(t.TempDir(), "source.json")
	if e = os.WriteFile(path, b, 0600); e != nil {
		t.Fatal(e)
	}
	report, e := BuildUnifiedReport([]string{path}, "")
	if e != nil {
		t.Fatal(e)
	}
	if len(report.Confirmed) != 1 || len(report.Potential) != 0 {
		t.Fatalf("double-counted finding: confirmed=%d potential=%d", len(report.Confirmed), len(report.Potential))
	}
	controls := 0
	for _, obs := range report.Observations {
		if obs.Category == "DVWA file selection / inclusion verification" || obs.Category == "DVWA controlled directory traversal" {
			controls++
		}
	}
	if controls != 2 {
		t.Fatalf("missing R1/R7 control ledger rows: %d", controls)
	}
}
