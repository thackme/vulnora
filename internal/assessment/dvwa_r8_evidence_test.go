package assessment

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestDVWAR8ControlsAreObservationsNotExtraFindings(t *testing.T) {
	target := "http://127.0.0.1:8080/dvwa/"
	src := map[string]any{
		"target": target, "status": "completed", "auth_status": "authenticated_verified_with_cookie",
		"findings":              []map[string]any{{"rule_id": "dvwa-automatic-r8-weak-session", "name": "Predictable auxiliary DVWA session-demo cookie in authorized Low lab", "status": "confirmed", "severity": "low", "url": target + "vulnerabilities/weak_id/", "parameter": "dvwaSession", "verified_effect": "Three increments only", "cvss_not_scored_reason": "No session hijack proven"}},
		"parameter_assessments": []map[string]any{{"workflow": "dvwa-automatic-r8-weak-session", "method": "POST", "url": target + "vulnerabilities/weak_id/", "parameter": "dvwaSession", "outcome": "predictable_demo_cookie_sequence_verified", "reason": "bounded three-post controls"}},
	}
	body, err := json.Marshal(src)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "source.json")
	if err = os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	report, err := BuildUnifiedReport([]string{path}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Confirmed) != 1 || len(report.Potential) != 0 {
		t.Fatalf("unexpected findings: confirmed=%d potential=%d", len(report.Confirmed), len(report.Potential))
	}
	observed := false
	for _, e := range report.Observations {
		if e.Category == "DVWA auxiliary cookie predictability" && e.Classification == "predictable_demo_cookie_sequence_verified" {
			observed = true
		}
	}
	if !observed {
		t.Fatal("missing bounded R8 controls in observations")
	}
}
