package assessment

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const reportXSSURL = "http://192.168.28.130/dvwa/vulnerabilities/xss_r/"

func reportBrowserXSS() finding {
	return finding{RuleID: "dvwa-automatic-browser-xss", VulnerabilityID: "php.reflected_xss_browser_bounded", Name: "Browser-executed reflected XSS in authorized DVWA lab", Status: "confirmed", URL: reportXSSURL, Parameter: "name", VerifiedEffect: "bounded DOM mutation", ExploitabilityStatus: "bounded_effect_verified"}
}
func reportReflection(url, param string) finding {
	return finding{RuleID: "input-reflection", Name: "Reflected input (XSS requires further verification)", Status: "potential", URL: url, Parameter: param, Evidence: "inert reflection", Severity: "info"}
}
func TestReconcileLegacyXSSReportNoDoubleCount(t *testing.T) {
	s := sourceReport{Target: "http://192.168.28.130/dvwa/", Status: "completed", Findings: []finding{reportReflection(reportXSSURL, "name"), reportBrowserXSS(), reportReflection(reportXSSURL, "other")}}
	path := filepath.Join(t.TempDir(), "dvwa-legacy.json")
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	output, err := BuildUnifiedReport([]string{path}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(output.Confirmed) != 1 || len(output.Potential) != 1 {
		t.Fatalf("confirmed=%d potential=%d", len(output.Confirmed), len(output.Potential))
	}
	found := false
	for _, o := range output.Observations {
		if strings.Contains(o.Category, "supporting browser-confirmed XSS") {
			found = true
			if !strings.Contains(o.Evidence, "inert reflection") {
				t.Fatalf("evidence lost: %+v", o)
			}
		}
	}
	if !found {
		t.Fatal("supporting reflection disappeared from observation ledger")
	}
	if output.Summary["confirmed_findings"] != 1 || output.Summary["potential_findings"] != 1 {
		t.Fatalf("summary inconsistent: %+v", output.Summary)
	}
	// Reconciliation must not mutate original JSON or its evidence hash.
	again, err := os.ReadFile(path)
	if err != nil || string(again) != string(raw) {
		t.Fatal("source JSON modified")
	}
}
func TestReconcileLegacyXSSGuarded(t *testing.T) {
	for _, proof := range []finding{{}, {RuleID: "dvwa-automatic-browser-xss", Status: "potential", VulnerabilityID: "php.reflected_xss_browser_bounded", URL: reportXSSURL, Parameter: "name"}, {RuleID: "unrelated", Status: "confirmed", URL: reportXSSURL, Parameter: "name", VerifiedEffect: "browser marker"}} {
		s := sourceReport{Status: "completed", Findings: []finding{reportReflection(reportXSSURL, "name"), proof}}
		reconcileSourceDVWAXSS(&s)
		if len(s.Findings) != 2 || len(s.Observations) != 0 {
			t.Fatalf("untrusted proof moved reflection: %+v", proof)
		}
	}
}
