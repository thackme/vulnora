package scanner

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestV09950AutomaticCVSSWrittenIntoScanJSON(t *testing.T) {
	report := Report{Target: "http://example.test/dvwa/", Status: "completed", Findings: []Finding{
		{Name: "Exposed PHP configuration page", Status: "confirmed", Evidence: "HTTP 200 HTML response includes PHP Version and phpinfo-specific markers", URL: "http://example.test/dvwa/phpinfo.php"},
		{Name: "Bounded command interpretation in explicitly authorized DVWA Low lab", Status: "confirmed", Evidence: "Workflow matched: verified", URL: "http://example.test/dvwa/vulnerabilities/exec/"},
		{Name: "Reflected input (XSS requires further verification)", Status: "potential", Evidence: "Benign marker reflected in HTML response", URL: "http://example.test/dvwa/vulnerabilities/xss_r/"},
		{Name: "Unrecognized observation", Status: "potential", Evidence: "hello", URL: "http://example.test/dvwa/"},
	}}
	populateFindingAssessmentMetadata(&report)
	for i := 0; i < 2; i++ {
		f := report.Findings[i]
		if f.CVSS == nil || f.CVSS.Vector == "" || f.CVSS.Score <= 0 || !strings.Contains(f.CVSS.RatingType, "conditional") {
			t.Errorf("CVSS missing in finding %d: %+v", i, f)
		}
	}
	if report.Findings[2].CVSS != nil || report.Findings[3].CVSS != nil {
		t.Fatal("unknown profile silently scored")
	}
	b, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(b), `"rating_type":"conditional_scenario_not_verified_impact"`) != 2 {
		t.Fatalf("scan JSON missing scenario provenance: %s", b)
	}
}
