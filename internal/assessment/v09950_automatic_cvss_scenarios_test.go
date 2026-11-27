package assessment

import (
	"strings"
	"testing"
)

func TestV09950AutomaticCVSSScenariosAndEvidenceGate(t *testing.T) {
	tests := []struct {
		name, status, evidence, url string
		want                        bool
	}{
		{"Exposed PHP configuration page", "confirmed", "HTTP 200 HTML response includes PHP Version and phpinfo-specific markers", "http://test/dvwa/phpinfo.php", true},
		{"Bounded command interpretation in explicitly authorized DVWA Low lab", "confirmed", "Workflow matched: verified", "http://test/dvwa/vulnerabilities/exec/", true},
		{"Possible PHP error disclosure", "potential", "Response resembles a PHP runtime error and references PHP", "http://test/dvwa/instructions.php", false},
		{"PHP technology disclosure via workflow", "potential", "Workflow matched: detected", "http://test/dvwa/", false},
		{"Reflected input (XSS requires further verification)", "potential", "Benign marker reflected in HTML response", "http://test/dvwa/xss_r/", false},
		{"Reflected input (XSS requires further verification)", "potential", "", "http://test/dvwa/xss_r/", false},
		{"Bounded command interpretation in explicitly authorized DVWA Low lab", "potential", "Workflow matched: verified", "http://test/dvwa/vulnerabilities/exec/", false},
		{"Arbitrary invented finding", "confirmed", "some evidence", "http://test/", false},
	}
	for _, tc := range tests {
		got := AutomaticFindingCVSS(tc.name, tc.status, tc.evidence, tc.url)
		if (got != nil) != tc.want {
			t.Errorf("%s/%s: rating=%+v want=%t", tc.name, tc.status, got, tc.want)
			continue
		}
		if got != nil {
			calc, ok := scoreCVSS31(got.Vector)
			if !ok || calc != got.Score {
				t.Errorf("invalid CVSS calculation: %+v", got)
			}
			if !strings.Contains(got.RatingType, "conditional") || got.Assumptions == "" {
				t.Errorf("missing assumption labels: %+v", got)
			}
		}
	}
}

func TestV09950ScenarioReportSummaryShowsConditionalMarker(t *testing.T) {
	r := UnifiedReport{Confirmed: []EvidenceEntry{{Category: "Exposed PHP configuration page", Endpoint: "http://test/dvwa/phpinfo.php", Classification: "confirmed", Evidence: "HTTP 200 HTML response includes PHP Version and phpinfo-specific markers", CVSS: AutomaticFindingCVSS("Exposed PHP configuration page", "confirmed", "HTTP 200 HTML response includes PHP Version and phpinfo-specific markers", "http://test/dvwa/phpinfo.php")}}}
	html := r.Markdown()
	if !strings.Contains(html, "(v3.1)†") || !strings.Contains(html, "hypothetical CVSS scenario") {
		t.Fatalf("missing conditional scenario labeling: %s", html[:min(700, len(html))])
	}
}
