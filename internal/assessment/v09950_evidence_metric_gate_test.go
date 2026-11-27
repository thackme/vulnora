package assessment

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV09950UnsupportedLegacyConditionalScoresDiscarded(t *testing.T) {
	legacy := &CVSSRating{Version: "3.1", Vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:L/A:N", Score: 4.6, Source: "scanner:conditional-category-profile", RatingType: "conditional_scenario_not_verified_impact"}
	for _, n := range []string{"Reflected input (XSS requires further verification)", "PHP technology disclosure via workflow", "Possible PHP error disclosure"} {
		if got := UsableFindingCVSS(n, "potential", "Benign marker reflected in HTML response", "http://test/xss", legacy); got != nil {
			t.Fatalf("unsupported CVSS retained for %s: %+v", n, got)
		}
	}
}

func TestV09950LegacyJSONEffectAndCVSSReport(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "scan.json")
	raw := `{"target":"http://127.0.0.1/dvwa/","status":"completed","findings":[{"name":"Exposed PHP configuration page","status":"confirmed","severity":"medium","url":"http://127.0.0.1/dvwa/phpinfo.php","evidence":"HTTP 200 HTML response includes PHP Version and phpinfo-specific markers"},{"name":"Reflected input (XSS requires further verification)","status":"potential","severity":"info","url":"http://127.0.0.1/dvwa/xss_r/","evidence":"Benign marker reflected in HTML response","cvss":{"version":"3.1","score":4.6,"vector":"CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:L/A:N","source":"scanner:conditional-category-profile","rating_type":"conditional_scenario_not_verified_impact"}}]}`
	if err := os.WriteFile(input, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	report, err := BuildUnifiedReport([]string{input}, "")
	if err != nil {
		t.Fatal(err)
	}
	m := report.Matrix()
	if len(m) != 2 {
		t.Fatalf("rows %d", len(m))
	}
	if m[0].VerifiedEffect == "" || m[0].ExploitabilityAssessment != "Bounded effect verified" || m[0].CVSS == nil || m[0].CVSS.ObservedEvidence == "" {
		t.Fatalf("verified phpinfo evidence not mapped: %+v", m[0])
	}
	if m[1].CVSS != nil {
		t.Fatalf("legacy XSS CVSS must not survive: %+v", m[1].CVSS)
	}
	html := filepath.Join(dir, "report.html")
	if err := WriteHTML(html, report); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(html)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "Assumed metrics:") || !strings.Contains(string(b), "Not scored") || !strings.Contains(string(b), "PHP configuration information was retrieved") {
		t.Fatal("HTML missing scoring/effect evidence")
	}
	if !strings.Contains(report.Markdown(), "assumed metrics") || !strings.Contains(report.Markdown(), "Not scored") {
		t.Fatal("Markdown inconsistent")
	}
}
