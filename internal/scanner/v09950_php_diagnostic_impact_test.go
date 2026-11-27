package scanner

import (
	"strings"
	"testing"
)

func TestV09950PHPDiagnosticBoundedDisclosure(t *testing.T) {
	m := phpErrorDisclosure{}
	cases := []struct{ body, status string }{
		{`<b>Warning</b>: require(foo.php): failed in <b>C:\xampp\htdocs\secret.php</b> on line <b>17</b>`, "confirmed"},
		{`Fatal error: Uncaught Exception in /var/www/html/app.php on line 32`, "confirmed"},
		{`Warning: include(foo.php): failed to open stream`, "potential"},
		{`Warning: PHP is installed but no internal location was disclosed`, "potential"},
	}
	for _, tc := range cases {
		f := m.Check(Response{URL: "http://local.test/index.php", StatusCode: 200, Body: tc.body})
		if len(f) != 1 || f[0].Status != tc.status {
			t.Fatalf("status mismatch for %q: %+v", tc.body, f)
		}
		if strings.Contains(f[0].Evidence, "xampp") || strings.Contains(f[0].Evidence, "/var/") || strings.Contains(f[0].VerifiedEffect, "secret.php") {
			t.Fatal("raw sensitive details leaked")
		}
		if tc.status == "confirmed" && (f[0].ExploitabilityStatus != "bounded_effect_verified" || f[0].VerifiedEffect == "") {
			t.Fatalf("missing bounded proof: %+v", f[0])
		}
		if tc.status == "potential" && f[0].VerifiedEffect != "" {
			t.Fatal("potential incorrectly verified")
		}
	}
	if len(m.Check(Response{URL: "http://local.test", StatusCode: 200, Body: `<p>Normal app.php no error</p>`})) != 0 {
		t.Fatal("false positive")
	}
}

func TestV09950PHPDiagnosticFlowsToScanJSONMetadata(t *testing.T) {
	f := phpErrorDisclosure{}.Check(Response{URL: "http://lab.test/error.php", StatusCode: 200, Body: "Fatal error: Uncaught Exception in /var/www/html/app.php on line 32"})
	if len(f) != 1 {
		t.Fatal("missing finding")
	}
	r := Report{Findings: f}
	populateFindingAssessmentMetadata(&r)
	got := r.Findings[0]
	if got.CVSS == nil || got.CVSS.Score <= 0 || got.CVSS.RatingType != "conditional_scenario_not_verified_impact" || got.VerifiedEffect == "" {
		t.Fatalf("scan JSON metadata missing: %+v", got)
	}
}
