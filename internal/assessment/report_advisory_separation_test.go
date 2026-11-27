package assessment

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReportSeparatesVersionOnlyAdvisoriesWithoutReclassifyingEvidence(t *testing.T) {
	r := UnifiedReport{
		Confirmed: []EvidenceEntry{
			{Category: "Controlled file inclusion canary", Classification: "confirmed", Severity: "medium", Endpoint: "http://127.0.0.1:8080/r1-fi-positive.php?page=default", Parameter: "page", Evidence: "Controlled canary matched", Exploitability: "controlled_lab_effect", SourceFile: "lab.json"},
		},
		Potential: []EvidenceEntry{
			{Category: "PHP runtime advisory CVE-2026-129481", Classification: "potential", Severity: "critical", Endpoint: "http://127.0.0.1:8080/", Evidence: "upstream_affected_range / potential; interpreter build and prerequisites unverified", Limitations: "SAPI and vendor patch not verified", Remediation: "Apply the vendor-confirmed fixed build", CVSS: &CVSSRating{Score: 9.2, Version: "4.0", Vector: "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", Source: "https://example.test/advisory"}, SourceFile: "lab.json"},
			{Category: "Reflected input (XSS requires further verification)", Classification: "potential", Severity: "info", Endpoint: "http://127.0.0.1:8080/dynamic-parameters.php", Evidence: "Benign marker reflected; HTML metacharacters appear escaped", SourceFile: "lab.json"},
		},
	}
	rows := r.Matrix()
	findings, advisories, _, potential := reportPresentationRows(rows)
	if len(r.Confirmed) != 1 || len(r.Potential) != 2 || len(rows) != 3 || len(findings) != 2 || len(advisories) != 1 || potential != 1 {
		t.Fatalf("incorrect classification or partition: originals=%d/%d rows=%d findings=%d advisories=%d applicationPotential=%d", len(r.Confirmed), len(r.Potential), len(rows), len(findings), len(advisories), potential)
	}
	htmlFile := filepath.Join(t.TempDir(), "report.html")
	if err := WriteHTML(htmlFile, r); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(htmlFile)
	if err != nil {
		t.Fatal(err)
	}
	html := string(data)
	beg := strings.Index(html, "<section id=\"findings\">")
	end := strings.Index(html, "<section id=\"advisory-section\">")
	if beg < 0 || end <= beg {
		t.Fatal("findings/advisory sections not separated")
	}
	mainFindings := html[beg:end]
	if strings.Contains(mainFindings, "CVE-2026-129481") || !strings.Contains(mainFindings, "Reflected input") ||
		!strings.Contains(html[end:], "CVE-2026-129481") ||
		!strings.Contains(html[end:], "9.2 (v4.0) — published advisory") ||
		!strings.Contains(html[end:], "SAPI and vendor patch not verified") {
		t.Fatal("advisory or application finding lost/misclassified in HTML presentation")
	}
	if strings.Count(mainFindings, "<article class=\"finding\">") != 2 {
		t.Fatal("application finding count differs from preserved evidence")
	}
	if !strings.Contains(html, "1</b><span>Potential application findings") || !strings.Contains(html, "1</b><span>Version-only advisory reviews") {
		t.Fatal("executive summary fails to distinguish source potential entries")
	}
	md := r.Markdown()
	mdFindings := strings.Split(md, "## PHP runtime advisory applicability")[0]
	if strings.Contains(mdFindings, "CVE-2026-129481") ||
		!strings.Contains(md, "Advisory A-01") || !strings.Contains(md, "9.2 (v4.0)") ||
		!strings.Contains(md, "SAPI and vendor patch not verified") {
		t.Fatal("Markdown does not mirror the advisory separation")
	}
	if len(r.Matrix()) != 3 {
		t.Fatal("presentation modified the source evidence matrix")
	}
}

func TestVersionAdvisorySeparationIsEvidenceScoped(t *testing.T) {
	base := MatrixRow{
		Group: "potential",
		Category: "PHP runtime advisory CVE-2026-129481",
		Evidence: "upstream_affected_range / potential",
	}
	if !isVersionRangeAdvisory(base) {
		t.Fatal("version-only runtime advisory was not detected")
	}
	base.Group = "confirmed"
	if isVersionRangeAdvisory(base) {
		t.Fatal("confirmed effect must not be hidden as version-only advisory")
	}
	base.Group = "potential"
	base.VerifiedEffect = "Controlled proven effect"
	if isVersionRangeAdvisory(base) {
		t.Fatal("verified effect must not be described as version-only")
	}
	base.VerifiedEffect = ""
	base.Evidence = "direct runtime verification"
	if isVersionRangeAdvisory(base) {
		t.Fatal("non-version evidence must stay in findings")
	}
}

func TestReportImpactTextUsesRecordedScope(t *testing.T) {
	cases := []struct{
		category string
		evidence string
		want string
	}{
		{"Exposed PHP configuration page", "HTTP 200 phpinfo", "Configuration disclosure"},
		{"Controlled local file inclusion canary observed", "Controlled canary matched", "controlled test"},
		{"Bounded command interpretation in owned loopback PHP fixture", "workflow verified", "production impact"},
		{"Controlled PHP object instantiation during deserialization", "workflow verified", "PHP object hook"},
		{"Reflected input (XSS requires further verification)", "HTML metacharacters appear escaped", "HTML escaping"},
		{"PHP technology disclosure", "X-Powered-By", "identifies PHP technology"},
	}
	for _, test := range cases {
		m := MatrixRow{Category: test.category, Evidence: test.evidence}
		got := conciseFindingImpact(m)
		if !strings.Contains(got, test.want) {
			t.Errorf("for %q expected %q in %q", test.category, test.want, got)
		}
		if strings.Contains(got, "Broader business impact and deployment-specific prerequisites") {
			t.Fatal("generic duplicated impact wording returned")
		}
	}
	unique := MatrixRow{Category: "Custom finding", ImpactScope: "Specialized evidence-limited impact"}
	if got := conciseFindingImpact(unique); got != unique.ImpactScope {
		t.Fatalf("source-specific impact replaced: %s", got)
	}
}
