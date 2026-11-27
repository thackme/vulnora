package assessment

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV09950FindingsFirstAndTechnicalAppendix(t *testing.T) {
	r := UnifiedReport{
		Confirmed:        []EvidenceEntry{{Category: "Controlled command", Classification: "confirmed", Severity: "medium", Endpoint: "http://127.0.0.1/exec", Evidence: "bounded proof", SourceFile: "scan.json", Exploitability: "not_demonstrated"}},
		Potential:        []EvidenceEntry{{Category: "Reflected input", Classification: "potential", Severity: "info", Endpoint: "http://127.0.0.1/xss", SourceFile: "scan.json"}},
		Observations:     []EvidenceEntry{{Category: "Historical CVE note", Classification: "advisory_review", Evidence: "review only", SourceFile: "scan.json"}},
		NegativeControls: []EvidenceEntry{{Category: "Secure comparison", Classification: "not_observed", SourceFile: "scan.json"}},
	}
	path := filepath.Join(t.TempDir(), "findings.html")
	if err := WriteHTML(path, r); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	html := string(data)
	a := strings.Index(html, `<section id="findings">`)
	b := strings.Index(html, `class="appendix"`)
	if a < 0 || b <= a {
		t.Fatal("findings should precede the technical appendix")
	}
	primary := html[a:b]
	if !strings.Contains(primary, "Controlled command") || !strings.Contains(primary, "Reflected input") || strings.Contains(primary, "Historical CVE note") || strings.Contains(primary, "Secure comparison") {
		t.Fatal("non-findings incorrectly rendered as findings")
	}
	if !strings.Contains(primary, "Risk:</strong> medium") || !strings.Contains(primary, "Exploitability:</strong> Not established") {
		t.Fatal("rating or evidence-bound exploitability missing")
	}
	if !strings.Contains(html[b:], "Historical CVE note") || !strings.Contains(html[b:], "Secure comparison") {
		t.Fatal("technical evidence lost")
	}
	md := r.Markdown()
	if strings.Index(md, "## Security findings") >= strings.Index(md, "## Technical appendix") || !strings.Contains(md, "**Risk:** medium") || !strings.Contains(md, "**Exploitability:** Not established") {
		t.Fatal("markdown should be findings first with evidence-bound ratings")
	}
}
