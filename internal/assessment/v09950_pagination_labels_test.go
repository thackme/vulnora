package assessment

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Presentation changes must not silently rewrite JSON evidence.
func TestV09950ReadableLabelsAndContinuousPrint(t *testing.T) {
	r := UnifiedReport{
		GeneratorVersion: ReportGeneratorVersion,
		Sources:          []SourceSummary{{File: "source.json", Target: "http://127.0.0.1/", Authentication: "authenticated_verified_with_cookie"}},
		Confirmed:        []EvidenceEntry{{Category: "Bounded command interpretation", Classification: "confirmed", Severity: "medium", Evidence: "Workflow matched: verified", SourceFile: "source.json"}},
		Potential:        []EvidenceEntry{{Category: "PHP advisory", Classification: "potential", Severity: "critical", SourceFile: "source.json"}},
	}
	p := filepath.Join(t.TempDir(), "report.html")
	if err := WriteHTML(p, r); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	html := string(b)
	for _, term := range []string{
		"Vulnora v" + ReportGeneratorVersion,
		"Authenticated (session verified)",
		"Not established",
		"critical (provisional)",
		"Evidence and exploitability boundary",
		".finding .field-label{display:inline",
		"#findings{break-before:auto",
		".finding{margin:6pt 0 8pt;padding:0;border-top:1.5pt solid #244762;break-inside:avoid",
	} {
		if !strings.Contains(html, term) {
			t.Errorf("missing %q", term)
		}
	}
	if strings.Contains(html, "#findings{break-before:page") {
		t.Fatal("forced page break reintroduced")
	}
	if humanAssessmentLabel("provisional_critical") != "critical (provisional)" {
		t.Fatal("provisional display label changed")
	}
	if r.GeneratorVersion != ReportGeneratorVersion {
		t.Fatal("report metadata changed")
	}
}
