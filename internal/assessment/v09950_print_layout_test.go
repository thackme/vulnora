package assessment

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV09950PrintEditionRetainsFindingsAndSeparatesAuditDetails(t *testing.T) {
	report := UnifiedReport{
		Confirmed:    []EvidenceEntry{{Category: "Command interpretation", Classification: "confirmed", Severity: "medium", Endpoint: "http://127.0.0.1/exec", Evidence: "bounded control", SourceFile: "fixture.json"}},
		Potential:    []EvidenceEntry{{Category: "Potential XSS", Classification: "potential", Severity: "info", Endpoint: "http://127.0.0.1/xss", SourceFile: "fixture.json"}},
		Observations: []EvidenceEntry{{Category: "Unreviewed advisory", Classification: "advisory_review", SourceFile: "fixture.json"}},
	}
	path := filepath.Join(t.TempDir(), "report.html")
	if err := WriteHTML(path, report); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out := string(data)
	for _, wanted := range []string{
		`@page{size:A4 portrait`,
		`@bottom-center{content:`,
		`.foot{display:none!important}`,
		`Vulnerability and Exploitability Assessment`,
		`id="findings-summary"`,
		`id="findings"`,
		`class="finding"`,
		`Command interpretation`, `Potential XSS`, `Unreviewed advisory`,
		`id="limitations"`,
	} {
		if !strings.Contains(out, wanted) {
			t.Fatalf("missing report field %q", wanted)
		}
	}
	if count := strings.Count(out, `class="finding"`); count != 2 {
		t.Fatalf("expected two distinct findings, got %d", count)
	}
	if strings.Contains(out[strings.Index(out, `<section id="findings">`):strings.Index(out, `<section id="conclusion">`)], "Unreviewed advisory") {
		t.Fatal("observations must not be printed as findings")
	}
}
