package assessment

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestV099ReportMetadataAndPrint(t *testing.T) {
	p := testReport(t, t.TempDir(), "source.json", `{"target":"http://localhost/","status":"completed"}`)
	r, err := BuildUnifiedReport([]string{p}, "")
	if err != nil {
		t.Fatal(err)
	}
	if r.GeneratorVersion != ReportGeneratorVersion {
		t.Fatal(r.GeneratorVersion)
	}
	if _, err := time.Parse(time.RFC3339, r.GeneratedAt); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "report.html")
	if err := WriteHTML(out, r); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"A4 portrait", "Confirmed findings", "source report(s)", "Vulnora v" + ReportGeneratorVersion, r.GeneratedAt, "Vulnerability and Exploitability Assessment"} {
		if !strings.Contains(string(b), expected) {
			t.Errorf("missing %q", expected)
		}
	}
	if !strings.Contains(r.Markdown(), r.GeneratedAt) {
		t.Fatal("missing metadata in Markdown")
	}
}
