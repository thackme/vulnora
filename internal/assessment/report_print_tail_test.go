package assessment

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A4 printers should not put only the confidence/source line on the next page.
// Limitations and provenance form one short print fragment while the main
// finding remains free to span pages if it is too long.
func TestPrintFindingTailPreventsOrphanedSourceLines(t *testing.T) {
	report := UnifiedReport{
		Confirmed: []EvidenceEntry{
			{
				Category: "Controlled file inclusion canary",
				Classification: "confirmed",
				Endpoint: "http://127.0.0.1:8080/r1-fi-positive.php?page=default",
				Severity: "medium",
				Evidence: "The owned canary was read",
				Limitations: "Only the configured canary was assessed",
				SourceFile: "lab.json",
			},
		},
		Potential: []EvidenceEntry{
			{
				Category: "Technology disclosure",
				Classification: "potential",
				Endpoint: "http://127.0.0.1:8080/",
				Severity: "info",
				Evidence: "PHP response header observed",
				SourceFile: "lab.json",
			},
		},
	}
	path := filepath.Join(t.TempDir(), "report.html")
	if err := WriteHTML(path, report); err != nil {
		t.Fatal(err)
	}
	buf, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	html := string(buf)
	const avoid = ".finding-tail{break-inside:avoid;page-break-inside:avoid}"
	if !strings.Contains(html, avoid) {
		t.Fatalf("print stylesheet missing tail page-break protection: %s", avoid)
	}
	if count := strings.Count(html, `<article class="finding">`); count != 2 {
		t.Fatalf("expected both findings preserved, got %d", count)
	}
	parts := strings.Split(html, `<article class="finding">`)
	for i, fragment := range parts[1:] {
		end := strings.Index(fragment, "</article>")
		if end < 0 {
			t.Fatalf("finding %d did not close", i+1)
		}
		body := fragment[:end]
		if strings.Count(body, `<div class="finding-tail">`) != 1 {
			t.Fatalf("finding %d has no unique print tail", i+1)
		}
		tail := body[strings.Index(body, `<div class="finding-tail">`):]
		if !strings.Contains(tail, "Confidence:") ||
			!strings.Contains(tail, "Detailed evidence provenance is retained in the source JSON") ||
			!strings.HasSuffix(tail, "</div>") {
			t.Fatalf("finding %d provenance was not grouped at the end", i+1)
		}
		if i == 0 && !strings.Contains(tail, "Only the configured canary was assessed") {
			t.Fatal("verification limitations were not included in the protected tail")
		}
	}
	if len(report.Confirmed) != 1 || len(report.Potential) != 1 {
		t.Fatal("layout rendering must not change evidence counts")
	}
}
