package assessment

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompactReportPreservesDistinctEndpointFindings(t *testing.T) {
	r := UnifiedReport{
		Confirmed: []EvidenceEntry{
			{
				Category:       "Controlled local file inclusion canary observed",
				Classification: "confirmed",
				Severity:       "medium",
				Endpoint:       "http://127.0.0.1:8080/r1-fi-positive.php?page=default",
				Parameter:      "page",
				Evidence:       "Controlled canary matched for page",
				Exploitability: "controlled_lab_effect",
				SourceFile:     "lab.json",
			},
			{
				Category:       "Controlled local file inclusion canary observed",
				Classification: "confirmed",
				Severity:       "medium",
				Endpoint:       "http://127.0.0.1:8080/traversal-vulnerable.php?file=default",
				Parameter:      "file",
				Evidence:       "Controlled canary matched for file",
				Exploitability: "controlled_lab_effect",
				SourceFile:     "lab.json",
			},
		},
	}
	file := filepath.Join(t.TempDir(), "report.html")
	if err := WriteHTML(file, r); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	html := string(contents)
	for _, fragment := range []string{
		"127.0.0.1:8080/r1-fi-positive.php | parameter: page",
		"127.0.0.1:8080/traversal-vulnerable.php | parameter: file",
		"Controlled canary matched for page",
		"Controlled canary matched for file",
		"Broader exploitability",
		"Impact and exploitability",
	} {
		if !strings.Contains(html, fragment) {
			t.Errorf("missing distinct finding or assessment field %q", fragment)
		}
	}
	start := strings.Index(html, `id="findings"`)
	end := strings.Index(html, `id="conclusion"`)
	if start < 0 || end <= start {
		t.Fatal("findings and conclusion section boundaries missing")
	}
	if n := strings.Count(html[start:end], `<article class="finding">`); n != 2 {
		t.Fatalf("two distinct endpoints must remain two findings; got %d", n)
	}
	if strings.Contains(html, "Description and assessment</p>") ||
		strings.Contains(html, "Not scored — measured effect or required CVSS metrics insufficient") {
		t.Fatal("redundant per-finding boilerplate was reintroduced")
	}
	if n := len(r.Confirmed); n != 2 {
		t.Fatalf("input evidence was changed: %d", n)
	}
}

func TestCompactReportLocationNeverIncludesQueryValues(t *testing.T) {
	got := reportFindingLocation("https://example.test/path.php?token=PRIVATE&item=1", "item")
	if strings.Contains(got, "PRIVATE") || strings.Contains(got, "token=") {
		t.Fatalf("location label exposed query value: %q", got)
	}
	if !strings.Contains(got, "path.php | parameter: item") {
		t.Fatalf("location label omits route or parameter: %q", got)
	}
}

func TestCompactFindingImpactRetainsUniqueImpactContext(t *testing.T) {
	row := MatrixRow{
		VerifiedEffect: "Owned test file read",
		ImpactScope:    "Verified bounded behavior: Owned test file read; broader impact not established",
		RiskBasis:      "Only the bounded effect was verified",
	}
	got := conciseFindingImpact(row)
	if strings.Count(got, "Owned test file read") != 0 || strings.Count(got, "Broader business impact") != 1 {
		t.Fatalf("duplicated effect in printable impact: %s", got)
	}
	row.ImpactScope = "Information from the configured system was exposed"
	got = conciseFindingImpact(row)
	if !strings.Contains(got, row.ImpactScope) {
		t.Fatal("meaningful impact scope was lost")
	}
}
