package assessment

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAutoFirstR6R7CoverageVisibleInPrintableHTML(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.html")
	report := UnifiedReport{Observations: []EvidenceEntry{{Category: "Controlled path traversal", Endpoint: "http://127.0.0.1:18138/traversal-vulnerable.php", Parameter: "file", Classification: "observed", Evidence: "controlled canary marker observed"}}, WorkflowOutcomes: []WorkflowLedgerEntry{
		{ID: "generic-sql-get", Outcome: "result_observed", Reason: "repeatable response difference"},
		{ID: "generic-path-traversal", Outcome: "not_assessed", Reason: "requires configured FI canary"},
		{ID: "unrelated-test", Outcome: "not_assessed", Reason: "not applicable"},
	}}
	if err := WriteHTML(path, report); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	html := string(b)
	start := strings.Index(html, `<section id="automatic-workflow-coverage">`)
	end := strings.Index(html, `<section id="conclusion">`)
	if start < 0 || end < start {
		t.Fatal("R6/R7 coverage not in printable report")
	}
	block := html[start:end]
	for _, fragment := range []string{"generic-sql-get", "generic-path-traversal", "requires configured FI canary", "R7 file-parameter evidence", "controlled canary marker observed"} {
		if !strings.Contains(block, fragment) {
			t.Fatalf("missing %q from visible workflow coverage", fragment)
		}
	}
	if strings.Contains(block, "unrelated-test") {
		t.Fatal("irrelevant workflow included in focused printable summary")
	}
}
