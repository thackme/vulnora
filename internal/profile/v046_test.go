package profile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/YOUR_USERNAME/php-assessment/internal/scanner"
)

func TestV046CanonicalParameterCoverageDeduplicatesURLAndForm(t *testing.T) {
	p := Loaded{Manifest: Manifest{Checks: []Check{{WorkflowID: "mapped-approved-fi-canary"}, {WorkflowID: "mapped-approved-sql-boolean"}}}}
	r := scanner.Report{ParameterAssessments: []scanner.ParameterAssessment{
		{Workflow: "mapped-approved-fi-canary", Method: "GET", URL: "http://127.0.0.1:8080/verification/fi/", Parameter: "page", Outcome: "not_observed"},
		{Workflow: "mapped-approved-fi-canary", Method: "GET", URL: "http://127.0.0.1:8080/verification/fi/?page=default.php", Parameter: "page", Outcome: "confirmed"},
		{Workflow: "mapped-approved-sql-boolean", Method: "GET", URL: "http://127.0.0.1:8080/verification/sql.php?item=1", Parameter: "item", Outcome: "inconclusive", Reason: "runtime prerequisite unavailable"},
		{Workflow: "mapped-approved-sql-boolean", Method: "GET", URL: "http://127.0.0.1:8080/verification/sql.php", Parameter: "item", Outcome: "not_observed"},
	}}
	got := p.ParameterCoverage(r)
	if len(got) != 2 {
		t.Fatalf("duplicate coverage: %+v", got)
	}
	if got[0].URL != "http://127.0.0.1:8080/verification/fi/" || got[0].Outcome != "confirmed" {
		t.Fatalf("wrong FI coverage: %+v", got[0])
	}
	if got[1].URL != "http://127.0.0.1:8080/verification/sql.php" || got[1].Outcome != "inconclusive" {
		t.Fatalf("inconclusive lost: %+v", got[1])
	}
}

func TestV046BindingDiagnosticsNoPayload(t *testing.T) {
	p := Loaded{Manifest: Manifest{Checks: []Check{{WorkflowID: "one", Mode: "active", Discovery: &Discovery{PathSuffix: "/approved/fi/", Parameter: "document"}}}}}
	r := scanner.Report{SkippedWorkflows: []scanner.WorkflowSkip{{ID: "one", Reason: "not_applicable: no discovered in-scope GET parameter matches profile criteria"}}}
	d := p.BindingDiagnostics(r)
	if len(d) != 1 || d[0].Outcome != "not_applicable" || d[0].Parameter != "document" || strings.Contains(d[0].Reason, "VULNORA_SECRET") {
		t.Fatalf("bad diagnostics %+v", d)
	}
}

func TestV046RejectUnsafePortableBindingBeforeScan(t *testing.T) {
	base, err := os.ReadFile("../../profiles/php-lab-portable-binding-example.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"page%0dInjected", "x=y", "../../secret", "a.b"} {
		replacement := strings.Replace(string(base), `"parameter": "page"`, `"parameter": "`+name+`"`, 1)
		dir, err := filepath.Abs("../../profiles")
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, ".v046-unsafe-profile.json")
		if err := os.WriteFile(path, []byte(replacement), 0600); err != nil {
			t.Fatal(err)
		}
		_, err = Load(path)
		os.Remove(path)
		if err == nil {
			t.Errorf("unsafe binding accepted: %q", name)
		}
	}
}
