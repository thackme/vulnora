package assessment

import "testing"

func TestGenericWorkflowEvidenceOutcomes(t *testing.T) {
	d := t.TempDir()
	p := testReport(t, d, "generic.json", `{"target":"http://localhost/lab/","status":"completed","parameter_assessments":[{"workflow":"generic-sql-get","url":"http://localhost/lab/","parameter":"id","outcome":"observed","reason":"control difference"},{"workflow":"generic-sql-post","url":"http://localhost/lab/","parameter":"name","outcome":"skipped","reason":"approval missing"},{"workflow":"generic-sql-get","url":"http://localhost/lab/","parameter":"other","outcome":"not_observed","reason":"controls completed"}]}`)
	r, err := BuildUnifiedReport([]string{p}, "")
	if err != nil { t.Fatal(err) }
	if len(r.Confirmed) != 0 || len(r.Observations) != 2 || len(r.NegativeControls) != 1 { t.Fatalf("unexpected summary: %+v", r.Summary) }
	for _, row := range r.Matrix() {
		if row.CWE != "CWE-89" { t.Fatalf("unexpected mapping: %+v", row) }
	}
}
