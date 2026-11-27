package assessment

import "testing"

func TestV09931StorageEvidence(t *testing.T) {
	p := testReport(t, t.TempDir(), "storage.json", `{"target":"local PHP CLI (operator-owned)","status":"completed","assessment":"local_runtime_diagnostic","php_runtime_evidence":[{"endpoint":"local PHP CLI","sapi":"cli","reviews":[{"area":"Upload storage isolation fixture","status":"observed","evidence":"synthetic boundary matched"},{"area":"Canonical path boundary fixture","status":"inconclusive","evidence":"control failed"},{"area":"Local CLI policy: cgi.force_redirect","status":"not_assessed","evidence":"unavailable"}]}],"findings":[]}`)
	r, err := BuildUnifiedReport([]string{p}, "")
	if err != nil { t.Fatal(err) }
	if len(r.Confirmed)+len(r.Potential)+len(r.NegativeControls) != 0 { t.Fatal("policy evidence promoted") }
	want := map[string]string{"PHP runtime review: Upload storage isolation fixture":"observed", "PHP runtime review: Canonical path boundary fixture":"inconclusive", "PHP runtime review: Local CLI policy: cgi.force_redirect":"not_assessed"}
	for _, o := range r.Observations {
		if status, ok := want[o.Category]; ok {
			if o.Classification != status || o.EvidenceOrigin != "source_reported_local_cli_diagnostic" { t.Fatalf("unexpected evidence: %+v", o) }
			delete(want, o.Category)
		}
	}
	if len(want) != 0 { t.Fatalf("missing reviews: %v", want) }
}
