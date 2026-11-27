package assessment

import "testing"

func TestV09922SessionPolicyEvidence(t *testing.T) {
	p := testReport(t, t.TempDir(), "session-policy.json", `{"target":"local PHP CLI (operator-owned)","status":"completed","assessment":"local_runtime_diagnostic","php_runtime_evidence":[{"endpoint":"local PHP CLI","sapi":"cli","reviews":[{"area":"Session rotation control","status":"observed","evidence":"fixture matched"},{"area":"Administrative authorization: fixed role policy","status":"inconclusive","evidence":"control failed"}]}],"findings":[]}`)
	r, err := BuildUnifiedReport([]string{p}, "")
	if err != nil { t.Fatal(err) }
	if len(r.Confirmed)+len(r.Potential)+len(r.NegativeControls)!=0 { t.Fatal("local controls promoted beyond their scope") }
	want := map[string]string{"PHP runtime review: Session rotation control":"observed", "PHP runtime review: Administrative authorization: fixed role policy":"inconclusive"}
	for _, o := range r.Observations {
		if status, ok := want[o.Category]; ok {
			if o.Classification != status || o.EvidenceOrigin != "source_reported_local_cli_diagnostic" { t.Fatalf("unexpected evidence: %+v", o) }
			delete(want,o.Category)
		}
	}
	if len(want)!=0 { t.Fatalf("missing reviews: %v",want) }
}
