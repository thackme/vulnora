package assessment

import "testing"

func TestV09921DataPolicyEvidence(t *testing.T) {
	p := testReport(t, t.TempDir(), "data-policy.json", `{"target":"local PHP CLI (operator-owned)","status":"completed","assessment":"local_runtime_diagnostic","php_runtime_evidence":[{"endpoint":"local PHP CLI","sapi":"cli","reviews":[{"area":"Loose comparison: fixed type controls","status":"observed","evidence":"fixed controls matched"},{"area":"Deserialization: fixed data roundtrip","status":"observed","evidence":"roundtrip matched"},{"area":"Deserialization: object class restriction","status":"inconclusive","evidence":"control failed"}]}],"findings":[]}`)
	r, err := BuildUnifiedReport([]string{p}, "")
	if err != nil { t.Fatal(err) }
	if len(r.Confirmed)+len(r.Potential)+len(r.NegativeControls) != 0 { t.Fatal("local controls promoted beyond their scope") }
	want := map[string]string{"PHP runtime review: Loose comparison: fixed type controls":"observed", "PHP runtime review: Deserialization: fixed data roundtrip":"observed", "PHP runtime review: Deserialization: object class restriction":"inconclusive"}
	for _, o := range r.Observations {
		if status, ok := want[o.Category]; ok {
			if o.Classification != status || o.EvidenceOrigin != "source_reported_local_cli_diagnostic" { t.Fatalf("unexpected evidence: %+v", o) }
			delete(want, o.Category)
		}
	}
	if len(want) != 0 { t.Fatalf("missing reviews: %v", want) }
}
