package assessment

import "testing"

func TestV09932IdentityDataEvidence(t *testing.T) {
	p := testReport(t, t.TempDir(), "identity-data.json", `{"target":"local PHP CLI (operator-owned)","status":"completed","assessment":"local_runtime_diagnostic","php_runtime_evidence":[{"endpoint":"local PHP CLI","sapi":"cli","reviews":[{"area":"Data schema: typed positive and negative controls","status":"observed","evidence":"fixed controls matched"},{"area":"Authorization: resource ownership and typed identity","status":"inconclusive","evidence":"control failed"},{"area":"Session policy: revoked context and unknown action","status":"observed","evidence":"fixed control matched"}]}],"findings":[]}`)
	r, err := BuildUnifiedReport([]string{p}, "")
	if err != nil { t.Fatal(err) }
	if len(r.Confirmed)+len(r.Potential)+len(r.NegativeControls) != 0 { t.Fatal("synthetic policy evidence promoted") }
	want := map[string]string{"PHP runtime review: Data schema: typed positive and negative controls":"observed", "PHP runtime review: Authorization: resource ownership and typed identity":"inconclusive", "PHP runtime review: Session policy: revoked context and unknown action":"observed"}
	for _, o := range r.Observations {
		if status, ok := want[o.Category]; ok {
			if o.Classification != status || o.EvidenceOrigin != "source_reported_local_cli_diagnostic" { t.Fatalf("unexpected evidence: %+v", o) }
			delete(want, o.Category)
		}
	}
	if len(want) != 0 { t.Fatalf("missing reviews: %v", want) }
}
