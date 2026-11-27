package assessment

import "testing"

func TestV09920LocalPathPolicyEvidence(t *testing.T) {
	p := testReport(t, t.TempDir(), "path-policy.json", `{"target":"local PHP CLI (operator-owned)","status":"completed","assessment":"local_runtime_diagnostic","php_runtime_evidence":[{"endpoint":"local PHP CLI","sapi":"cli","reviews":[{"area":"Path traversal: canonical directory boundary","status":"observed","evidence":"Inside path accepted=true; sibling path rejected=true"},{"area":"File inclusion: fixed identifier allowlist","status":"inconclusive","evidence":"control failed"}]}],"findings":[]}`)
	r, err := BuildUnifiedReport([]string{p}, "")
	if err != nil { t.Fatal(err) }
	if len(r.Confirmed) != 0 || len(r.Potential) != 0 || len(r.NegativeControls) != 0 { t.Fatal("policy observations promoted to findings or negative controls") }
	want := map[string]string{"PHP runtime review: Path traversal: canonical directory boundary":"observed", "PHP runtime review: File inclusion: fixed identifier allowlist":"inconclusive"}
	for _, o := range r.Observations {
		if status, ok := want[o.Category]; ok {
			if o.Classification != status || o.EvidenceOrigin != "source_reported_local_cli_diagnostic" { t.Fatalf("unexpected evidence: %+v", o) }
			delete(want, o.Category)
		}
	}
	if len(want) != 0 { t.Fatalf("missing reviews: %v", want) }
}
