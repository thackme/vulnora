package assessment

import "testing"

func TestV09917LocalDiagnostic(t *testing.T) {
	p := testReport(t,t.TempDir(),"local.json",`{"target":"local PHP CLI (operator-owned)","status":"completed","assessment":"local_runtime_diagnostic","php_runtime_evidence":[{"endpoint":"local PHP CLI","sapi":"cli","reviews":[{"area":"Local bounded allocation diagnostic","status":"observed","evidence":"ordinary allocation"}]}],"findings":[]}`)
	r,err := BuildUnifiedReport([]string{p},"")
	if err != nil { t.Fatal(err) }
	if len(r.Confirmed)!=0 || len(r.Potential)!=0 || len(r.NegativeControls)!=0 { t.Fatal("diagnostic promoted to vulnerability or negative control") }
	if len(r.Observations)<2 || r.Observations[0].EvidenceOrigin!="source_reported_local_cli_diagnostic" { t.Fatalf("unexpected observations: %+v",r.Observations) }
}
