package assessment

import "testing"

func TestV09918MultipartFixtureScope(t *testing.T) {
 p := testReport(t,t.TempDir(),"multipart.json",`{"target":"http://127.0.0.1:8080/runtime-multipart-review.php","status":"completed","assessment":"local_multipart_fixture","php_runtime_evidence":[{"endpoint":"http://127.0.0.1:8080/runtime-multipart-review.php","sapi":"built-in http server","reviews":[{"area":"Benign multipart and request input lifecycle","status":"observed","evidence":"fixture controls matched"}]}],"findings":[]}`)
 r,err := BuildUnifiedReport([]string{p},"")
 if err!=nil { t.Fatal(err) }
 if len(r.Confirmed)!=0 || len(r.Potential)!=0 || len(r.NegativeControls)!=0 || len(r.Observations)<2 || r.Observations[0].EvidenceOrigin!="source_reported_local_multipart_fixture" { t.Fatalf("unexpected report: %+v",r.Summary) }
}
