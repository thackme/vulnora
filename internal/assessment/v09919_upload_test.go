package assessment

import "testing"

func TestV09919UploadFixtureScope(t *testing.T) {
 const good = `{"target":"http://127.0.0.1:8080/runtime-upload-review.php","status":"completed","assessment":"local_upload_policy_fixture","php_runtime_evidence":[{"endpoint":"http://127.0.0.1:8080/runtime-upload-review.php","sapi":"built-in http server","reviews":[{"area":"Strict filename and MIME policy controls","status":"observed","evidence":"fixture controls matched"}]}],"findings":[]}`
 p := testReport(t,t.TempDir(),"upload.json",good)
 r,err := BuildUnifiedReport([]string{p},"")
 if err!=nil { t.Fatal(err) }
 if len(r.Confirmed)!=0 || len(r.Potential)!=0 || len(r.NegativeControls)!=0 || len(r.Observations)<2 || r.Observations[0].EvidenceOrigin!="source_reported_local_upload_policy_fixture" { t.Fatalf("unexpected report: %+v",r.Summary) }
 bad := testReport(t,t.TempDir(),"bad.json",`{"target":"http://example.invalid/","status":"completed","assessment":"local_upload_policy_fixture","findings":[]}`)
 if _,err=BuildUnifiedReport([]string{bad},"");err==nil {t.Fatal("accepted invalid fixture scope")}
}
