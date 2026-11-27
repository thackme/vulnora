package assessment

import "testing"

func TestV09912UploadMetadataReview(t *testing.T) {
	p := testReport(t,t.TempDir(),"upload.json",`{"target":"http://localhost/","status":"completed","forms":[{"action":"http://localhost/upload","method":"POST","enctype":"multipart/form-data","controls":[{"name":"file","type":"file"},{"name":"file","type":"file"},{"name":"disabled","type":"file","disabled":true}]},{"action":"http://localhost/other","method":"GET","controls":[{"name":"attachment","type":"file"}]}]}`)
	r,err := BuildUnifiedReport([]string{p},"")
	if err != nil { t.Fatal(err) }
	if len(r.Confirmed)!=0 || len(r.Potential)!=0 || len(r.NegativeControls)!=0 {t.Fatalf("metadata promoted: %+v",r.Summary)}
	count := 0
	for _, row := range r.Matrix() {
		if row.Category != "Upload form metadata review" { continue }; count++
		if row.RiskLevel != "not_rated" || row.Exploitability != "not_established" {t.Fatal("metadata promoted")}
		if row.Parameter == "file" && row.Classification != "observed" {t.Fatal("missing observed form")}
		if row.Parameter == "attachment" && row.Classification != "inconclusive" {t.Fatal("missing incomplete form")}
	}
	if count != 2 {t.Fatalf("expected two distinct upload reviews, got %d",count)}
}
