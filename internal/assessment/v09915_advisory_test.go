package assessment

import (
	"testing"
	"strings"
)

func TestV09915AdvisoryProvenance(t *testing.T) {
	p:=testReport(t,t.TempDir(),"runtime.json",`{"target":"http://localhost/","status":"completed","advisory_catalog":{"curated_count":2,"discovered_count":20,"freshness":"recent"},"advisory_assessments":[{"id":"CVE-example","category":"php_advisory_review","version_status":"unknown","exposure_status":"not_assessed","confidence":"low","conditions_unverified":["vendor patch"],"references":["https://example.invalid"]}]}`)
	r,err:=BuildUnifiedReport([]string{p},"")
	if err!=nil {t.Fatal(err)}
	if len(r.Confirmed)!=0 || len(r.Potential)!=0 || len(r.NegativeControls)!=0 {t.Fatalf("promoted advisory: %+v",r.Summary)}
	for _,row:=range r.Matrix(){ if row.Category=="PHP advisory CVE-example" && strings.Contains(row.Evidence,"source confidence=low") && strings.Contains(row.Limitations,"vendor patch") && row.RiskLevel=="not_rated" {return} }
	t.Fatal("missing advisory evidence")
}
