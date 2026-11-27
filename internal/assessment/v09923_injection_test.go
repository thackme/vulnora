package assessment

import "testing"

func TestV09923InjectionNegativeEvidence(t *testing.T) {
	p := testReport(t,t.TempDir(),"injection.json",`{"target":"http://localhost/","status":"completed","parameter_assessments":[{"workflow":"generic-sql-get","url":"http://localhost/","parameter":"id","outcome":"not_observed"},{"workflow":"generic-sql-post","url":"http://localhost/","parameter":"name","outcome":"not_observed","reason":"controls completed"},{"workflow":"php-controlled-command-secure","url":"http://localhost/command-secure.php","outcome":"not_observed","reason":"controls matched"}]}`)
	r,err := BuildUnifiedReport([]string{p},"")
	if err != nil { t.Fatal(err) }
	if len(r.NegativeControls)!=1 || len(r.Observations)!=2 || len(r.Confirmed)!=0 { t.Fatalf("unexpected summary: %+v",r.Summary) }
	for _,o := range r.Observations { if o.Classification!="inconclusive" {t.Fatalf("unexpected classification: %+v",o)} }
}
