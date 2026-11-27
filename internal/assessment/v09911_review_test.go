package assessment

import "testing"

func TestV09911RuntimeReviewAggregation(t *testing.T) {
	p := testReport(t,t.TempDir(),"runtime.json",`{"target":"http://localhost/","status":"completed","php_runtime_evidence":[{"endpoint":"http://localhost/phpinfo.php","sapi":"built-in http server","reviews":[{"area":"Memory policy","status":"observed","evidence":"configuration disclosure","limitations":"memory safety not assessed","remediation":"review limits"}]}]}`)
	r,err := BuildUnifiedReport([]string{p},"")
	if err!=nil {t.Fatal(err)}
	if len(r.Confirmed)!=0 || len(r.Potential)!=0 || len(r.Observations)!=3 {t.Fatalf("unexpected summary: %+v",r.Summary)}
	if r.Observations[1].Exploitability!="not_established" || r.Matrix()[1].RiskLevel!="not_rated" {t.Fatal("runtime review promoted to finding")}
}
