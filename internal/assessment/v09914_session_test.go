package assessment

import (
	"testing"
	"strings"
)

func TestV09914SessionReview(t *testing.T) {
	p := testReport(t,t.TempDir(),"timeout.json",`{"target":"http://localhost/","status":"completed","observations":[{"name":"Timeout","status":"observed","evidence_records":[{"operation":"response.session_timeout_outcome","timeout_mode":"idle","timeout_outcome":"secure","timeout_reason":"server_denied_after_policy_interval","policy_seconds":2,"elapsed_seconds":2.1,"baseline_status":200,"http_status":401}]}]}`)
	r,err := BuildUnifiedReport([]string{p},"")
	if err != nil {t.Fatal(err)}
	if len(r.Observations)!=1 || len(r.Confirmed)!=0 || len(r.NegativeControls)!=0 || !strings.Contains(r.Observations[0].Evidence,"outcome=secure") {t.Fatalf("unexpected report: %+v",r.Summary)}
	if _,ok := sessionTimeoutReview("absolute","secure","server_denied_after_policy_interval",4,4.1,200,401,0,0); ok {t.Fatal("missing activity accepted")}
	if _,ok := sessionTimeoutReview("idle","secure","server_denied_after_policy_interval",2,1,200,401,0,0); ok {t.Fatal("short interval accepted")}
}

func TestV09914LegacyDeserialization(t *testing.T) {
	p := testReport(t,t.TempDir(),"deser-secure-v086.json",`{"target":"http://localhost/","status":"completed"}`)
	r,err := BuildUnifiedReport([]string{p},"")
	if err != nil {t.Fatal(err)}
	if len(r.NegativeControls)!=0 || len(r.Observations)!=1 || r.Observations[0].Classification!="inconclusive" {t.Fatalf("unexpected report: %+v",r.Summary)}
}
