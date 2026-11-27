package assessment

import (
    "strings"
    "testing"
)

func TestV0997LegacyUploadAndPolicyOutcomes(t *testing.T) {
    d := t.TempDir()
    upload := testReport(t, d, "php-upload-secure.json", `{"target":"http://localhost/","status":"completed","findings":[{"name":"PHP disclosure","status":"potential"}]}`)
    policy := testReport(t,d,"policy.json",`{"target":"http://localhost/","status":"completed","observations":[{"name":"Policy","status":"observed","evidence":"matched","evidence_records":[{"operation":"response.policy_outcome_is","policy_outcome":"violation_candidate","expected_access":"deny"}]}]}`)
    r,err:=BuildUnifiedReport([]string{upload,policy},"")
    if err!=nil {t.Fatal(err)}
    if len(r.Confirmed)!=0 || len(r.NegativeControls)!=0 || len(r.Observations)!=2 {t.Fatalf("unexpected summary %+v",r.Summary)}
    if r.Observations[0].Classification!="inconclusive" || !strings.Contains(r.Observations[1].Evidence,"violation_candidate") {t.Fatalf("missing source evidence: %+v",r.Observations)}
}
