package assessment

import "testing"

func TestSourceObservationPreservedWithoutPromotion(t *testing.T) {
	p := testReport(t, t.TempDir(), "session.json", `{"target":"http://localhost/","status":"completed","observations":[{"rule_id":"rotation","name":"Session rotation","status":"observed","url":"http://localhost/session","evidence":"rotation observed"}]}`)
	r, err := BuildUnifiedReport([]string{p}, "")
	if err != nil { t.Fatal(err) }
	if len(r.Observations) != 1 || len(r.Confirmed) != 0 || len(r.NegativeControls) != 0 { t.Fatalf("unexpected summary: %+v", r.Summary) }
	if r.Matrix()[0].RiskReview != "not_rated" || r.Observations[0].Exploitability != "not_established" { t.Fatal("observation promoted") }
}
