package workflow

import "testing"

func TestSessionWorkflowIsObservationOnly(t *testing.T) {
	reg := DefaultRegistry()
	for _, name := range []string{"response.session_cookie_issued", "response.session_invalidation_observed"} {
		if reg[name] == nil {
			t.Errorf("missing %s", name)
		}
	}
	for _, use := range []string{"response.session_cookie_issued", "response.session_invalidation_observed"} {
		steps := []Step{{Use: "http.request", Path: "./protected", Method: "GET", SaveAs: "first"},
			{Use: "http.request", Path: "./protected", Method: "GET", SaveAs: "last"}}
		last := Step{Use: use, Input: "last", Baseline: "first", Value: "test", SaveAs: "decision"}
		steps = append(steps, last)
		definition := Definition{ID: "unsafe-confirm", Name: "Unsafe", Kind: "vulnerability", VulnerabilityID: "auth.test", Steps: steps, Result: Result{ConfirmedWhen: "decision", Status: "confirmed"}}
		if err := definition.Validate(reg); err == nil {
			t.Errorf("%s must not confirm auth vulnerabilities", use)
		}
	}
}
