package workflow

import "testing"

func TestV016NoConfirmedAuthorizationBySingleObservation(t *testing.T) {
	d := Definition{ID: "policy", Name: "policy", Kind: "vulnerability", Steps: []Step{
		{Use: "http.request", SaveAs: "a", Method: "GET", Path: "./resource", AuthContext: "analyst"},
		{Use: "http.request", SaveAs: "b", Method: "GET", Path: "./resource", AuthContext: "viewer"},
		{Use: "response.policy_violation_observed", Input: "b", Baseline: "a", Value: "protected-marker", DenyMarker: "login", SaveAs: "test"},
	}, Result: Result{ConfirmedWhen: "test", Status: "confirmed"}}
	if err := d.Validate(DefaultRegistry()); err == nil {
		t.Fatal("policy observation must not independently confirm vulnerability")
	}
	d.Kind = "observation"
	d.Result.Status = "observed"
	if err := d.Validate(DefaultRegistry()); err != nil {
		t.Fatal(err)
	}
	d.Steps[2].DenyMarker = ""
	if err := d.Validate(DefaultRegistry()); err == nil {
		t.Fatal("missing denial marker accepted")
	}
}
