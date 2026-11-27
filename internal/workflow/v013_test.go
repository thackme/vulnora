package workflow

import "testing"

func TestV013NoAuthDifferenceConfirmation(t *testing.T) {
	d := Definition{ID: "unsafe", Name: "Unsafe confirmation", Steps: []Step{
		{Use: "http.request", Method: "GET", Path: "./", AuthContext: "anonymous", SaveAs: "anon"},
		{Use: "http.request", Method: "GET", Path: "./", AuthContext: "configured", SaveAs: "auth"},
		{Use: "response.auth_context_difference", Input: "auth", Baseline: "anon", SaveAs: "different"},
	}, Result: Result{ConfirmedWhen: "different", Status: "confirmed"}}
	if err := d.Validate(DefaultRegistry()); err == nil {
		t.Fatal("status difference incorrectly confirms vulnerability")
	}
	d.Result.Status = "potential"
	if err := d.Validate(DefaultRegistry()); err != nil {
		t.Fatal(err)
	}
	d.Steps[0].AuthContext = "INVALID!"
	if err := d.Validate(DefaultRegistry()); err == nil {
		t.Fatal("invalid auth context accepted")
	}
}
