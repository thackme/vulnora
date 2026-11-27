package workflow

import (
	"strings"
	"testing"
)

func TestV021SessionOperationsCannotConfirmVulnerability(t *testing.T) {
	for _, op := range []string{"response.session_id_rotated", "response.session_reuse_denied"} {
		steps := []Step{
			{Use: "http.get", Path: "./", SaveAs: "before"},
			{Use: "http.get", Path: "./", SaveAs: "after"},
		}
		st := Step{Use: op, Input: "after", Baseline: "before", Value: "PHPSESSID", SaveAs: "passed"}
		if op == "response.session_reuse_denied" {
			steps = append(steps, Step{Use: "http.get", Path: "./", SaveAs: "logout"})
			st.TestedProof = "logout"
		}
		steps = append(steps, st)
		def := Definition{ID: "diagnostic", Name: "diagnostic", Severity: "info", Steps: steps, Result: Result{ConfirmedWhen: "passed", Status: "confirmed"}}
		err := def.Validate(DefaultRegistry())
		if err == nil || !strings.Contains(err.Error(), "cannot independently confirm") {
			t.Errorf("%s did not reject confirmation: %v", op, err)
		}
		def.Kind = "observation"
		def.Result.Status = "observed"
		if err := def.Validate(DefaultRegistry()); err != nil {
			t.Errorf("%s valid observation rejected: %v", op, err)
		}
	}
}
