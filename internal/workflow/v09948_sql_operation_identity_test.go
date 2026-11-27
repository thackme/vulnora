package workflow

import "testing"

func TestV09948BoundedSQLGETNotPinnedToWorkflowID(t *testing.T) {
	d := Definition{ID: "new-sql-observer", Name: "New SQL observation", Kind: "observation", ForEach: "get_parameter", CandidateParameters: "reference", Steps: []Step{
		{Use: "http.get", Path: "@candidate", SaveAs: "baseline"},
		{Use: "verify.sql_boolean_get", Input: "baseline", Parameter: "@parameter", SaveAs: "proof"},
	}, Result: Result{ConfirmedWhen: "proof", Status: "observed"}}
	if err := d.Validate(DefaultRegistry()); err != nil {
		t.Fatalf("safe new definition rejected: %v", err)
	}
	if !d.IsBoundedSQLGET() {
		t.Fatal("safe SQL operation not recognized")
	}
	d.Result.Status = "confirmed"
	if err := d.Validate(DefaultRegistry()); err == nil {
		t.Fatal("new ID bypassed observation-only guard")
	}
	d.Result.Status = "observed"
	d.Steps = append(d.Steps, Step{Use: "http.get", Path: "./extra", SaveAs: "extra"})
	if err := d.Validate(DefaultRegistry()); err == nil {
		t.Fatal("new ID bypassed two-step bound")
	}
}
