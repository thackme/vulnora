package workflow

import (
	"testing"
)

func TestV093SQLWorkflowCannotBeRewrittenToConfirmOrPost(t *testing.T) {
	base := Definition{ID: "generic-sql-get", Name: "SQL diagnostic", Kind: "observation", ForEach: "get_parameter", Steps: []Step{
		{Use: "http.get", Path: "@candidate", SaveAs: "baseline"},
		{Use: "verify.sql_boolean_get", Input: "baseline", Parameter: "@parameter", SaveAs: "proof"},
	}, Result: Result{ConfirmedWhen: "proof", Status: "observed"}}
	reg := DefaultRegistry()
	if err := base.Validate(reg); err != nil {
		t.Fatalf("valid generic SQL rejected: %v", err)
	}
	variants := []func(*Definition){
		func(d *Definition) { d.Kind = "vulnerability"; d.Result.Status = "confirmed" },
		func(d *Definition) { d.Steps[0].Path = "http://unapproved.test/path" },
		func(d *Definition) { d.Steps[0].Use = "http.request"; d.Steps[0].Method = "POST" },
		func(d *Definition) { d.Steps[1].Parameter = "password" },
		func(d *Definition) {
			d.Steps = append(d.Steps, Step{Use: "http.get", Path: "./unsafe", SaveAs: "extra"})
		},
	}
	for i, change := range variants {
		d := base
		d.Steps = append([]Step(nil), base.Steps...)
		change(&d)
		if err := d.Validate(reg); err == nil {
			t.Fatalf("unsafe variant %d accepted", i)
		}
	}
}
