package workflow

import "testing"

// An approved R3 application form is represented by a fixed one-step
// observation workflow. No arbitrary URL, payload or executable content may
// be provided by workflow fields.
func TestR3ApplicationDefinitionValidation(t *testing.T) {
	definition := func() Definition {
		return Definition{
			ID:       "r3-application-upload",
			Name:     "R3 authorized real-application multipart upload assessment",
			Kind:     "observation",
			ForEach:  "form_surface",
			Severity: "info",
			Steps:    []Step{{Use: "verify.r3_application_upload", SaveAs: "r3_application_result"}},
			Result:   Result{ConfirmedWhen: "r3_application_result", Status: "observed"},
		}
	}
	if err := definition().Validate(DefaultRegistry()); err != nil {
		t.Fatalf("fixed R3 application definition rejected: %v", err)
	}
	tests := []struct {
		name   string
		mutate func(*Definition)
	}{
		{"wrong_id", func(d *Definition) { d.ID = "unknown-r3" }},
		{"not_form_surface", func(d *Definition) { d.ForEach = "" }},
		{"vulnerability_claim", func(d *Definition) { d.Kind = "vulnerability"; d.Result.Status = "confirmed" }},
		{"inject_path", func(d *Definition) { d.Steps[0].Path = "/arbitrary.php" }},
		{"inject_method", func(d *Definition) { d.Steps[0].Method = "POST" }},
		{"inject_body", func(d *Definition) { d.Steps[0].Body = "user-controlled" }},
		{"inject_marker", func(d *Definition) { d.Steps[0].Value = "arbitrary" }},
		{"inject_parameter", func(d *Definition) { d.Steps[0].Parameter = "file" }},
		{"extra_step", func(d *Definition) {
			d.Steps = append(d.Steps, Step{Use: "verify.r3_application_upload", SaveAs: "second"})
		}},
		{"unmatched_outcome", func(d *Definition) { d.Result.ConfirmedWhen = "other" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := definition()
			tt.mutate(&d)
			if err := d.Validate(DefaultRegistry()); err == nil {
				t.Fatalf("invalid R3 workflow %s was accepted", tt.name)
			}
		})
	}
}
