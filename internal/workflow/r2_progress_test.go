package workflow

import "testing"

func TestR2ProgressFixedWorkflowValidation(t *testing.T) {
	definitions, err := Load("../../workflows", DefaultRegistry())
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, def := range definitions {
		if def.ID == "r2-session-upload-progress" {
			found = true
			if err := def.Validate(DefaultRegistry()); err != nil {
				t.Fatal(err)
			}
			def.Steps[0].Path = "http://example.org/"
			if err := def.Validate(DefaultRegistry()); err == nil {
				t.Fatal("unsafe R2 definition accepted")
			}
		}
	}
	if !found {
		t.Fatal("automatic R2 definition discovery failed")
	}
}
