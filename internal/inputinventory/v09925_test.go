package inputinventory

import "testing"

func TestV09925AmbiguousWorkflowKeys(t *testing.T) {
	for _, input := range []string{
		`{"version":1,"version":2}`,
		`{"version":1,"Version":2}`,
		`{"steps":[{"id":"one","ID":"two"}]}`,
		"version: 1\nVersion: 2\nsteps:\n  - id: one\n",
	} {
		if _, err := ParseReviewedWorkflow([]byte(input)); err == nil {
			t.Fatalf("accepted ambiguous input: %s", input)
		}
	}
	plan, err := ParseReviewedWorkflow([]byte(`{"version":1,"steps":[{"id":"one"},{"id":"two","depends_on":"one"}]}`))
	if err != nil || len(plan.Steps) != 2 || plan.Steps[1].DependsOn != "one" {
		t.Fatalf("dependency parsing failed: %+v %v", plan, err)
	}
}
