package contract

import (
	"encoding/json"
	"testing"
)

func TestP268SQLGETDiagnosticSerialization(t *testing.T) {
	input := SQLGETDiagnostics{
		Outcome:                       "not_observed",
		BaselineStable:                true,
		TrueControlsRepeatable:        true,
		FalseControlsRepeatable:       true,
		TruePreservesBaseline:         false,
		FalseDiffersFromBaseline:      true,
		RepeatableTrueFalseDifference: true,
		DifferentialObserved:          false,
	}

	data, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}

	var output struct {
		TruePreservesBaseline         bool `json:"true_preserves_baseline"`
		FalseDiffersFromBaseline      bool `json:"false_differs_from_baseline"`
		RepeatableTrueFalseDifference bool `json:"repeatable_true_false_difference"`
		DifferentialObserved          bool `json:"differential_observed"`
	}

	if err := json.Unmarshal(data, &output); err != nil {
		t.Fatal(err)
	}

	if output.TruePreservesBaseline ||
		!output.FalseDiffersFromBaseline ||
		!output.RepeatableTrueFalseDifference ||
		output.DifferentialObserved {
		t.Fatalf("diagnostic fields changed: %+v", output)
	}
}
