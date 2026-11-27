package verification

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"testing"
)

func TestSQLSemanticControls(t *testing.T) {
	step := contract.Step{ReferenceProof: "known", Input: "truth", Baseline: "false", TestedProof: "absent", Parameter: "item", Value: `First name: ([^<]+)<br>\s*Surname: ([^<]+)`}
	mk := func(param, body string) contract.Response {
		return contract.Response{URL: "http://127.0.0.1/records/?item=" + param, Method: "GET", Status: 200, Body: body}
	}
	positive := "First name: Alice<br>Surname: Smith"
	values := map[string]any{"known": mk("1", positive), "truth": mk("1%20AND%201%3D1", positive), "false": mk("1%20AND%201%3D2", "No rows"), "absent": mk("99999", "No rows")}
	val, err := SQLSemanticControls(step, values, nil, context.Background())
	if err != nil {
		t.Fatal(err)
	}
	proof := val.(contract.SemanticSQLProof)
	if !proof.Observed || len(proof.Counts) != 4 || proof.Counts[0] != 1 || proof.Counts[2] != 0 {
		t.Fatalf("unexpected proof: %+v", proof)
	}
	// Ordinary reflection is not sufficient to establish the boolean relationship.
	values["false"] = mk("1%20AND%201%3D2", positive)
	val, err = SQLSemanticControls(step, values, nil, context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if val.(contract.SemanticSQLProof).Observed {
		t.Fatal("false predicate returned record yet accepted")
	}
	values["false"] = mk("1%20AND%201%3D2", "<title>Login</title>")
	if _, err = SQLSemanticControls(step, values, nil, context.Background()); err == nil {
		t.Fatal("login page must reject")
	}
	values["false"] = mk("1%20AND%201%3D2", "No rows")
	values["absent"] = contract.Response{URL: "http://outside.example/records/?item=99999", Method: "GET", Status: 200, Body: "No rows"}
	if _, err = SQLSemanticControls(step, values, nil, context.Background()); err == nil {
		t.Fatal("cross endpoint must reject")
	}
}
