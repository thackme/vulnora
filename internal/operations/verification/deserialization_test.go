package verification

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/url"
	"testing"
)

func TestDeserializationProofRejectsFalseMarkers(t *testing.T) {
	u := "http://example.test/fixture.php?data="
	mk := func(v string, status int, body string) contract.Response {
		return contract.Response{URL: u + url.QueryEscape(v), Method: "GET", Status: status, Body: body}
	}
	step := contract.Step{Input: "probe", Baseline: "scalar", ReferenceProof: "invalid", Parameter: "data", Value: "VULNORA_WAKEUP_LAB_ONLY", DenyMarker: "VULNORA_SAFE_SCALAR"}
	values := map[string]any{"probe": mk(LabObject, 200, "VULNORA_WAKEUP_LAB_ONLY"), "scalar": mk(LabScalar, 200, "VULNORA_SAFE_SCALAR"), "invalid": mk("VULNORA_MALFORMED_CONTROL", 422, "INVALID_INPUT")}
	got, err := PHPDeserializationCanary(step, values, nil, context.Background())
	if err != nil || got != true {
		t.Fatalf("positive %v %v", got, err)
	}
	values["scalar"] = mk(LabScalar, 200, "VULNORA_WAKEUP_LAB_ONLY VULNORA_SAFE_SCALAR")
	got, err = PHPDeserializationCanary(step, values, nil, context.Background())
	if err != nil || got != false {
		t.Fatalf("false marker %v %v", got, err)
	}
	values["probe"] = mk("O:4:\"Evil\":0:{}", 200, "VULNORA_WAKEUP_LAB_ONLY")
	_, err = PHPDeserializationCanary(step, values, nil, context.Background())
	if err == nil {
		t.Fatal("unexpected arbitrary object accepted")
	}
}

// Test explicitly recorded controls; invalid status/markers must not become negatives.
func TestR4ExplicitNegativeAndInconclusiveDiagnostics(t *testing.T) {
	base := "http://127.0.0.1:8080/deser-secure.php?data="
	mk := func(input string, status int, body string) contract.Response {
		return contract.Response{URL: base + url.QueryEscape(input), Method: "GET", Status: status, Body: body}
	}
	s := contract.Step{Input: "object", Baseline: "scalar", ReferenceProof: "malformed", Parameter: "data", Value: "VULNORA_WAKEUP_LAB_ONLY", DenyMarker: "VULNORA_SAFE_SCALAR"}
	values := map[string]any{
		"object":    mk(LabObject, 200, "objects rejected"),
		"scalar":    mk(LabScalar, 200, "VULNORA_SAFE_SCALAR"),
		"malformed": mk("VULNORA_MALFORMED_CONTROL", 422, "INVALID_INPUT"),
	}
	var diag contract.ValidationDiagnostic
	ctx := contract.WithValidationSink(context.Background(), func(d contract.ValidationDiagnostic) { diag = d })
	got, err := PHPDeserializationCanary(s, values, nil, ctx)
	if err != nil || got != false || diag.Outcome != "assessed_no_finding" {
		t.Fatalf("valid negative: got=%v diag=%+v err=%v", got, diag, err)
	}
	for _, tc := range []struct {
		name   string
		change func()
	}{
		{"failed malformed status", func() { values["malformed"] = mk("VULNORA_MALFORMED_CONTROL", 500, "INVALID_INPUT") }},
		{"missing scalar marker", func() { values["scalar"] = mk(LabScalar, 200, "unexpected") }},
		{"reflected marker in scalar", func() { values["scalar"] = mk(LabScalar, 200, "VULNORA_SAFE_SCALAR VULNORA_WAKEUP_LAB_ONLY") }},
		{"failed object status", func() { values["object"] = mk(LabObject, 403, "blocked") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values["object"] = mk(LabObject, 200, "objects rejected")
			values["scalar"] = mk(LabScalar, 200, "VULNORA_SAFE_SCALAR")
			values["malformed"] = mk("VULNORA_MALFORMED_CONTROL", 422, "INVALID_INPUT")
			tc.change()
			diag = contract.ValidationDiagnostic{}
			got, err := PHPDeserializationCanary(s, values, nil, ctx)
			if err != nil || got != false || diag.Outcome != "inconclusive" {
				t.Fatalf("must remain inconclusive: got=%v diag=%+v err=%v", got, diag, err)
			}
		})
	}
}
