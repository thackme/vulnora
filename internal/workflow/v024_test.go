package workflow

import (
	"strings"
	"testing"
)

func TestReflectionCannotConfirmVulnerability(t *testing.T) {
	d := Definition{ID: "reflection-bad", Name: "bad", Steps: []Step{
		{Use: "http.get", Path: "./reflection.php", SaveAs: "baseline"},
		{Use: "http.get", Path: "./reflection.php", SaveAs: "probe"},
		{Use: "response.reflection_new", Input: "probe", Baseline: "baseline", Value: "VULNORA_TEST_MARKER", SaveAs: "check"},
	}, Result: Result{ConfirmedWhen: "check", Status: "confirmed"}}
	if err := d.Validate(DefaultRegistry()); err == nil || !strings.Contains(err.Error(), "reflection") {
		t.Fatalf("expected reflection guard, got %v", err)
	}
	d.Kind = "observation"
	d.Result.Status = "observed"
	if err := d.Validate(DefaultRegistry()); err != nil {
		t.Fatal(err)
	}
}
