package workflow

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/advisory"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/advisoryops"
	"testing"
)

func TestV092AdvisoryStrictWorkflowValidation(t *testing.T) {
	reg := DefaultRegistry()
	base := Definition{ID: "test", Name: "test", Kind: "observation", Steps: []Step{{Use: "advisory.upstream_affected", Value: "CVE-2026-109618", SaveAs: "match"}}, Result: Result{ConfirmedWhen: "match", Status: "observed"}}
	if err := base.Validate(reg); err != nil {
		t.Fatal(err)
	}
	bad := base
	bad.Kind = "vulnerability"
	if err := bad.Validate(reg); err == nil {
		t.Fatal("advisory must not claim vulnerability")
	}
	bad = base
	bad.Result.Status = "confirmed"
	if err := bad.Validate(reg); err == nil {
		t.Fatal("advisory must not confirm exploitability")
	}
	bad = base
	bad.Steps = append([]Step(nil), base.Steps...)
	bad.Steps[0].Value = "foo"
	if err := bad.Validate(reg); err == nil {
		t.Fatal("invalid CVE accepted")
	}
	bad = base
	bad.Steps = append([]Step(nil), base.Steps...)
	bad.Steps[0].Path = "./trigger.php"
	if err := bad.Validate(reg); err == nil {
		t.Fatal("HTTP path accepted in advisory workflow")
	}
	ctx := advisoryops.WithAssessments(context.Background(), []advisory.Assessment{{ID: "CVE-2026-109618", VersionStatus: "upstream_affected_range", ExposureStatus: "potential"}})
	result, err := Execute(ctx, base, reg, nil)
	if err != nil || result == nil || result.Status != "observed" {
		t.Fatalf("unexpected evidence: %+v %v", result, err)
	}
	if _, err = Execute(context.Background(), base, reg, nil); err == nil {
		t.Fatal("missing assessment context accepted")
	}
}
