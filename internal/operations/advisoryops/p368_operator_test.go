package advisoryops

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/advisory"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"testing"
)

func TestP368AdvisoryApplicabilityNotExploitability(t *testing.T) {
	reg := contract.Registry{}
	Register(reg)
	op := reg["advisory.upstream_affected"]
	step := contract.Step{Value: "CVE-2026-109618"}
	if _, err := op(step, nil, nil, context.Background()); err == nil {
		t.Fatal("missing assessments accepted")
	}
	for _, tc := range []struct {
		version, exposure string
		want              bool
	}{
		{"upstream_affected_range", "potential", true},
		{"upstream_affected_range", "not_demonstrated", false},
		{"upstream_fixed_range", "potential", false},
		{"unknown", "not_assessed", false},
	} {
		ctx := WithAssessments(context.Background(), []advisory.Assessment{{ID: step.Value, VersionStatus: tc.version, ExposureStatus: tc.exposure}})
		got, err := op(step, nil, nil, ctx)
		if err != nil || got != tc.want {
			t.Fatalf("%s/%s got=%v err=%v want=%v", tc.version, tc.exposure, got, err, tc.want)
		}
	}
	if _, err := op(contract.Step{Value: "CVE-0000-0000"}, nil, nil, WithAssessments(context.Background(), []advisory.Assessment{{ID: step.Value}})); err == nil {
		t.Fatal("unknown advisory accepted")
	}
}
