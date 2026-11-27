package verification

import (
	"context"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"testing"
)

func TestChainDependencyProvenance(t *testing.T) {
	step := contract.Step{Input: "leak", Baseline: "sql"}
	cases := []struct {
		token, sql         bool
		stageOne, stageTwo bool
		reason             string
	}{
		{true, true, true, true, ""}, {true, false, true, false, "sql_injection_not_verified"}, {false, false, false, false, "file_read_not_verified"},
	}
	for _, c := range cases {
		got, err := ChainDependency(step, map[string]any{"leak": contract.ChainToken{Verified: c.token}, "sql": c.sql}, nil, context.Background())
		if err != nil {
			t.Fatal(err)
		}
		p := got.(contract.ChainProof)
		if p.StageOneVerified != c.stageOne || p.StageTwoVerified != c.stageTwo || p.Reason != c.reason || p.Verified != (c.stageOne && c.stageTwo) {
			t.Fatalf("incorrect proof %+v", p)
		}
	}
}
