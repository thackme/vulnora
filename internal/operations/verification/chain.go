package verification

import (
	"context"
	"errors"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

func ChainDependency(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	token, ok := values[s.Input].(contract.ChainToken)
	if !ok {
		return nil, errors.New("chain first-stage proof missing")
	}
	sql, ok := values[s.Baseline].(bool)
	if !ok {
		return nil, errors.New("chain second-stage proof missing")
	}
	if !token.Verified {
		return contract.ChainProof{Reason: "file_read_not_verified"}, nil
	}
	if !sql {
		return contract.ChainProof{StageOneVerified: true, Reason: "sql_injection_not_verified"}, nil
	}
	return contract.ChainProof{StageOneVerified: true, StageTwoVerified: true, Verified: true}, nil
}
