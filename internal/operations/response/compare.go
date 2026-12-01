package response

import (
	"context"
	"errors"
	"github.com/thackme/vulnora/internal/operations/contract"
)

func Compare(s contract.Step, v map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	a, oka := v[s.Input].(contract.Response)
	b, okb := v[s.Baseline].(contract.Response)
	if !oka || !okb {
		return nil, errors.New("comparison requires two responses")
	}
	return a.Body != b.Body || a.Status != b.Status, nil
}
