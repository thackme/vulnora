package verification

import (
	"context"
	"errors"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"strings"
)

func Canary(s contract.Step, v map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	probe, oka := v[s.Input].(contract.Response)
	base, okb := v[s.Baseline].(contract.Response)
	if !oka || !okb {
		return nil, errors.New("canary verification requires two responses")
	}
	if len(s.Value) < 12 {
		return nil, errors.New("canary marker too short")
	}
	return probe.Status >= 200 && probe.Status < 300 && strings.Contains(probe.Body, s.Value) && !strings.Contains(base.Body, s.Value), nil
}
