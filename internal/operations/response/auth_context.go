package response

import (
	"context"
	"fmt"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

// AuthContextDifference records only that two explicitly captured HTTP responses differ.
// It is NOT proof of privilege escalation or an authorization bypass.
func AuthContextDifference(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	probe, err := get(s, values)
	if err != nil {
		return nil, err
	}
	baseline, ok := values[s.Baseline].(contract.Response)
	if !ok {
		return nil, fmt.Errorf("%s is not a baseline response", s.Baseline)
	}
	return baseline.Status != probe.Status || baseline.Body != probe.Body, nil
}
