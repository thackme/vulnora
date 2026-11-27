package response

import (
	"context"
	"fmt"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"strings"
)

// AuthMarkerObserved identifies an application-defined authentication marker
// present only in a configured-context response, not in its anonymous baseline.
// This records a diagnostic observation, not a vulnerability or authorization grant.
func AuthMarkerObserved(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	probe, err := get(s, values)
	if err != nil {
		return nil, err
	}
	baseline, ok := values[s.Baseline].(contract.Response)
	if !ok {
		return nil, fmt.Errorf("%s is not a baseline response", s.Baseline)
	}
	if s.Value == "" {
		return nil, fmt.Errorf("authentication marker is required")
	}
	return probe.Status >= 200 && probe.Status < 300 && strings.Contains(probe.Body, s.Value) && !strings.Contains(baseline.Body, s.Value), nil
}

// SessionContinuityObserved checks an application-defined marker persisted in
// two successful requests in a chosen context. Identical public content could
// satisfy this check, so it never independently establishes authentication.
func SessionContinuityObserved(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	second, err := get(s, values)
	if err != nil {
		return nil, err
	}
	first, ok := values[s.Baseline].(contract.Response)
	if !ok {
		return nil, fmt.Errorf("%s is not a baseline response", s.Baseline)
	}
	if s.Value == "" {
		return nil, fmt.Errorf("session marker is required")
	}
	return first.Status >= 200 && first.Status < 300 && second.Status >= 200 && second.Status < 300 && strings.Contains(first.Body, s.Value) && strings.Contains(second.Body, s.Value), nil
}
