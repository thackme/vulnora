package response

import (
	"context"
	"fmt"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"strings"
)

// PolicyViolationObserved detects a policy-specific exposure candidate, not a
// confirmed access control defect. The workflow must supply an exact protected
// marker and two independently named contexts. Login/denial markers are excluded.
func PolicyViolationObserved(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	lower, err := get(s, values)
	if err != nil {
		return nil, err
	}
	authorized, ok := values[s.Baseline].(contract.Response)
	if !ok {
		return nil, fmt.Errorf("%s is not a baseline response", s.Baseline)
	}
	if s.Value == "" || s.DenyMarker == "" {
		return nil, fmt.Errorf("protected marker and deny marker required")
	}
	if lower.AuthContext == "" || authorized.AuthContext == "" || lower.AuthContext == authorized.AuthContext {
		return false, nil
	}
	if lower.Status < 200 || lower.Status >= 300 || authorized.Status < 200 || authorized.Status >= 300 {
		return false, nil
	}
	if strings.Contains(lower.Body, s.DenyMarker) || strings.Contains(authorized.Body, s.DenyMarker) {
		return false, nil
	}
	return strings.Contains(authorized.Body, s.Value) && strings.Contains(lower.Body, s.Value), nil
}
