package response

import (
	"context"
	"fmt"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"strings"
)

// RoleMarkerExclusive is a diagnostic comparison of an application-defined role marker.
// It never proves that the server correctly binds a session to an identity or role.
func RoleMarkerExclusive(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	candidate, err := get(s, values)
	if err != nil {
		return nil, err
	}
	baseline, ok := values[s.Baseline].(contract.Response)
	if !ok {
		return nil, fmt.Errorf("%s is not a baseline response", s.Baseline)
	}
	if candidate.AuthContext == "" || baseline.AuthContext == "" || candidate.AuthContext == baseline.AuthContext {
		return false, nil
	}
	if s.Value == "" {
		return nil, fmt.Errorf("role marker required")
	}
	return candidate.Status >= 200 && candidate.Status < 300 && strings.Contains(candidate.Body, s.Value) && !strings.Contains(baseline.Body, s.Value), nil
}
