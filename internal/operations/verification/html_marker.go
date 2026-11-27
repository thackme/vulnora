package verification

import (
	"context"
	"errors"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"strings"
)

// HTMLMarker observes a literal marker on one successful HTML GET response.
// It never sends a request, exports a body, or asserts a vulnerability.
func HTMLMarker(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	r, ok := values[s.Input].(contract.Response)
	if !ok || r.Status != 200 || !strings.EqualFold(r.Method, "GET") || len(r.Body) > 1024*1024 || !strings.Contains(strings.ToLower(r.Headers.Get("Content-Type")), "text/html") {
		return nil, errors.New("HTML marker prerequisite requires a bounded successful HTML GET response")
	}
	if len(s.Value) < 3 || len(s.Value) > 128 || strings.ContainsAny(s.Value, "\r\n") {
		return nil, errors.New("invalid bounded HTML marker")
	}
	if strings.Contains(strings.ToLower(r.Body), "<title>login") || strings.Contains(strings.ToLower(r.Body), "name=\"password\"") {
		return nil, errors.New("possible login page during HTML prerequisite verification")
	}
	return strings.Contains(r.Body, s.Value), nil
}
