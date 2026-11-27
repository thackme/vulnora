package response

import (
	"context"
	"fmt"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/http"
	"strings"
)

// SessionIDRotated checks an opaque session cookie changes between two responses
// from the same configured context. Cookie values are never returned.
// A change alone does not establish a secure authenticated session.
func SessionIDRotated(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	before, ok := values[s.Baseline].(contract.Response)
	if !ok {
		return nil, fmt.Errorf("rotation baseline is not an HTTP response")
	}
	after, ok := values[s.Input].(contract.Response)
	if !ok {
		return nil, fmt.Errorf("rotation input is not an HTTP response")
	}
	if s.Value == "" {
		return nil, fmt.Errorf("session cookie name required")
	}
	if before.URL == "" || before.URL != after.URL || before.AuthContext == "" || before.AuthContext == "anonymous" || before.AuthContext != after.AuthContext {
		return false, nil
	}
	if before.Status < 200 || before.Status >= 300 || after.Status < 200 || after.Status >= 300 {
		return false, nil
	}
	oldID := sessionCookieValue(before.Headers, s.Value)
	newID := sessionCookieValue(after.Headers, s.Value)
	return oldID != "" && newID != "" && oldID != newID, nil
}

func sessionCookieValue(headers http.Header, name string) string {
	for _, c := range (&http.Response{Header: headers}).Cookies() {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

// SessionReuseDenied checks the protected resource after an explicitly observed
// logout POST. The same named context is reused for the follow-up request.
// It does not prove expiration due to inactivity or absolute lifetime.
func SessionReuseDenied(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	before, ok := values[s.Baseline].(contract.Response)
	if !ok {
		return nil, fmt.Errorf("reuse baseline is not an HTTP response")
	}
	after, ok := values[s.Input].(contract.Response)
	if !ok {
		return nil, fmt.Errorf("reuse input is not an HTTP response")
	}
	logout, ok := values[s.TestedProof].(contract.Response)
	if !ok {
		return nil, fmt.Errorf("reuse logout step is not an HTTP response")
	}
	if s.Value == "" {
		return nil, fmt.Errorf("protected content marker required")
	}
	if before.URL == "" || before.URL != after.URL || before.URL != logout.URL || before.AuthContext == "" || before.AuthContext == "anonymous" || before.AuthContext != after.AuthContext || before.AuthContext != logout.AuthContext {
		return false, nil
	}
	if logout.Method != http.MethodPost || logout.Status < 200 || logout.Status >= 300 {
		return false, nil
	}
	if before.Status != http.StatusOK || !strings.Contains(before.Body, s.Value) {
		return false, nil
	}
	if strings.Contains(after.Body, s.Value) {
		return false, nil
	}
	return after.Status == http.StatusUnauthorized || after.Status == http.StatusForbidden, nil
}
