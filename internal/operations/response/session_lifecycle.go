package response

import (
	"context"
	"fmt"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/http"
	"strings"
)

// SessionCookieIssued checks that the server issued a nonempty cookie with
// HttpOnly and SameSite, without exporting the cookie name's value. This is
// issuance evidence, NOT evidence that any user was authenticated.
func SessionCookieIssued(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	r, ok := values[s.Input].(contract.Response)
	if !ok {
		return nil, fmt.Errorf("session issuance input is not an HTTP response")
	}
	if s.Value == "" {
		return nil, fmt.Errorf("session cookie name required")
	}
	if r.Status < 200 || r.Status >= 300 {
		return false, nil
	}
	for _, set := range r.Headers.Values("Set-Cookie") {
		cookie := (&http.Response{Header: http.Header{"Set-Cookie": {set}}}).Cookies()
		if len(cookie) != 1 {
			continue
		}
		c := cookie[0]
		if c.Name != s.Value || c.Value == "" || !c.HttpOnly {
			continue
		}
		if c.SameSite != http.SameSiteLaxMode && c.SameSite != http.SameSiteStrictMode && c.SameSite != http.SameSiteNoneMode {
			continue
		}
		// Secure is required when issuing cookies over HTTPS. For local HTTP
		// fixtures, the absence of Secure does not imply production safety.
		if strings.HasPrefix(strings.ToLower(r.URL), "https://") && !c.Secure {
			continue
		}
		return true, nil
	}
	return false, nil
}

// SessionInvalidationObserved compares the same protected endpoint before and
// after an explicitly configured invalidation request. Merely changing body
// hashes is not sufficient. This remains a diagnostic observation.
func SessionInvalidationObserved(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	before, ok := values[s.Baseline].(contract.Response)
	if !ok {
		return nil, fmt.Errorf("session invalidation baseline is not an HTTP response")
	}
	after, ok := values[s.Input].(contract.Response)
	if !ok {
		return nil, fmt.Errorf("session invalidation input is not an HTTP response")
	}
	if s.Value == "" {
		return nil, fmt.Errorf("protected session marker required")
	}
	if before.URL == "" || before.URL != after.URL || before.AuthContext == "" || before.AuthContext == "anonymous" || before.AuthContext != after.AuthContext {
		return false, nil
	}
	if before.Status < 200 || before.Status >= 300 || !strings.Contains(before.Body, s.Value) {
		return false, nil
	}
	if strings.Contains(after.Body, s.Value) {
		return false, nil
	}
	// A redirect to a login screen is possible, but the shared request
	// transport follows redirects. Require an explicit access-denial status.
	return after.Status == http.StatusUnauthorized || after.Status == http.StatusForbidden, nil
}
