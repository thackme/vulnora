package authops

import (
	"context"
	"errors"
	"github.com/YOUR_USERNAME/php-assessment/internal/authdiscovery"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/url"
	"strings"
)

// DVWASecurityLow makes one explicitly approved settings POST with a preserved
// isolated session, then independently verifies Low on a fresh GET.
// This is a state-changing operation and is permitted only by the scanner's
// explicit DVWA private-lab gate. No cookies or response bodies are returned.
func DVWASecurityLow(s contract.Step, values map[string]any, _ contract.Fetch, ctx context.Context) (any, error) {
	receipt, ok := values[s.Input].(LoginReceipt)
	if !ok || !receipt.Submitted {
		return nil, errors.New("verified workflow login prerequisite required")
	}
	verified, ok := values[s.Baseline].(bool)
	if !ok || !verified {
		return nil, errors.New("protected-page authentication must be verified before changing security")
	}
	root, err := url.Parse(receipt.RootURL)
	if err != nil {
		return nil, err
	}
	target := root.ResolveReference(&url.URL{Path: "security.php"})
	if !strings.HasSuffix(strings.ToLower(target.Path), "/dvwa/security.php") {
		return nil, errors.New("only approved DVWA security.php is supported")
	}
	fn, err := contract.RequestFetcher(ctx)
	if err != nil {
		return nil, err
	}
	form, err := fn(ctx, contract.Request{Method: "GET", URL: target.String(), AuthContext: "workflow_session"})
	if err != nil || form.Status != 200 || !strings.Contains(strings.ToLower(form.Headers.Get("Content-Type")), "text/html") {
		return nil, errors.New("authenticated DVWA security form unavailable")
	}
	action, encoded, err := authdiscovery.LowSecurityFormForWorkflow(target.String(), form.Body, receipt.RootURL)
	if err != nil {
		return nil, errors.New("supported unique DVWA security form not found")
	}
	posted, err := fn(ctx, contract.Request{Method: "POST", URL: action, Header: "Content-Type", HeaderValue: "application/x-www-form-urlencoded", Body: encoded, AuthContext: "workflow_session", Purpose: "approved_dvwa_security_low"})
	if err != nil || (posted.Status != 200 && posted.Status != 302 && posted.Status != 303) {
		return nil, errors.New("approved DVWA security update failed")
	}
	fresh, err := fn(ctx, contract.Request{Method: "GET", URL: target.String(), AuthContext: "workflow_session"})
	if err != nil || fresh.Status != 200 || !strings.Contains(strings.ToLower(fresh.Headers.Get("Content-Type")), "text/html") || !authdiscovery.LowSecurityPageVerified(fresh.Body) {
		return nil, errors.New("DVWA Low was not independently verified; SQL checks blocked")
	}
	return true, nil
}
