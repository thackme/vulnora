package response

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"strings"
)

func policyHash(body string) string {
	h := sha256.Sum256([]byte(body))
	return hex.EncodeToString(h[:])
}

// AuthorizationDecision returns a conservative, policy-relative diagnostic outcome.
// Both the protected marker and the denial marker must be application-specific.
// No role identity is inferred from the presence of a cookie.
func AuthorizationDecision(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	lower, err := get(s, values)
	if err != nil {
		return nil, err
	}
	authorized, ok := values[s.Baseline].(contract.Response)
	if !ok {
		return nil, fmt.Errorf("%s is not an authorized reference response", s.Baseline)
	}
	if s.ExpectedAccess != "deny" && s.ExpectedAccess != "allow" {
		return nil, fmt.Errorf("expected_access must be deny or allow")
	}
	if strings.TrimSpace(s.Value) == "" || strings.TrimSpace(s.DenyMarker) == "" {
		return nil, fmt.Errorf("protected and denial markers required")
	}
	if lower.AuthContext == "" || authorized.AuthContext == "" || lower.AuthContext == authorized.AuthContext {
		return nil, fmt.Errorf("two distinct named contexts required")
	}
	if lower.URL == "" || lower.URL != authorized.URL {
		return nil, fmt.Errorf("reference and tested responses must be for the same URL")
	}
	result := contract.PolicyDecision{Outcome: "inconclusive", ExpectedAccess: s.ExpectedAccess, ResourceURL: lower.URL, LowerContext: lower.AuthContext, AuthorizedContext: authorized.AuthContext, LowerStatus: lower.Status, AuthorizedStatus: authorized.Status, LowerBodySHA256: policyHash(lower.Body), AuthorizedBodySHA256: policyHash(authorized.Body)}
	// A reference that does not show protected content cannot validate a policy.
	if authorized.Status < 200 || authorized.Status >= 300 || !strings.Contains(authorized.Body, s.Value) || strings.Contains(authorized.Body, s.DenyMarker) {
		return result, nil
	}
	// Redirect, server error, and unknown/login-shaped 200 without a marker are inconclusive.
	if lower.Status >= 300 && lower.Status < 400 || lower.Status >= 500 || lower.Status < 200 {
		return result, nil
	}
	if lower.Status == 401 || lower.Status == 403 || strings.Contains(lower.Body, s.DenyMarker) {
		if s.ExpectedAccess == "deny" {
			result.Outcome = "denied"
		} // for an allow expectation this remains inconclusive
		return result, nil
	}
	if lower.Status >= 200 && lower.Status < 300 && strings.Contains(lower.Body, s.Value) {
		if s.ExpectedAccess == "deny" {
			result.Outcome = "violation_candidate"
		} else {
			result.Outcome = "allowed"
		}
	}
	return result, nil
}

func PolicyOutcomeIs(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	d, ok := values[s.Input].(contract.PolicyDecision)
	if !ok {
		return nil, fmt.Errorf("%s is not a policy decision", s.Input)
	}
	return d.Outcome == s.Value, nil
}
