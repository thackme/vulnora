package response

import (
	"context"
	"errors"
	"net/url"
	"strings"

	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

// PostSessionPolicy is a non-vulnerability observation: a session-associated
// form permits known harmless inputs but rejects a deliberately invalid token.
// No CSRF secret is returned, recorded or required by this operation.
func PostSessionPolicy(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	baseline, ok1 := values[s.Baseline].(contract.Response)
	probe, ok2 := values[s.Input].(contract.Response)
	rejected, ok3 := values[s.TestedProof].(contract.Response)
	if !ok1 || !ok2 || !ok3 {
		return nil, errors.New("POST policy requires baseline, probe and negative-control responses")
	}
	if len(s.Value) < 12 || len(s.Value) > 128 || !strings.HasPrefix(s.Value, "VULNORA_POST_") {
		return nil, errors.New("invalid harmless POST marker")
	}
	var origin string
	for _, r := range []contract.Response{baseline, probe, rejected} {
		u, err := url.Parse(r.URL)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return false, nil
		}
		key := u.Scheme + "://" + u.Host + u.EscapedPath()
		if origin == "" {
			origin = key
		} else if origin != key {
			return false, nil
		}
		if r.Method != "POST" || r.AuthContext != "workflow_session" {
			return false, nil
		}
	}
	return baseline.Status == 200 && probe.Status == 200 && rejected.Status == 403 &&
		!strings.Contains(baseline.Body, s.Value) && strings.Contains(probe.Body, s.Value) &&
		!strings.Contains(rejected.Body, s.Value), nil
}
