package response

import (
	"context"
	"errors"
	"net/url"
	"strings"

	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

// PostReflectionNew checks for a newly reflected, harmless marker in the
// response to an explicitly authorized POST. It does not establish XSS.
func PostReflectionNew(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	probe, ok := values[s.Input].(contract.Response)
	baseline, baseOK := values[s.Baseline].(contract.Response)
	if !ok || !baseOK {
		return nil, errors.New("POST reflection requires probe and baseline responses")
	}
	if len(s.Value) < 12 || len(s.Value) > 128 || strings.ContainsAny(s.Value, "\r\n") {
		return nil, errors.New("invalid POST reflection marker")
	}
	pu, err := url.Parse(probe.URL)
	if err != nil {
		return false, nil
	}
	bu, err := url.Parse(baseline.URL)
	if err != nil {
		return false, nil
	}
	if pu.Scheme != bu.Scheme || pu.Host != bu.Host || pu.Path != bu.Path || probe.Method != "POST" || baseline.Status != 200 || probe.Status != 200 {
		return false, nil
	}
	ct := strings.ToLower(probe.Headers.Get("Content-Type"))
	if !strings.Contains(ct, "text/html") && !strings.Contains(ct, "text/plain") {
		return false, nil
	}
	return !strings.Contains(baseline.Body, s.Value) && strings.Contains(probe.Body, s.Value), nil
}
