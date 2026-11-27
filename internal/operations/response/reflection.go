package response

import (
	"context"
	"errors"
	"net/url"
	"strings"

	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

// ReflectionNew compares the response to an unmodified baseline and checks
// whether a unique, benign query marker newly appears in the returned body.
// Reflection is only a diagnostic observation; it does not establish XSS.
func ReflectionNew(s contract.Step, values map[string]any, _ contract.Fetch, _ context.Context) (any, error) {
	probe, okProbe := values[s.Input].(contract.Response)
	baseline, okBaseline := values[s.Baseline].(contract.Response)
	if !okProbe || !okBaseline {
		return nil, errors.New("reflection comparison requires two HTTP responses")
	}
	if len(s.Value) < 12 || len(s.Value) > 128 || strings.ContainsAny(s.Value, "\r\n") {
		return nil, errors.New("reflection marker must be 12-128 characters without line breaks")
	}
	pu, pe := url.Parse(probe.URL)
	bu, be := url.Parse(baseline.URL)
	if pe != nil || be != nil || pu.Host != bu.Host || pu.Path != bu.Path || pu.Scheme != bu.Scheme {
		return false, nil
	}
	// The marker must be present in a GET parameter. We do not infer its
	// origin simply from its presence in the response body.
	submitted := false
	for _, values := range pu.Query() {
		for _, value := range values {
			if strings.Contains(value, s.Value) {
				submitted = true
			}
		}
	}
	if !submitted || probe.Status != 200 || baseline.Status != 200 {
		return false, nil
	}
	contentType := strings.ToLower(probe.Headers.Get("Content-Type"))
	if !strings.Contains(contentType, "text/html") && !strings.Contains(contentType, "text/plain") {
		return false, nil
	}
	return !strings.Contains(baseline.Body, s.Value) && strings.Contains(probe.Body, s.Value), nil
}
