package verification

import (
	"context"
	"errors"
	"net/url"
	"regexp"
	"strings"

	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

// TraversalCanary observes only a caller-owned, explicitly configured canary.
// It never requests sensitive operating-system files, arbitrary filenames, or
// operator-supplied traversal payloads. A match is an observation, not proof of
// arbitrary file access.
func TraversalCanary(s contract.Step, values map[string]any, fetch contract.Fetch, ctx context.Context) (any, error) {
	baseline, okB := values[s.Input].(contract.Response)
	direct, okD := values[s.Baseline].(contract.Response)
	if !okB || !okD || baseline.Method != "GET" || direct.Method != "GET" {
		contract.PublishValidationDiagnostic(ctx, "inconclusive", "missing eligible baseline or direct response")
		return false, nil
	}
	marker := s.Value
	if len(marker) < 12 || len(marker) > 128 || strings.ContainsAny(marker, "\r\n") ||
		!regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}$`).MatchString(s.Parameter) {
		return nil, errors.New("invalid controlled traversal marker or parameter")
	}
	bu, err := url.Parse(baseline.URL)
	if err != nil || bu.User != nil || (bu.Scheme != "http" && bu.Scheme != "https") {
		return nil, errors.New("invalid controlled traversal baseline URL")
	}
	du, err := url.Parse(direct.URL)
	if err != nil || du.Scheme != bu.Scheme || du.Host != bu.Host || du.EscapedPath() != bu.EscapedPath() {
		return nil, errors.New("controlled traversal must use the same endpoint")
	}
	canary := du.Query().Get(s.Parameter)
	if !safeTraversalCanary(canary) || bu.Query().Get(s.Parameter) == canary ||
		baseline.Status != 200 || direct.Status != 200 ||
		strings.Contains(baseline.Body, marker) || !strings.Contains(direct.Body, marker) {
		contract.PublishValidationDiagnostic(ctx, "inconclusive", "controlled canary prerequisite not verified")
		return false, nil
	}
	// The direct read verifies that the test marker belongs to the owner's
	// configured canary. Two bounded relative-prefix candidates only.
	complete := true
	for _, prefix := range []string{"../", "../../"} {
		mutated := *du
		query := mutated.Query()
		query.Set(s.Parameter, prefix+canary)
		mutated.RawQuery = query.Encode()
		resp, err := fetch(ctx, mutated.String())
		if err != nil {
			contract.PublishValidationDiagnostic(ctx, "inconclusive", "controlled request failed")
			return false, nil
		}
		returned, err := url.Parse(resp.URL)
		if err != nil || returned.Scheme != du.Scheme || returned.Host != du.Host || returned.EscapedPath() != du.EscapedPath() {
			contract.PublishValidationDiagnostic(ctx, "inconclusive", "response endpoint changed")
			return false, nil
		}
		if resp.Method == "GET" && resp.Status == 200 && len(resp.Body) <= 1024*1024 && strings.Contains(resp.Body, marker) {
			contract.PublishValidationDiagnostic(ctx, "observed", "controlled canary marker observed")
			return true, nil
		}
		if resp.Method != "GET" || resp.Status >= 500 || len(resp.Body) > 1024*1024 {
			complete = false
		}
	}
	if !complete {
		contract.PublishValidationDiagnostic(ctx, "inconclusive", "one or more control responses could not be evaluated")
		return false, nil
	}
	contract.PublishValidationDiagnostic(ctx, "not_observed", "bounded controls completed without marker observation")
	return false, nil
}

func safeTraversalCanary(path string) bool {
	if path == "" || len(path) > 160 || strings.HasPrefix(path, "/") || strings.ContainsAny(path, `\?#:%`) {
		return false
	}
	for _, part := range strings.Split(path, "/") {
		if part == "" || part == "." || part == ".." || !regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9_.-]*$`).MatchString(part) {
			return false
		}
	}
	return true
}
