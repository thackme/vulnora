package httpops

import (
	"context"
	"errors"
	"net/url"
	"strings"

	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
)

// FormRefresh performs exactly one bounded, scoped GET of an explicitly approved
// form page after a server rejected an earlier POST with a recognized CSRF error.
// It does not replay the rejected POST or silently change its payload.
// The injected transport continues enforcing the scanner's scope, budget and
// redirect policies. The refreshed token remains in workflow memory only.
func FormRefresh(s contract.Step, values map[string]any, _ contract.Fetch, ctx context.Context) (any, error) {
	rejected, ok := values[s.Input].(contract.Response)
	if !ok || rejected.Method != "POST" || rejected.Status != 403 || rejected.AuthContext != "workflow_session" {
		return nil, errors.New("form refresh requires a rejected workflow_session POST with HTTP 403")
	}
	if s.AuthContext != "workflow_session" || len(s.Value) < 8 || len(s.Value) > 128 || !strings.Contains(strings.ToLower(rejected.Body), strings.ToLower(s.Value)) {
		return nil, errors.New("form refresh requires configured CSRF rejection evidence")
	}
	if s.Path == "" || len(s.Path) > 256 {
		return nil, errors.New("form refresh requires an approved form path")
	}
	previous, err := url.Parse(rejected.URL)
	if err != nil || previous.Host == "" || previous.Scheme == "" || previous.User != nil {
		return nil, errors.New("invalid rejected POST URL")
	}
	page, err := url.Parse(s.Path)
	if err != nil || page.User != nil || page.RawQuery != "" || page.Fragment != "" {
		return nil, errors.New("invalid form refresh path")
	}
	target := previous.ResolveReference(page)
	if target.Scheme != previous.Scheme || target.Host != previous.Host || target.User != nil {
		return nil, errors.New("form refresh crosses origin")
	}
	fetch, err := contract.RequestFetcher(ctx)
	if err != nil {
		return nil, err
	}
	res, err := fetch(ctx, contract.Request{Method: "GET", URL: target.String(), AuthContext: s.AuthContext})
	if err != nil {
		return nil, err
	}
	if res.Status != 200 || len(res.Body) == 0 || len(res.Body) > 65536 || !strings.Contains(strings.ToLower(res.Headers.Get("Content-Type")), "text/html") {
		return nil, errors.New("refreshed form is unavailable or not supported HTML")
	}
	actual, err := url.Parse(res.URL)
	if err != nil || actual.Scheme != previous.Scheme || actual.Host != previous.Host || actual.User != nil || actual.RawQuery != "" || actual.Fragment != "" {
		return nil, errors.New("refreshed form redirected outside approved origin")
	}
	return res, nil
}
