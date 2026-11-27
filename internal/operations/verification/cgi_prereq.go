package verification

import (
	"context"
	"errors"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations/contract"
	"net/http"
	"net/url"
	"time"
)

// CGIPrerequisite makes one plain GET with no query, body or authentication.
// HTTP 500 is inconclusive: a response does not establish a PHP security guard.
func CGIPrerequisite(step contract.Step, _ map[string]any, _ contract.Fetch, ctx context.Context) (any, error) {
	if step.Value != "plain_get" || step.Input != "" || step.Path != "" || step.Body != "" || step.Parameter != "" || step.Method != "" {
		return nil, errors.New("invalid CGI prerequisite definition")
	}
	settings, ok := contract.CGIPrereqSettingsFrom(ctx)
	if !ok {
		return nil, errors.New("CGI check not authorized")
	}
	u, err := url.Parse(settings.URL)
	if err != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "/php-cgi/php-cgi.exe" || u.Host == "" {
		return nil, errors.New("invalid exact CGI target")
	}
	timeout := settings.Timeout
	if timeout < time.Second || timeout > 60*time.Second {
		timeout = 15 * time.Second
	}
	d := contract.CGIPrereqDiagnostic{Outcome: "inconclusive", Reason: "transport unavailable"}
	defer func() { contract.PublishCGIPrereq(ctx, d) }()
	req, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: timeout, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	d.Requests = 1
	res, err := client.Do(req)
	if err != nil {
		return nil, nil
	}
	defer res.Body.Close()
	d.HTTPStatus = res.StatusCode
	switch res.StatusCode {
	case 403:
		d.Outcome = "access_denied"
		d.Reason = "HTTP 403; route denied; process execution not established"
	case 404:
		d.Outcome = "not_observed"
		d.Reason = "HTTP 404; executable access not observed"
	case 500:
		d.Outcome = "inconclusive"
		d.Reason = "HTTP 500; execution and security alert cannot be verified from status alone"
	default:
		if res.StatusCode >= 300 && res.StatusCode < 400 {
			d.Outcome = "redirect_observed"
			d.Reason = "redirect response; destination not followed"
		} else if res.StatusCode >= 200 && res.StatusCode < 300 {
			d.Outcome = "http_response_observed"
			d.Reason = "CGI URL returned success; PHP CGI execution and vulnerability remain unverified"
		} else {
			d.Outcome = "inconclusive"
			d.Reason = "unclassified HTTP status; no CGI exploitability conclusion"
		}
	}
	// No response bytes or headers leave this operation.
	return true, nil
}
