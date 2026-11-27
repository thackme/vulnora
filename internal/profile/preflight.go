package profile

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// PreflightEntry describes harmless reachability and input-hint checks only.
// Preflight never runs a vulnerability workflow, sends candidate payloads, or submits forms.
type PreflightEntry struct {
	WorkflowID string `json:"workflow_id"`
	Endpoint   string `json:"endpoint,omitempty"`
	Parameter  string `json:"parameter,omitempty"`
	Outcome    string `json:"outcome"`
	Reason     string `json:"reason"`
	HTTPStatus int    `json:"http_status,omitempty"`
}

// Preflight performs bounded, redirect-free GETs against approved localhost resources.
// Discovery hints are only hints: a reachable page with a matching form field
// is not evidence of a usable input, SQL driver, or vulnerability.
func (p Loaded) Preflight(ctx context.Context, target string, active bool, canary, marker string, timeout time.Duration) ([]PreflightEntry, error) {
	if err := p.ValidateTarget(target, active); err != nil {
		return nil, err
	}
	if timeout <= 0 || timeout > 15*time.Second {
		return nil, fmt.Errorf("preflight timeout must be between 1ns and 15s")
	}
	root, err := url.Parse(target)
	if err != nil {
		return nil, fmt.Errorf("invalid target: %w", err)
	}
	// Explicitly disallow network proxies and redirects, including a redirect to an external host.
	transport := &http.Transport{Proxy: nil, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("host did not resolve")
		}
		for _, ip := range ips {
			if !ip.IP.IsLoopback() {
				return nil, fmt.Errorf("non-loopback address forbidden")
			}
		}
		return (&net.Dialer{Timeout: timeout}).DialContext(ctx, network, address)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Timeout: timeout, Transport: transport, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	// Fetch the landing page only once, then each unique approved endpoint once.
	cache := map[string]preflightResponse{}
	fetch := func(u string) preflightResponse {
		if r, exists := cache[u]; exists {
			return r
		}
		r := preflightResponse{}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			r.err = "invalid GET request"
			cache[u] = r
			return r
		}
		req.Header.Set("Accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1")
		response, err := client.Do(req)
		if err != nil {
			r.err = "endpoint unreachable or request timed out"
			cache[u] = r
			return r
		}
		defer response.Body.Close()
		r.status = response.StatusCode
		data, err := io.ReadAll(io.LimitReader(response.Body, 64*1024+1))
		if err != nil {
			r.err = "response could not be read"
		} else if len(data) > 64*1024 {
			r.err = "response exceeds 64 KiB preflight limit"
		} else {
			r.body = string(data)
		}
		cache[u] = r
		return r
	}
	landing := fetch(root.String())
	entries := make([]PreflightEntry, 0, len(p.Manifest.Checks))
	for _, check := range p.Manifest.Checks {
		e := PreflightEntry{WorkflowID: check.WorkflowID, Outcome: "not_verified", Reason: "no portable endpoint binding is configured; preflight cannot infer workflow applicability"}
		if check.Mode == "active" && !active {
			e.Outcome = "needs_approval"
			e.Reason = "active assessment requires explicit approval"
			entries = append(entries, e)
			continue
		}
		if check.WorkflowID == "mapped-approved-fi-canary" && (strings.TrimSpace(canary) == "" || strings.TrimSpace(marker) == "") {
			e.Outcome = "needs_canary"
			e.Reason = "file-read verification requires a configured canary and marker"
			entries = append(entries, e)
			continue
		}
		if check.Discovery == nil || check.Discovery.PathSuffix == "" || check.Discovery.Parameter == "" {
			entries = append(entries, e)
			continue
		}
		e.Parameter = check.Discovery.Parameter
		endpoint := *root
		endpoint.Path = check.Discovery.PathSuffix
		endpoint.RawPath = ""
		endpoint.RawQuery = ""
		endpoint.Fragment = ""
		e.Endpoint = endpoint.String()
		// A profile must not escape the target's requested path scope.
		prefix := root.EscapedPath()
		if !strings.HasSuffix(prefix, "/") {
			prefix += "/"
		}
		if !strings.HasPrefix(endpoint.EscapedPath(), prefix) {
			e.Outcome = "out_of_scope"
			e.Reason = "configured endpoint is outside the requested path scope"
			entries = append(entries, e)
			continue
		}
		result := fetch(e.Endpoint)
		e.HTTPStatus = result.status
		if result.err != "" {
			e.Outcome = "inconclusive"
			e.Reason = result.err
		} else if result.status >= 300 && result.status < 400 {
			e.Outcome = "redirect_not_followed"
			e.Reason = "preflight did not follow a redirect; endpoint availability not established"
		} else if result.status == http.StatusUnauthorized || result.status == http.StatusForbidden {
			e.Outcome = "authentication_required"
			e.Reason = "endpoint requires authentication or authorization"
		} else if result.status == http.StatusNotFound {
			e.Outcome = "endpoint_missing"
			e.Reason = "configured endpoint returned HTTP 404"
		} else if result.status == http.StatusBadRequest || result.status == http.StatusUnprocessableEntity {
			e.Outcome = "input_required_unverified"
			e.Reason = "endpoint responded with client input validation status; preflight did not submit an input or verify its behavior"
		} else if result.status < 200 || result.status >= 300 {
			e.Outcome = "inconclusive"
			e.Reason = "endpoint returned a non-success HTTP status"
		} else if inputHint(landing.body, check.Discovery.Parameter) || inputHint(result.body, check.Discovery.Parameter) {
			e.Outcome = "reachable_input_hint"
			e.Reason = "endpoint responded and an input-name hint was observed; request semantics and runtime dependencies remain unverified"
		} else {
			e.Outcome = "reachable_input_unverified"
			e.Reason = "endpoint responded, but configured input was not found in bounded HTML; no form was submitted"
		}
		entries = append(entries, e)
	}
	return entries, nil
}

type preflightResponse struct {
	status int
	body   string
	err    string
}

func inputHint(body, parameter string) bool {
	if body == "" || parameter == "" {
		return false
	}
	// Bounded HTML heuristic; no claim that a form will accept the value.
	quoted := regexp.QuoteMeta(parameter)
	pattern := `(?i)\bname\s*=\s*(?:"` + quoted + `"|'` + quoted + `'|` + quoted + `(?:\s|>))`
	return regexp.MustCompile(pattern).MatchString(body)
}

func PreflightSummary(items []PreflightEntry) string {
	counts := map[string]int{}
	for _, e := range items {
		counts[e.Outcome]++
	}
	return fmt.Sprintf("checks=%d | input_hints=%d | unverified=%d | unavailable=%d", len(items), counts["reachable_input_hint"], counts["reachable_input_unverified"]+counts["input_required_unverified"]+counts["not_verified"], len(items)-counts["reachable_input_hint"]-counts["reachable_input_unverified"]-counts["input_required_unverified"]-counts["not_verified"])
}
